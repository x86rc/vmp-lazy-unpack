use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::arch::Arch;
use crate::binary::{encode_u32, find_all, read_i32, read_u32};
use crate::catalog::Catalog;
use crate::error::{error, Result};
use crate::imports::{EncodedImport, EncodedImports, EncodedMetadata, EncodedTable, Symbol};
use crate::pe::Pe;
use crate::windows::{ExportKey, STUBS_RVA, STUB_SIZE};

const KNOWN_QUERIES: [&[u8; 26]; 2] = [
    b"ZwQueryInformationProcess\0",
    b"NtQueryInformationProcess\0",
];
const TABLE_RECORD_LIMIT: usize = 4096;
const SPELLINGS: usize = 4;

fn keystream(key: u32, index: usize) -> u8 {
    return (key
        .rotate_left((index & 31) as u32)
        .wrapping_add(index as u32)
        & 255) as u8;
}

fn solve_key(window: &[u8], plain: &[u8]) -> Option<(u32, u32)> {
    let (mut key, mut mask) = (0u32, 0u32);
    for index in 0..plain.len() {
        let stream = (window[index] ^ plain[index]).wrapping_sub(index as u8);
        let shift = (index & 31) as u32;
        let bits = u32::from(stream).rotate_right(shift);
        let covered = 255u32.rotate_right(shift);
        if (key ^ bits) & mask & covered != 0 {
            return None;
        }
        key |= bits;
        mask |= covered;
    }
    return Some((key, mask));
}

pub fn recover_keys(buffer: &[u8]) -> Vec<u32> {
    let mut keys: Vec<u32> = Vec::new();
    for plain in KNOWN_QUERIES {
        for window in buffer.windows(plain.len()) {
            let Some((key, mask)) = solve_key(window, plain) else {
                continue;
            };
            if mask == u32::MAX && !keys.contains(&key) {
                keys.push(key);
            }
        }
    }
    return keys;
}

fn decode_name(image: &[u8], rva: u64, key: u32) -> Option<String> {
    let start = usize::try_from(rva).ok()?;
    if start == 0 || start >= image.len() {
        return None;
    }
    let window = &image[start..image.len().min(start + 256)];
    let mut name = String::new();
    for (index, byte) in window.iter().enumerate() {
        let value = byte ^ keystream(key, index);
        if value == 0 {
            if index == 0 {
                return None;
            }
            return Some(name);
        }
        if !(32..=126).contains(&value) {
            return None;
        }
        name.push(char::from(value));
    }
    return None;
}

pub fn validate_metadata(pe: &Pe, record: &EncodedImport) -> Result<bool> {
    let offset = pe.file_offset(record.record_rva, 12)?;
    let slot = read_u32(&pe.data, offset + 4)?;
    let key = read_i32(&pe.data, offset + 8)?;
    return Ok(u64::from(slot) == record.slot_rva && key == record.key);
}

fn module_spelling(module: &str, spelling: usize) -> Vec<u8> {
    let mut spelled = match spelling {
        0 => module.as_bytes().to_vec(),
        1 => module.to_ascii_uppercase().into_bytes(),
        2 => {
            let mut capitalized = module.to_ascii_lowercase().into_bytes();
            if let Some(first) = capitalized.first_mut() {
                first.make_ascii_uppercase();
            }
            capitalized
        }
        _ => {
            let stem = module.rsplit_once('.').map_or(module, |(stem, _)| stem);
            let mut library = stem.to_ascii_uppercase().into_bytes();
            library.extend_from_slice(b".dll");
            library
        }
    };
    spelled.push(0);
    return spelled;
}

struct ModuleScan<'a> {
    module: &'a str,
    base: u64,
    catalog: &'a Catalog,
    ordinals: OnceCell<HashMap<&'a str, u64>>,
}

impl<'a> ModuleScan<'a> {
    fn ordinals(&self) -> Result<&HashMap<&'a str, u64>> {
        if let Some(ordinals) = self.ordinals.get() {
            return Ok(ordinals);
        }
        let mut ordinals = HashMap::new();
        if let Ok(records) = self.catalog.exports(self.module) {
            for item in records {
                if let Some(name) = item.name.as_deref().filter(|name| !name.is_empty()) {
                    ordinals.insert(name, item.ordinal);
                }
            }
        }
        return Ok(self.ordinals.get_or_init(|| ordinals));
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Hit {
    module: usize,
    key: usize,
    name_rva: usize,
}

pub struct XorImportDecoder<'a> {
    pub image_base: u64,
    pub module_bases: &'a BTreeMap<String, u64>,
    pub export_lookup: Option<&'a HashMap<(u64, ExportKey), u64>>,
    pub catalog: &'a Catalog,
    pub string_keys: &'a [u32],
    pub bootstrap_modules: &'a BTreeSet<&'a str>,
    pub arch: &'a Arch,
    pub require_initialized: bool,
}

impl XorImportDecoder<'_> {
    fn scan_names(
        image: &[u8],
        key_index: usize,
        key: u32,
        modules: &[ModuleScan<'_>],
        hits: &mut Vec<Hit>,
    ) {
        let names: HashMap<&[u8], usize> = modules
            .iter()
            .enumerate()
            .map(|(index, module)| (module.module.as_bytes(), index))
            .collect();
        let longest = names.keys().map(|name| name.len()).max().unwrap_or(0);
        let stream: Vec<u8> = (0..=longest).map(|index| keystream(key, index)).collect();
        let mut name: Vec<u8> = Vec::with_capacity(longest);
        for name_rva in 0..image.len() {
            name.clear();
            for (byte, mask) in image[name_rva..].iter().zip(&stream) {
                let value = (byte ^ mask).to_ascii_lowercase();
                if value == 0 {
                    if let Some(&module) = names.get(name.as_slice()) {
                        hits.push(Hit {
                            module,
                            key: key_index,
                            name_rva,
                        });
                    }
                    break;
                }
                if !(32..=126).contains(&value) {
                    break;
                }
                name.push(value);
            }
        }
    }

    fn read_table(
        &self,
        image: &[u8],
        module: &ModuleScan<'_>,
        string_key: u32,
        table_rva: usize,
    ) -> Result<Option<(Vec<EncodedImport>, usize)>> {
        let slot_size = self.arch.ptr_len();
        let mut records: Vec<EncodedImport> = Vec::new();
        let mut cursor = table_rva + 4;
        for _ in 0..TABLE_RECORD_LIMIT {
            if cursor + 4 > image.len() {
                return Ok(None);
            }
            let name = read_u32(image, cursor)?;
            if name == 0 {
                if records.is_empty() {
                    return Ok(None);
                }
                return Ok(Some((records, cursor)));
            }
            if cursor + 12 > image.len() {
                return Ok(None);
            }
            let slot = read_u32(image, cursor + 4)?;
            let key = read_i32(image, cursor + 8)?;
            if slot as usize + slot_size > image.len() {
                return Ok(None);
            }
            let (symbol, ordinal) = if name & 0x8000_0000 != 0 {
                let Ok(ordinal) = u16::try_from(name & 0x7FFF_FFFF) else {
                    return Ok(None);
                };
                (Symbol::Ordinal(ordinal), u64::from(ordinal))
            } else {
                let Some(symbol) = decode_name(image, u64::from(name), string_key) else {
                    return Ok(None);
                };
                let Some(&ordinal) = module.ordinals()?.get(symbol.as_str()) else {
                    return Ok(None);
                };
                (Symbol::Name(symbol), ordinal)
            };
            if ordinal < 1 {
                return Ok(None);
            }
            let emu_address = match self.export_lookup {
                Some(exports) => exports
                    .get(&(module.base, ExportKey::Ordinal(ordinal)))
                    .copied(),
                None => Some(module.base + STUBS_RVA + (ordinal - 1) * STUB_SIZE),
            };
            let Some(emu_address) = emu_address else {
                return Ok(None);
            };
            let stored = self.arch.read_ptr(image, slot as usize)?;
            let decoded = self.arch.add_key(stored, key);
            if self.require_initialized && decoded != emu_address {
                return Ok(None);
            }
            records.push(EncodedImport {
                module: module.module.to_string(),
                symbol,
                slot_rva: u64::from(slot),
                emu_address,
                encoded_value: stored,
                key,
                record_rva: cursor as u64,
                metadata: EncodedMetadata::Xor {
                    table_rva: table_rva as u64,
                },
            });
            cursor += 12;
        }
        return Ok(None);
    }

    fn get_table_key(
        &self,
        image: &[u8],
        module: &ModuleScan<'_>,
        table_rva: usize,
        known: u32,
        unknown: u32,
    ) -> Result<Option<u32>> {
        let mut found = None;
        let mut rest = 0u32;
        loop {
            let key = known | rest;
            if self.read_table(image, module, key, table_rva)?.is_some() {
                if found.is_some() {
                    return Ok(None);
                }
                found = Some(key);
            }
            rest = rest.wrapping_sub(unknown) & unknown;
            if rest == 0 {
                return Ok(found);
            }
        }
    }

    fn recover_module_keys(&self, image: &[u8], modules: &[ModuleScan<'_>]) -> Result<Vec<u32>> {
        let mut names: Vec<(Vec<u8>, &ModuleScan<'_>)> = Vec::new();
        for module in modules {
            if !self
                .bootstrap_modules
                .iter()
                .any(|name| name.eq_ignore_ascii_case(module.module))
            {
                continue;
            }
            for spelling in 0..SPELLINGS {
                let plain = module_spelling(module.module, spelling);
                if !names.iter().any(|(known, _)| *known == plain) {
                    names.push((plain, module));
                }
            }
        }
        let mut keys: Vec<u32> = Vec::new();
        for (plain, module) in &names {
            for (name_rva, window) in image.windows(plain.len()).enumerate() {
                let Some((known, mask)) = solve_key(window, plain) else {
                    continue;
                };
                for table_rva in find_all(image, &encode_u32(name_rva as u64)?) {
                    let key = self.get_table_key(image, module, table_rva, known, !mask)?;
                    if let Some(key) = key.filter(|key| !keys.contains(key)) {
                        keys.push(key);
                    }
                }
            }
        }
        return Ok(keys);
    }

    pub fn recover(&self, image: &[u8]) -> Result<EncodedImports> {
        let mut modules: Vec<ModuleScan<'_>> = Vec::with_capacity(self.module_bases.len());
        for (module, base) in self.module_bases {
            if !module.is_ascii() {
                return Err(error("non ascii import name"));
            }
            modules.push(ModuleScan {
                module,
                base: *base,
                catalog: self.catalog,
                ordinals: OnceCell::new(),
            });
        }
        let module_keys;
        let keys = if self.string_keys.is_empty() {
            module_keys = self.recover_module_keys(image, &modules)?;
            module_keys.as_slice()
        } else {
            self.string_keys
        };
        let mut hits: Vec<Hit> = Vec::new();
        for (key_index, key) in keys.iter().enumerate() {
            Self::scan_names(image, key_index, *key, &modules, &mut hits);
        }
        hits.sort();
        let mut tables: Vec<EncodedTable> = Vec::new();
        let mut slots: BTreeMap<u64, EncodedImport> = BTreeMap::new();
        let mut seen_tables: HashSet<usize> = HashSet::new();
        for hit in hits {
            let module = &modules[hit.module];
            let string_key = keys[hit.key];
            for table_rva in find_all(image, &encode_u32(hit.name_rva as u64)?) {
                if seen_tables.contains(&table_rva) {
                    continue;
                }
                let Some((records, cursor)) =
                    self.read_table(image, module, string_key, table_rva)?
                else {
                    continue;
                };
                seen_tables.insert(table_rva);
                for record in records {
                    match slots.get(&record.slot_rva) {
                        Some(existing) => {
                            if (existing.emu_address, existing.key)
                                != (record.emu_address, record.key)
                            {
                                return Err(error("clashing encoded imports"));
                            }
                        }
                        None => {
                            slots.insert(record.slot_rva, record);
                        }
                    }
                }
                tables.push(EncodedTable {
                    rva: table_rva as u64,
                    end_rva: cursor as u64 + 4,
                    module: module.module.to_string(),
                    string_key,
                });
            }
        }
        tables.sort_by_key(|table| table.rva);
        return Ok(EncodedImports {
            tables,
            imports: slots.into_values().collect(),
        });
    }
}
