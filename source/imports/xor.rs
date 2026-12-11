use std::cell::OnceCell;
use std::collections::{BTreeMap, HashMap, HashSet};

use crate::arch::Arch;
use crate::binary::{encode_u32, find_all, read_i32, read_u32};
use crate::catalog::{Catalog, ExportRecord};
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

fn apply_keystream(data: &mut [u8], key: u32) {
    for (index, byte) in data.iter_mut().enumerate() {
        *byte ^= keystream(key, index);
    }
}

fn recover_key(window: &[u8], plain: &[u8; 26]) -> Option<u32> {
    let mut stream = [0u8; 26];
    stream[0] = window[0] ^ plain[0];
    for index in 1..stream.len() {
        stream[index] = (window[index] ^ plain[index]).wrapping_sub(index as u8);
        if stream[index] & 254 != (stream[index - 1] << 1) & 254 {
            return None;
        }
    }
    let mut key = u32::from(stream[0]);
    for index in 1..25 {
        key |= u32::from(stream[index] & 1) << (32 - index);
    }
    for index in 0..stream.len() {
        if window[index] ^ keystream(key, index) != plain[index] {
            return None;
        }
    }
    return Some(key);
}

pub fn recover_keys(buffer: &[u8]) -> Vec<u32> {
    let mut keys: Vec<u32> = Vec::new();
    for plain in KNOWN_QUERIES {
        for window in buffer.windows(plain.len()) {
            let Some(key) = recover_key(window, plain) else {
                continue;
            };
            if !keys.contains(&key) {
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

fn encode_spelling(module: &str, spelling: usize, key: u32) -> Vec<u8> {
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
    apply_keystream(&mut spelled, key);
    return spelled;
}

struct Lookup<'a> {
    by_name: HashMap<&'a str, u64>,
    ordinals: HashSet<u64>,
}

struct ModuleScan<'a> {
    module: &'a str,
    base: u64,
    exports: &'a [ExportRecord],
    lookup: OnceCell<Lookup<'a>>,
}

impl<'a> ModuleScan<'a> {
    fn lookup(&self) -> &Lookup<'a> {
        return self.lookup.get_or_init(|| {
            let mut by_name = HashMap::new();
            let mut ordinals = HashSet::new();
            for item in self.exports {
                if let Some(name) = item.name.as_deref().filter(|name| !name.is_empty()) {
                    by_name.insert(name, item.ordinal);
                }
                ordinals.insert(item.ordinal);
            }
            return Lookup { by_name, ordinals };
        });
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Hit {
    module: usize,
    key: usize,
    spelling: usize,
    name_rva: usize,
}

pub struct XorImportDecoder<'a> {
    pub image_base: u64,
    pub module_bases: &'a BTreeMap<String, u64>,
    pub export_lookup: Option<&'a HashMap<(u64, ExportKey), u64>>,
    pub catalog: &'a Catalog,
    pub string_keys: &'a [u32],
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
        let mut needles: Vec<(Vec<u8>, usize, usize)> = Vec::new();
        for (module_index, module) in modules.iter().enumerate() {
            let module_start = needles.len();
            for spelling in 0..SPELLINGS {
                let candidate = encode_spelling(module.module, spelling, key);
                if needles[module_start..]
                    .iter()
                    .any(|(known, _, _)| *known == candidate)
                {
                    continue;
                }
                needles.push((candidate, module_index, spelling));
            }
        }
        needles.sort();
        let mut first = [false; 256];
        for (needle, _, _) in &needles {
            first[usize::from(needle[0])] = true;
        }
        for (position, byte) in image.iter().enumerate() {
            if !first[usize::from(*byte)] {
                continue;
            }
            let rest = &image[position..];
            let start = needles.partition_point(|(needle, _, _)| {
                needle.as_slice() < &rest[..needle.len().min(rest.len())]
            });
            for (needle, module, spelling) in &needles[start..] {
                if !rest.starts_with(needle) {
                    break;
                }
                hits.push(Hit {
                    module: *module,
                    key: key_index,
                    spelling: *spelling,
                    name_rva: position,
                });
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
        let lookup = module.lookup();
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
                let Some(&ordinal) = lookup.by_name.get(symbol.as_str()) else {
                    return Ok(None);
                };
                (Symbol::Name(symbol), ordinal)
            };
            if !lookup.ordinals.contains(&ordinal) || ordinal < 1 {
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

    pub fn recover(&self, image: &[u8]) -> Result<EncodedImports> {
        let mut modules: Vec<ModuleScan<'_>> = Vec::with_capacity(self.module_bases.len());
        for (module, base) in self.module_bases {
            let Ok(exports) = self.catalog.exports(module) else {
                continue;
            };
            if !module.is_ascii() {
                return Err(error("non ascii import name"));
            }
            modules.push(ModuleScan {
                module,
                base: *base,
                exports,
                lookup: OnceCell::new(),
            });
        }
        let mut hits: Vec<Hit> = Vec::new();
        for (key_index, key) in self.string_keys.iter().enumerate() {
            Self::scan_names(image, key_index, *key, &modules, &mut hits);
        }
        hits.sort();
        let mut tables: Vec<EncodedTable> = Vec::new();
        let mut slots: BTreeMap<u64, EncodedImport> = BTreeMap::new();
        let mut seen_tables: HashSet<usize> = HashSet::new();
        for hit in hits {
            let module = &modules[hit.module];
            let string_key = self.string_keys[hit.key];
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
