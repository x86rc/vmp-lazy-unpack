pub mod bit32;
pub mod bit64;
mod rebuild;
pub mod static_only;
pub mod wrappers;
pub mod xor;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::rc::Rc;

use iced_x86::{Instruction, Mnemonic};
use serde::{Serialize, Serializer};

use crate::api::Handler;
use crate::arch::{Arch, BIT32};
use crate::error::{error, Result};
use crate::log::console;
use crate::pe::Pe;
use crate::report::Hex;

pub use rebuild::reconstruct_imports;

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(untagged)]
pub enum Symbol {
    Name(String),
    Ordinal(u16),
}

pub type ImportKey = (String, Symbol);
pub type Destinations = HashMap<ImportKey, u64>;
pub type Targets = BTreeMap<u64, Rc<ImportTarget>>;

pub struct ImportTarget {
    pub key: ImportKey,
    pub handler: Option<Handler>,
}

impl ImportTarget {
    pub fn label(&self) -> String {
        return format!("{}!{}", self.key.0, self.key.1);
    }
}

impl fmt::Display for Symbol {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        return match self {
            Symbol::Name(name) => formatter.write_str(name),
            Symbol::Ordinal(ordinal) => write!(formatter, "ordinal_{}", ordinal),
        };
    }
}

impl Symbol {
    pub fn key(&self, module: &str) -> ImportKey {
        return (module.to_lowercase(), self.clone());
    }
}

#[derive(Clone, Debug)]
pub struct ImportRecord {
    pub module: String,
    pub symbol: Symbol,
    pub slot_rva: u64,
    pub emu_address: Option<u64>,
}

impl ImportRecord {
    pub fn from_key(key: &ImportKey, slot_rva: u64, emu_address: Option<u64>) -> ImportRecord {
        return ImportRecord {
            module: key.0.clone(),
            symbol: key.1.clone(),
            slot_rva,
            emu_address,
        };
    }

    pub fn key(&self) -> ImportKey {
        return self.symbol.key(&self.module);
    }

    fn required_emu_address(&self) -> Result<u64> {
        return self
            .emu_address
            .ok_or_else(|| error("import record has no emu address"));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodedMetadata {
    Xor { table_rva: u64 },
    ArxTable { state: [u32; 2] },
    ArxWrite { state: [u32; 2] },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedImport {
    pub module: String,
    pub symbol: Symbol,
    pub slot_rva: u64,
    pub emu_address: u64,
    pub encoded_value: u64,
    pub key: i32,
    pub record_rva: u64,
    pub metadata: EncodedMetadata,
}

#[derive(Clone, Debug)]
pub struct EncodedTable {
    pub rva: u64,
    pub end_rva: u64,
    pub module: String,
    pub string_key: u32,
}

#[derive(Clone, Debug, Default)]
pub struct EncodedImports {
    pub tables: Vec<EncodedTable>,
    pub imports: Vec<EncodedImport>,
}

#[derive(Clone, Debug)]
pub struct ImportReport {
    pub image_base: u64,
    pub bootstrap_iat: Vec<ImportRecord>,
    pub resolved_imports: Vec<ImportRecord>,
    pub recovered_iat: Vec<ImportRecord>,
    pub encoded_imports: Vec<EncodedImport>,
}

#[derive(Clone, Debug)]
pub struct WrapperImport {
    pub module: String,
    pub symbol: Symbol,
    pub emu_address: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatchKind {
    Reference,
    EncodedWrapper,
    ApiWrapper { emu_address: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Patch {
    pub instruction_va: u64,
    pub instruction_size: usize,
    pub mnemonic: Mnemonic,
    pub patch_file_offset: usize,
    pub old_bytes: Vec<u8>,
    pub new_bytes: Vec<u8>,
    pub kind: PatchKind,
    pub module: String,
    pub symbol: Symbol,
}

impl Patch {
    pub fn is_wrapper(&self) -> bool {
        return self.kind != PatchKind::Reference;
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Exceptions {
    Cleared,
    Repaired { dropped: usize },
}

#[derive(Clone, Debug)]
pub struct SlotPatch {
    pub slot_rva: u64,
    pub file_offset: usize,
    pub old_value: u64,
    pub new_value: u64,
    pub key: i32,
    pub thunk_va: u64,
    pub iat_va: u64,
}

#[derive(Clone, Debug)]
pub struct Reconstruction {
    pub exceptions: Exceptions,
    pub import_count: usize,
    pub patches: Vec<Patch>,
    pub plain_slot_patches: Vec<SlotPatch>,
    pub encoded_slot_patches: Vec<SlotPatch>,
    pub wrapper_imports: Vec<WrapperImport>,
}

pub struct SlotMap<V> {
    entries: Vec<Option<(u64, V)>>,
    positions: HashMap<u64, usize>,
}

impl<V> SlotMap<V> {
    pub fn new() -> SlotMap<V> {
        return SlotMap {
            entries: Vec::new(),
            positions: HashMap::new(),
        };
    }

    pub fn insert(&mut self, slot: u64, value: V) {
        if let Some(&position) = self.positions.get(&slot) {
            self.entries[position] = Some((slot, value));
            return;
        }
        self.positions.insert(slot, self.entries.len());
        self.entries.push(Some((slot, value)));
    }

    pub fn get(&self, slot: u64) -> Option<&V> {
        let position = *self.positions.get(&slot)?;
        return self.entries[position].as_ref().map(|(_, value)| value);
    }

    pub fn remove(&mut self, slot: u64) -> Option<V> {
        let position = self.positions.remove(&slot)?;
        return self.entries[position].take().map(|(_, value)| value);
    }

    pub fn contains_key(&self, slot: u64) -> bool {
        return self.positions.contains_key(&slot);
    }

    pub fn len(&self) -> usize {
        return self.positions.len();
    }

    pub fn is_empty(&self) -> bool {
        return self.positions.is_empty();
    }

    pub fn iter(&self) -> impl Iterator<Item = (u64, &V)> {
        return self
            .entries
            .iter()
            .flatten()
            .map(|(slot, value)| (*slot, value));
    }
}

impl<V> Default for SlotMap<V> {
    fn default() -> SlotMap<V> {
        return SlotMap::new();
    }
}

pub struct Redirect<'a> {
    pub destination: u64,
    pub record: &'a ImportRecord,
}

pub struct Backend {
    pub arch: &'static Arch,
    pub minimum_instruction_length: usize,
    pub is_candidate: fn(&[u8], usize) -> bool,
    pub memory_target: fn(&Instruction) -> Option<u64>,
    pub encode_reference: fn(&Instruction, u64) -> Result<[u8; 4]>,
    pub encode_thunk: fn(u64, u64) -> Result<[u8; 6]>,
    pub thunk_target: fn(&[u8], usize, u64) -> Result<u64>,
    pub scans_api_wrappers: bool,
}

pub fn backend_for(arch: &Arch) -> &'static Backend {
    if arch.machine == BIT32.machine {
        return &bit32::reconstruct::BACKEND;
    }
    return &bit64::reconstruct::BACKEND;
}

pub fn import_slots(pe: &Pe) -> Result<SlotMap<ImportKey>> {
    let mut result = SlotMap::new();
    for descriptor in pe.imports()? {
        for item in &descriptor.imports {
            result.insert(item.rva, item.symbol.key(&descriptor.dll));
        }
    }
    return Ok(result);
}

#[derive(Serialize)]
struct ImportEntry {
    symbol: Symbol,
    iat_rva: Hex,
    iat_va: Hex,
    runtime_address: Hex,
}

pub struct Entries<V>(pub Vec<(String, V)>);

impl<V: Serialize> Serialize for Entries<V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        return serializer.collect_map(self.0.iter().map(|(name, value)| (name, value)));
    }
}

#[derive(Serialize)]
pub struct ImportMetadata {
    image_base: Hex,
    imports: Entries<Vec<ImportEntry>>,
}

fn add_address(addresses: &mut HashMap<ImportKey, Vec<u64>>, key: ImportKey, emu_address: u64) {
    let targets = addresses.entry(key).or_default();
    if !targets.contains(&emu_address) {
        targets.push(emu_address);
    }
}

pub fn import_address_metadata(
    pe: &Pe,
    report: &ImportReport,
    reconstruction: &Reconstruction,
) -> Result<ImportMetadata> {
    let base = pe.optional_header.image_base;
    if report.image_base != base {
        return Err(error("import report and output image bases differ"));
    }
    let mut addresses: HashMap<ImportKey, Vec<u64>> = HashMap::new();
    for record in [
        &report.bootstrap_iat,
        &report.resolved_imports,
        &report.recovered_iat,
    ]
    .into_iter()
    .flatten()
    {
        add_address(&mut addresses, record.key(), record.required_emu_address()?);
    }
    for record in &report.encoded_imports {
        add_address(&mut addresses, record.symbol.key(&record.module), record.emu_address);
    }
    for record in &reconstruction.wrapper_imports {
        add_address(&mut addresses, record.symbol.key(&record.module), record.emu_address);
    }
    let mut modules: Vec<(String, Vec<ImportEntry>)> = Vec::new();
    let mut positions: HashMap<String, usize> = HashMap::new();
    for descriptor in pe.imports()? {
        let position = *positions.entry(descriptor.dll.to_lowercase()).or_insert_with(|| {
            modules.push((descriptor.dll.clone(), Vec::new()));
            return modules.len() - 1;
        });
        let (module, entries) = &mut modules[position];
        for item in &descriptor.imports {
            let key = item.symbol.key(&descriptor.dll);
            let runtime_address = match addresses.get(&key).map(Vec::as_slice) {
                Some([address]) => *address,
                Some([]) | None => {
                    return Err(error(format!(
                        "missing runtime import address for {} {}",
                        module, key.1
                    )));
                }
                Some(_) => {
                    return Err(error(format!(
                        "clashing runtime import addresses for {} {}",
                        module, key.1
                    )));
                }
            };
            entries.push(ImportEntry {
                symbol: key.1,
                iat_rva: Hex(item.rva),
                iat_va: Hex(item.address),
                runtime_address: Hex(runtime_address),
            });
        }
    }
    return Ok(ImportMetadata {
        image_base: Hex(base),
        imports: Entries(modules),
    });
}

pub fn console_reconstruction(reconstruction: &Reconstruction) {
    let count = |wrapper: bool, mnemonic: Mnemonic| {
        reconstruction
            .patches
            .iter()
            .filter(|patch| patch.is_wrapper() == wrapper && patch.mnemonic == mnemonic)
            .count()
    };
    console(&format!("{} iat entries", reconstruction.import_count));
    console(&format!(
        "static calls {} jumps {} loads {} pushes {}",
        count(false, Mnemonic::Call),
        count(false, Mnemonic::Jmp),
        count(false, Mnemonic::Mov),
        count(false, Mnemonic::Push)
    ));
    console(&format!(
        "wrapper calls {} jumps {}",
        count(true, Mnemonic::Call),
        count(true, Mnemonic::Jmp)
    ));
    console(&format!(
        "slots plain {} encoded {}",
        reconstruction.plain_slot_patches.len(),
        reconstruction.encoded_slot_patches.len()
    ));
    console(&format!("{} resolutions", reconstruction.patches.len()));
}
