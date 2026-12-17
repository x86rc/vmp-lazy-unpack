pub mod bit32;
pub mod bit64;
pub mod constants;
pub mod files;
mod process;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use object::pe::{
    FileFlags, ImageDosHeader, ImageExportDirectory, ImageFileHeader, Machine,
    IMAGE_DIRECTORY_ENTRY_EXPORT, IMAGE_DOS_SIGNATURE, IMAGE_NT_SIGNATURE,
    IMAGE_NUMBEROF_DIRECTORY_ENTRIES,
};
use object::LittleEndian as LE;
use x86rc_emu::{Engine, Permission};

use crate::arch::Arch;
use crate::binary::{write_u16, write_u32};
use crate::catalog::{Catalog, ExportRecord};
use crate::error::{error, Result};
use crate::guest::write_ptr;
use crate::imports::{ImportKey, SlotMap, Symbol};
use crate::log::console;
use crate::pe::{headers_mut, pod_mut, with_optional, word, HeadersMut, OptionalHeaderMut, Pe};
use crate::report::ModuleImage;

pub const PAGE_SIZE: u64 = 0x1000;
pub const REGION_ALIGNMENT: u64 = 0x10000;
pub const KUSER_SHARED_DATA_BASE: u64 = 0x7FFE_0000;
pub const STUBS_RVA: u64 = 0x40000;
pub const STUB_SIZE: u64 = 0x10;
pub const HOST_PATH: &str = "C:\\host.exe";
pub const NTDLL: &str = "ntdll.dll";

const EXPORT_RVA: u64 = 0x1000;
const FUNCTIONS_RVA: u64 = 0x1100;
const EXPORT_DIRECTORY_SIZE: u64 = 0x8000;
const HEADERS_SIZE: u64 = 0x400;
const PE_HEADER_OFFSET: usize = 0x80;
const MODULE_CHARACTERISTICS: u16 = 0x2022;

const SYSTEM_EXPORT_MODULES: [&str; 4] = ["kernel32.dll", "kernelbase.dll", NTDLL, "user32.dll"];

const EXTRA_EMU_EXPORTS: [(&str, &[&str]); 2] = [
    (
        NTDLL,
        &[
            "NtClose",
            "NtAllocateVirtualMemory",
            "NtCreateSection",
            "NtDelayExecution",
            "NtFreeVirtualMemory",
            "NtMapViewOfSection",
            "NtOpenFile",
            "NtOpenSection",
            "NtProtectVirtualMemory",
            "NtQueryInformationProcess",
            "NtQueryInformationThread",
            "NtQuerySystemInformation",
            "NtQueryVirtualMemory",
            "NtRaiseHardError",
            "NtSetInformationProcess",
            "NtSetInformationThread",
            "NtUnmapViewOfSection",
        ],
    ),
    (
        "kernel32.dll",
        &[
            "GetCurrentThread",
            "GetModuleHandleA",
            "GetModuleHandleW",
            "GetProcAddress",
            "LoadLibraryA",
            "LoadLibraryExW",
            "LoadLibraryW",
        ],
    ),
];

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ExportKey {
    Ordinal(u64),
    Name(String),
}

pub struct SetupInput<'a> {
    pub pe: &'a Pe,
    pub catalog: &'a Catalog,
    pub import_slots: &'a SlotMap<ImportKey>,
    pub name: &'a str,
    pub path: &'a str,
}

pub struct Environment {
    pub image_start: u64,
    pub image_end: u64,
    pub entry: u64,
    pub is_dll: bool,
    pub wow64: bool,
    pub modules: EmuModules,
    pub process_image: ModuleImage,
}

#[derive(Default)]
pub struct EmuModules {
    pub module_bases: BTreeMap<String, u64>,
    pub target_labels: HashMap<u64, ImportKey>,
    pub export_lookup: HashMap<(u64, ExportKey), u64>,
}

pub trait ModuleFormat {
    fn arch(&self) -> &'static Arch;

    fn write_syscall_stub(&self, stub: &mut [u8], number: u64) -> Result<()>;

    fn patch_ntdll(&self, _blob: &mut [u8], _assignments: &[(&str, usize)]) -> Result<()> {
        return Ok(());
    }
}

pub fn round_up(value: u64, alignment: u64) -> u64 {
    return value.saturating_add(alignment - 1) & !(alignment - 1);
}

pub fn round_down(value: u64, alignment: u64) -> u64 {
    return value & !(alignment - 1);
}

pub fn basename(path: &str) -> &str {
    return path.rsplit(['/', '\\']).next().unwrap_or(path);
}

pub fn normalize_module_name(name: &str) -> String {
    let mut normalized = basename(name).to_lowercase();
    if !normalized.is_empty() && !normalized.contains('.') {
        normalized.push_str(".dll");
    }
    return normalized;
}

pub fn handler_key(symbol: &str) -> String {
    let lowered = symbol.to_lowercase();
    return match lowered.strip_prefix("zw") {
        Some(rest) => format!("nt{}", rest),
        None => lowered,
    };
}

pub fn export_key(symbol: &Symbol) -> ExportKey {
    return match symbol {
        Symbol::Name(name) => ExportKey::Name(name.to_lowercase()),
        Symbol::Ordinal(ordinal) => ExportKey::Ordinal(u64::from(*ordinal)),
    };
}

pub fn entry_point(pe: &Pe) -> u64 {
    return pe.optional_header.image_base + u64::from(pe.optional_header.address_of_entry_point);
}

pub fn system32_path(name: &str) -> String {
    return format!("C:\\Windows\\System32\\{}", name);
}

fn synthetic_headers<'a>(
    data: &'a mut [u8],
    arch: &Arch,
    sections: u16,
    characteristics: u16,
    (image_base, image_size): (u64, u64),
) -> Result<HeadersMut<'a>> {
    let dos = pod_mut::<ImageDosHeader>(data, 0)?;
    dos.e_magic.set(LE, IMAGE_DOS_SIGNATURE);
    dos.e_lfanew.set(LE, word(PE_HEADER_OFFSET)?);
    write_u32(data, PE_HEADER_OFFSET, u64::from(IMAGE_NT_SIGNATURE))?;
    let file = pod_mut::<ImageFileHeader>(data, PE_HEADER_OFFSET + 4)?;
    file.machine.set(LE, Machine(arch.machine));
    file.number_of_sections.set(LE, sections);
    file.size_of_optional_header.set(LE, arch.optional_size);
    file.characteristics.set(LE, FileFlags(characteristics));
    let mut headers = headers_mut(data)?;
    with_optional!(&mut headers.optional, |optional| {
        optional.magic.set(LE, arch.magic);
        optional.size_of_image.set(LE, word(image_size)?);
        optional.size_of_headers.set(LE, word(HEADERS_SIZE)?);
        optional
            .number_of_rva_and_sizes
            .set(LE, word(IMAGE_NUMBEROF_DIRECTORY_ENTRIES)?);
    });
    match &mut headers.optional {
        OptionalHeaderMut::Bit32(optional) => optional.image_base.set(LE, word(image_base)?),
        OptionalHeaderMut::Bit64(optional) => optional.image_base.set(LE, image_base),
    }
    return Ok(headers);
}

pub fn collect_imports(pe: &Pe) -> Result<SlotMap<ImportKey>> {
    let mut slots = SlotMap::new();
    for descriptor in pe.imports()? {
        let module = normalize_module_name(&descriptor.dll);
        for import in &descriptor.imports {
            slots.insert(import.address, (module.clone(), import.symbol.clone()));
        }
    }
    return Ok(slots);
}

pub fn add_export_symbols(symbols: &mut BTreeSet<Symbol>, records: &[ExportRecord]) -> Result<()> {
    for record in records {
        let ordinal = u16::try_from(record.ordinal).map_err(|_| error("export ordinal invalid"))?;
        symbols.insert(Symbol::Ordinal(ordinal));
        if let Some(name) = record.name.as_deref().filter(|name| !name.is_empty()) {
            symbols.insert(Symbol::Name(name.to_string()));
        }
    }
    return Ok(());
}

fn collect_module_symbols(
    catalog: &Catalog,
    import_slots: &SlotMap<ImportKey>,
) -> Result<BTreeMap<String, BTreeSet<Symbol>>> {
    let mut modules: BTreeMap<String, BTreeSet<Symbol>> = SYSTEM_EXPORT_MODULES
        .iter()
        .map(|module_name| (module_name.to_string(), BTreeSet::new()))
        .collect();
    for (_, (module_name, symbol)) in import_slots.iter() {
        modules
            .entry(module_name.clone())
            .or_default()
            .insert(symbol.clone());
    }
    for (module_name, names) in EXTRA_EMU_EXPORTS {
        modules
            .entry(module_name.to_string())
            .or_default()
            .extend(names.iter().map(|name| Symbol::Name(name.to_string())));
    }
    let ntdll_symbols = modules.entry(NTDLL.to_string()).or_default();
    let mirrored: Vec<Symbol> = ntdll_symbols
        .iter()
        .filter_map(|symbol| match symbol {
            Symbol::Name(name) => name
                .strip_prefix("Nt")
                .map(|rest| Symbol::Name(format!("Zw{}", rest))),
            Symbol::Ordinal(_) => None,
        })
        .collect();
    ntdll_symbols.extend(mirrored);
    for (module_name, symbols) in &mut modules {
        match catalog.exports(module_name) {
            Ok(records) => add_export_symbols(symbols, records)?,
            // Only tolerate modules that are genuinely absent from the catalog;
            // surface failures while reading a local module instead of hiding them.
            Err(_) if catalog.is_local_module(module_name) => {
                add_export_symbols(symbols, catalog.exports(module_name)?)?;
            }
            Err(_) => {}
        }
    }
    return Ok(modules);
}

pub fn build_emu_module_blob<'a>(
    catalog: &Catalog,
    format: &dyn ModuleFormat,
    module_name: &str,
    symbols: &'a BTreeSet<Symbol>,
    module_base: u64,
) -> Result<(Vec<u8>, Vec<(&'a Symbol, u64)>)> {
    let arch = format.arch();
    let records: &[ExportRecord] = catalog.exports(module_name).unwrap_or(&[]);
    let by_name: HashMap<&str, u64> = records
        .iter()
        .filter_map(|record| {
            let name = record.name.as_deref().filter(|name| !name.is_empty())?;
            return Some((name, record.ordinal));
        })
        .collect();
    let ordinals: HashSet<u64> = records.iter().map(|record| record.ordinal).collect();
    let mut named: Vec<(&str, u64)> = Vec::new();
    let mut assignments: Vec<(&Symbol, u64)> = Vec::with_capacity(symbols.len());
    if records.is_empty() {
        // Module is not in the captured catalog: synthesize sequential export
        // indices for the symbols requested by the import table.
        console(&format!(
            "warning: module {} missing from catalog; synthesized {} export stub(s)",
            module_name,
            symbols.len()
        ));
        for (index, symbol) in symbols.iter().enumerate() {
            let index = index as u64;
            assignments.push((symbol, index));
            if let Symbol::Name(name) = symbol {
                named.push((name.as_str(), index));
            }
        }
    } else {
        for symbol in symbols {
            let requested = match symbol {
                Symbol::Ordinal(ordinal) => Some(u64::from(*ordinal)),
                Symbol::Name(name) => by_name.get(name.as_str()).copied(),
            };
            let index = requested
                .filter(|ordinal| *ordinal >= 1 && ordinals.contains(ordinal))
                .map(|ordinal| ordinal - 1)
                .ok_or_else(|| error(format!("export not in catalog {} {}", module_name, symbol)))?;
            assignments.push((symbol, index));
            if let Symbol::Name(name) = symbol {
                named.push((name.as_str(), index));
            }
        }
    }
    let used_indexes: BTreeSet<u64> = assignments.iter().map(|&(_, index)| index).collect();
    let stub_indexes = catalog.stub_indexes(module_name, &used_indexes)?;
    let stub_rva = |index: u64| -> Result<u64> {
        return stub_indexes
            .get(&index)
            .map(|stub| STUBS_RVA + stub * STUB_SIZE)
            .ok_or_else(|| error(format!("no stub for export index {}", index)));
    };
    let function_count = used_indexes.last().copied().unwrap_or(0) + 1;
    if function_count > (arch.emu_module_size - STUBS_RVA) / STUB_SIZE {
        return Err(error(format!("export table too large for {}", module_name)));
    }
    let names_rva = round_up(FUNCTIONS_RVA + function_count * 4, 4);
    let ordinals_rva = round_up(names_rva + named.len() as u64 * 4, 4);
    let strings_rva = round_up(ordinals_rva + named.len() as u64 * 2, 4);
    let mut strings = module_name.as_bytes().to_vec();
    strings.push(0);
    let mut name_rvas = Vec::with_capacity(named.len());
    for &(name, _) in &named {
        name_rvas.push(strings_rva + strings.len() as u64);
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
    }
    if strings_rva + strings.len() as u64 > STUBS_RVA {
        return Err(error(format!("export table too large for {}", module_name)));
    }

    let mut blob = vec![0u8; arch.emu_module_size as usize];
    let headers = synthetic_headers(
        &mut blob,
        arch,
        0,
        MODULE_CHARACTERISTICS,
        (module_base, arch.emu_module_size),
    )?;
    let export = &mut headers.directories[IMAGE_DIRECTORY_ENTRY_EXPORT];
    export.virtual_address.set(LE, word(EXPORT_RVA)?);
    export.size.set(LE, word(EXPORT_DIRECTORY_SIZE)?);

    blob[strings_rva as usize..][..strings.len()].copy_from_slice(&strings);

    for &index in &used_indexes {
        let stub = stub_rva(index)?;
        write_u32(&mut blob, (FUNCTIONS_RVA + index * 4) as usize, stub)?;
        blob[stub as usize..][..3].copy_from_slice(&[0x31, 0xC0, 0xC3]);
    }

    for (position, (&(_, index), &rva)) in named.iter().zip(&name_rvas).enumerate() {
        write_u32(&mut blob, (names_rva + position as u64 * 4) as usize, rva)?;
        write_u16(
            &mut blob,
            (ordinals_rva + position as u64 * 2) as usize,
            index,
        )?;
    }

    if module_name == NTDLL {
        let syscalls: HashMap<&str, u64> = records
            .iter()
            .rev()
            .filter_map(|record| Some((record.name.as_deref()?, record.syscall?)))
            .collect();
        let named_stubs = named
            .iter()
            .map(|&(symbol, index)| Ok((symbol, stub_rva(index)? as usize)))
            .collect::<Result<Vec<_>>>()?;
        for &(symbol, stub) in &named_stubs {
            let prefix = symbol.as_bytes().get(..2).unwrap_or_default();
            if !prefix.eq_ignore_ascii_case(b"nt") && !prefix.eq_ignore_ascii_case(b"zw") {
                continue;
            }
            let Some(&number) = syscalls.get(symbol) else {
                continue;
            };
            format.write_syscall_stub(&mut blob[stub..stub + STUB_SIZE as usize], number)?;
        }
        format.patch_ntdll(&mut blob, &named_stubs)?;
    }

    let directory = pod_mut::<ImageExportDirectory>(&mut blob, EXPORT_RVA as usize)?;
    directory.name.set(LE, word(strings_rva)?);
    directory.base.set(LE, 1);
    directory.number_of_functions.set(LE, word(function_count)?);
    directory.number_of_names.set(LE, word(named.len())?);
    directory.address_of_functions.set(LE, word(FUNCTIONS_RVA)?);
    directory.address_of_names.set(LE, word(names_rva)?);
    directory
        .address_of_name_ordinals
        .set(LE, word(ordinals_rva)?);
    let stubs = assignments
        .iter()
        .map(|&(symbol, index)| Ok((symbol, stub_rva(index)?)))
        .collect::<Result<Vec<_>>>()?;
    return Ok((blob, stubs));
}

pub fn map_emu_module<D>(
    uc: &mut Engine<D>,
    catalog: &Catalog,
    format: &dyn ModuleFormat,
    module_name: &str,
    symbols: &BTreeSet<Symbol>,
    module_base: u64,
    modules: &mut EmuModules,
) -> Result<()> {
    let (bytes, stubs) = build_emu_module_blob(catalog, format, module_name, symbols, module_base)?;
    map_bytes(uc, module_base, &bytes)?;
    modules
        .module_bases
        .insert(module_name.to_string(), module_base);
    for (symbol, rva) in stubs {
        let target = module_base + rva;
        if !modules.target_labels.contains_key(&target) || matches!(symbol, Symbol::Name(_)) {
            modules
                .target_labels
                .insert(target, (module_name.to_string(), symbol.clone()));
        }
        modules
            .export_lookup
            .insert((module_base, export_key(symbol)), target);
    }
    return Ok(());
}

pub fn map_emu_windows_modules<D>(
    uc: &mut Engine<D>,
    catalog: &Catalog,
    format: &dyn ModuleFormat,
    import_slots: &SlotMap<ImportKey>,
) -> Result<EmuModules> {
    let arch = format.arch();
    let module_symbols = collect_module_symbols(catalog, import_slots)?;
    let mut modules = EmuModules::default();
    for (module_index, (module_name, symbols)) in module_symbols.iter().enumerate() {
        let module_base = arch.emu_module_base + module_index as u64 * arch.emu_module_stride;
        map_emu_module(
            uc,
            catalog,
            format,
            module_name,
            symbols,
            module_base,
            &mut modules,
        )?;
    }
    for (slot, (module_name, symbol)) in import_slots.iter() {
        let module_base = *modules
            .module_bases
            .get(module_name)
            .ok_or_else(|| error(format!("module not mapped {}", module_name)))?;
        let target = *modules
            .export_lookup
            .get(&(module_base, export_key(symbol)))
            .ok_or_else(|| error(format!("import not mapped {} {}", module_name, symbol)))?;
        write_ptr(uc, arch, slot, target)?;
    }
    return Ok(modules);
}

fn map_bytes<D>(uc: &mut Engine<D>, base: u64, bytes: &[u8]) -> Result<()> {
    uc.mem_map(base, bytes.len() as u64, Permission::ALL)?;
    uc.mem_write(base, bytes)?;
    return Ok(());
}

pub fn new_engine<D>(arch: &Arch, data: D) -> Engine<D> {
    return Engine::new(arch.mode, data);
}

fn map_file_view<D>(
    uc: &mut Engine<D>,
    catalog: &Catalog,
    arch: &Arch,
    image_start: u64,
    image_end: u64,
) -> Result<()> {
    let bytes = Pe::load(Rc::clone(&catalog.ntdll_bytes))?.mapped_image();
    let preferred = arch.emu_file_view_base;
    let base = if image_start < preferred + bytes.len() as u64 && preferred < image_end {
        round_up(image_end, REGION_ALIGNMENT)
    } else {
        preferred
    };
    return map_bytes(uc, base, &bytes);
}
