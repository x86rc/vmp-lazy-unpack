use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Instant;

use object::pe::{
    IMAGE_DIRECTORY_ENTRY_EXCEPTION, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_READ,
    IMAGE_SCN_MEM_WRITE,
};
use serde::Serialize;

use crate::api;
use crate::arch::{for_pe, Arch};
use crate::binary::find_all;
use crate::catalog::Catalog;
use crate::devirt;
use crate::diagnostics::Diagnostics;
use crate::error::{error, Result};
use crate::guest;
use crate::imports::bit32::bootstrap::preserve_import_lookups;
use crate::imports::bit64::arx::ArxImportDecoder;
use crate::imports::static_only::{
    find_static_imports, recover_static_imports, static_import_metadata,
};
use crate::imports::xor::{recover_keys, XorImportDecoder};
use crate::imports::{
    backend_for, console_reconstruction, import_address_metadata, reconstruct_imports, Exceptions,
    ImportKey, ImportRecord, ImportReport, ImportTarget, Reconstruction, SlotMap, Symbol, Targets,
};
use crate::log::console;
use crate::pe::dump::dump_pe;
use crate::pe::Pe;
use crate::report::EventKind;
use crate::tracer::{
    self, bit64, heap_allocate, map_image_heap, Discovery, Engine, KnownExports, Platform, Section,
    Syscall, Tracer,
};
use crate::windows::{
    self, collect_imports, handler_key, round_up, Environment, SetupInput, HOST_PATH, PAGE_SIZE,
};
use crate::x86::REP_MOVSB;

const DEVIRT_SECTION_NAME: [u8; 8] = *b".devirt\0";
const IMPORT_SECTION_NAME: [u8; 8] = *b".idata\0\0";

pub struct Options<'a> {
    pub input: &'a Path,
    pub output: &'a Path,
    pub trace: Option<&'a Path>,
    pub project_root: &'a Path,
    pub arch: &'static Arch,
    pub single_step: bool,
    pub imports_only: bool,
}

fn discover(uc: &mut Engine, pe: &Pe, environment: &Environment) -> Result<()> {
    let image_start = environment.image_start;
    let mut stack_copy_candidates = HashSet::new();
    for section in &pe.sections {
        let section_start = image_start + u64::from(section.virtual_address);
        stack_copy_candidates.extend(
            find_all(pe.section_data(section), &REP_MOVSB)
                .into_iter()
                .map(|offset| section_start + offset as u64),
        );
    }
    let mut sections: Vec<&crate::pe::Section> = pe.sections.iter().collect();
    sections.sort_by_key(|section| section.virtual_address);
    let mut ranges = Vec::new();
    for (index, section) in sections.iter().enumerate() {
        let start = image_start + u64::from(section.virtual_address);
        let end = sections
            .get(index + 1)
            .map_or(environment.image_end, |next| {
                image_start + u64::from(next.virtual_address)
            });
        ranges.push(Section {
            start,
            end,
            name: section.name_text(),
            raw_size: section.size_of_raw_data.into(),
            raw_offset: section.pointer_to_raw_data.into(),
            virtual_size: section.virtual_size.into(),
        });
    }
    let packed_ranges: Vec<(u64, u64, String)> = ranges
        .iter()
        .zip(&sections)
        .filter(|(_, section)| section.size_of_raw_data == 0 && section.virtual_size != 0)
        .map(|(range, _)| (range.start, range.end, range.name.clone()))
        .collect();
    let loader_exit_ranges = ranges
        .iter()
        .zip(&sections)
        .filter(|(range, section)| {
            packed_ranges.is_empty()
                && section.is_executable()
                && !(range.start..range.end).contains(&environment.entry)
        })
        .map(|(range, _)| (range.start, range.end, range.name.clone()))
        .collect();
    uc.data_mut().discovery = Discovery {
        entry_address: environment.entry,
        sections: ranges,
        packed_ranges,
        loader_exit_ranges,
        stack_copy_candidates,
        encoded_string_keys: Vec::new(),
    };
    return Ok(());
}

fn install_environment(
    uc: &mut Engine,
    pe: &Pe,
    environment: Environment,
    input: &Path,
) -> Result<()> {
    let tracer = uc.data_mut();
    let platform = &tracer.platform;
    let targets: Targets = environment
        .modules
        .target_labels
        .into_iter()
        .map(|(address, key)| {
            let handler = match &key.1 {
                Symbol::Name(name) => api::handler(platform, &handler_key(name)),
                Symbol::Ordinal(_) => None,
            };
            (address, Rc::new(ImportTarget { key, handler }))
        })
        .collect();
    if let Platform::Bit64(state) = &mut tracer.platform {
        let directory = pe.directory(IMAGE_DIRECTORY_ENTRY_EXCEPTION)?;
        state.trap_flag = bit64::trap_flag::TrapFlag::new(
            environment.image_start,
            (directory.virtual_address.into(), directory.size.into()),
        );
        tracer.imports.arx = Some(ArxImportDecoder::new(
            environment.image_start,
            environment.image_end,
            &targets,
        ));
    }
    if let Platform::Bit32(state) = &mut tracer.platform {
        state.wow64 = environment.wow64;
    }
    tracer.imports.targets = targets;
    let process = &mut tracer.process;
    process.image_start = environment.image_start;
    process.image_end = environment.image_end;
    process.known = KnownExports::new(
        &environment.modules.module_bases,
        &environment.modules.export_lookup,
    );
    process.export_lookup = environment.modules.export_lookup;
    process.module_paths = environment
        .modules
        .module_bases
        .iter()
        .map(|(name, base)| (*base, tracer.catalog.module_path(name)))
        .collect();
    process
        .module_paths
        .insert(environment.image_start, input.display().to_string());
    process
        .module_paths
        .insert(0, environment.process_image.path.clone());
    if environment.is_dll {
        process
            .module_paths
            .insert(tracer.arch.host_image_base, HOST_PATH.to_string());
    }
    process.module_bases = environment.modules.module_bases;
    return Ok(());
}

fn import_report(uc: &Engine, import_slots: &SlotMap<ImportKey>) -> Result<ImportReport> {
    let tracer = uc.data();
    let arch = tracer.arch;
    let image_base = tracer.process.image_start;
    let record = |key: &ImportKey, slot: u64, emu_address: u64| {
        ImportRecord::from_key(key, slot - image_base, Some(emu_address))
    };
    let mut target_to_key: HashMap<u64, ImportKey> = tracer
        .imports
        .targets
        .iter()
        .map(|(address, target)| (*address, target.key.clone()))
        .collect();
    let mut resolved: Vec<ImportRecord> = Vec::new();
    for (slot, address) in &tracer.unpack.resolved_import_writes {
        let target = tracer
            .imports
            .targets
            .get(address)
            .ok_or_else(|| error(format!("unknown import target 0x{:X}", address)))?;
        resolved.push(record(&target.key, *slot, *address));
    }
    let mut slots: Vec<(u64, &ImportKey)> = import_slots.iter().collect();
    slots.sort_unstable_by_key(|(slot, _)| *slot);
    let mut bootstrap = Vec::with_capacity(slots.len());
    for (slot, key) in slots {
        let (module, symbol) = key;
        let base = tracer
            .process
            .module_bases
            .get(module)
            .copied()
            .ok_or_else(|| error(format!("unknown module {}", module)))?;
        let target = tracer
            .process
            .export_lookup
            .get(&(base, windows::export_key(symbol)))
            .copied()
            .ok_or_else(|| error(format!("export missing for {} {}", module, symbol)))?;
        bootstrap.push(record(key, slot, target));
        target_to_key.insert(target, key.clone());
    }
    let mut recovered: Vec<ImportRecord> = Vec::new();
    for section in &tracer.discovery.sections {
        let data = uc.mem_read_as_vec(section.start, (section.end - section.start) as usize)?;
        for offset in (0..data.len().saturating_sub(arch.ptr_len() - 1)).step_by(arch.ptr_len()) {
            let target = arch.read_ptr(&data, offset)?;
            let Some(key) = target_to_key.get(&target) else {
                continue;
            };
            let slot = section.start + offset as u64;
            if tracer.unpack.resolved_import_writes.contains_key(&slot)
                || import_slots.contains_key(slot)
            {
                continue;
            }
            recovered.push(record(key, slot, target));
        }
    }
    if let Platform::Bit32(_) = tracer.platform {
        let bootstrap_keys: HashSet<ImportKey> = bootstrap.iter().map(ImportRecord::key).collect();
        let candidates: HashSet<u64> = recovered.iter().map(|record| record.slot_rva).collect();
        for scanned in std::mem::take(&mut recovered) {
            let slot_va = image_base + scanned.slot_rva;
            // A lone stub-address-shaped dword inside restored code or data is almost always a
            // coincidence, real import tables are contiguous runs of slots.
            let contiguous = candidates.contains(&(scanned.slot_rva + arch.ptr))
                || scanned
                    .slot_rva
                    .checked_sub(arch.ptr)
                    .is_some_and(|previous| candidates.contains(&previous))
                || tracer
                    .unpack
                    .resolved_import_writes
                    .keys()
                    .any(|written| {
                        written.abs_diff(slot_va) == arch.ptr
                    });
            if bootstrap_keys.contains(&scanned.key()) {
                recovered.push(scanned);
            } else if contiguous
                && tracer
                    .discovery
                    .packed_ranges
                    .iter()
                    .any(|(start, end, _)| *start <= slot_va && slot_va + arch.ptr <= *end)
            {
                resolved.push(scanned);
            }
        }
    }
    let arx = tracer
        .imports
        .arx
        .as_ref()
        .filter(|arx| !arx.observations.is_empty());
    let image = uc.mem_read_as_vec(image_base, (tracer.process.image_end - image_base) as usize)?;
    let bootstrap_modules: BTreeSet<&str> =
        import_slots.iter().map(|(_, key)| key.0.as_str()).collect();
    let decoder = XorImportDecoder {
        image_base,
        module_bases: &tracer.process.module_bases,
        export_lookup: Some(&tracer.process.export_lookup),
        catalog: &tracer.catalog,
        string_keys: &tracer.discovery.encoded_string_keys,
        bootstrap_modules: &bootstrap_modules,
        arch,
        require_initialized: false,
    };
    let mut encoded = decoder.recover(&image)?.imports;
    if let Some(arx) = arx.filter(|_| encoded.is_empty()) {
        encoded = arx.recover(&image, &tracer.imports.targets)?;
    }
    return Ok(ImportReport {
        image_base,
        bootstrap_iat: bootstrap,
        resolved_imports: resolved,
        recovered_iat: recovered,
        encoded_imports: encoded,
    });
}

fn emulate(uc: &mut Engine, entry: u64, single_step: bool) -> Result<Option<String>> {
    if single_step {
        return tracer::single_step::run(uc, entry);
    }
    return tracer::page_trap::run(uc, entry);
}

fn ensure_arch(pe: &Pe, arch: &Arch) -> Result<()> {
    let actual = for_pe(pe).map_err(|_| error("unsupported binary format"))?;
    if actual.bits != arch.bits {
        return Err(error(if actual.bits == 64 {
            "binary is windows 64 bit remove --32bit"
        } else {
            "binary is windows 32 bit use --32bit"
        }));
    }
    return Ok(());
}

fn export(output: &Path, rebuilt: &Pe, metadata: &impl Serialize) -> Result<()> {
    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(output, rebuilt.data.as_slice())?;
    let mut metadata_path = output.as_os_str().to_owned();
    metadata_path.push(".imports.json");
    fs::write(metadata_path, serde_json::to_string_pretty(metadata)?)?;
    return Ok(());
}

fn write_devirt_section(uc: &Engine, pe: Pe) -> Result<Pe> {
    let tracer = uc.data();
    let arch = tracer.arch;
    let process = &tracer.process;
    let (start, limit) = process.image_heap;
    let mut end = start;
    for section in &pe.sections {
        let data = pe.section_data(section);
        for offset in (0..data.len().saturating_sub(arch.ptr_len() - 1)).step_by(arch.ptr_len()) {
            let value = arch.read_ptr(data, offset)?;
            if !(start..limit).contains(&value) {
                continue;
            }
            if let Some(size) = process.heap_allocations.get(&value) {
                end = end.max(value + size);
            }
        }
    }
    if end == start {
        return Ok(pe);
    }
    if start != pe.optional_header.image_base + pe.next_section_rva()? {
        console("loader data left outside the image");
        return Ok(pe);
    }
    let content = uc.mem_read_as_vec(start, (end - start) as usize)?;
    let characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
    pe.append_section(DEVIRT_SECTION_NAME, &content, characteristics)?
        .append_section(IMPORT_SECTION_NAME, &[], characteristics)
}

fn rebuild(
    uc: &Engine,
    pe: &Pe,
    report: &ImportReport,
    options: &Options,
    mapped_start: u64,
) -> Result<Reconstruction> {
    let arch = options.arch;
    let tracer = uc.data();
    let ranges = tracer.restored_ranges(&uc.mem_dirty_pages());
    let dumped = dump_pe(
        |address, buffer| Ok(uc.mem_read(address, buffer)?),
        mapped_start,
    )?;
    let original = Pe::load(Rc::clone(&dumped.data));
    let mut dumped = write_devirt_section(uc, dumped)?;
    if arch.bits == 32 {
        dumped = preserve_import_lookups(dumped, pe)?;
    }
    let (rebuilt, reconstruction) = reconstruct_imports(
        backend_for(arch),
        dumped,
        report,
        &ranges,
        Some(&tracer.imports.targets),
    )?;
    let metadata = import_address_metadata(&rebuilt, report, &reconstruction)?;
    export(options.output, &rebuilt, &metadata)?;
    let written =
        original.and_then(|original| devirt::export(uc, options.output, &original, &rebuilt));
    if let Err(failure) = written {
        console(&format!("devirt output failed {}", failure.0));
    }
    return Ok(reconstruction);
}

fn start(
    options: &Options,
    pe: &Pe,
    catalog: &Rc<Catalog>,
    name: &str,
    import_slots: &SlotMap<ImportKey>,
) -> Result<(Engine, u64)> {
    let arch = options.arch;
    let tracer = Tracer::new(
        arch,
        catalog.clone(),
        options.trace.map(Diagnostics::create).transpose()?,
    );
    let path = options.input.display().to_string();
    let input = SetupInput {
        pe,
        catalog,
        import_slots,
        name,
        path: &path,
    };
    let (mut uc, environment) = if arch.bits == 32 {
        let mut uc = windows::bit32::process::create_engine(catalog, tracer)?;
        let argument_count =
            |symbol: &str| api::bit32::handler(symbol).map(|handler| handler.argument_count);
        let environment = windows::bit32::process::setup(&mut uc, &input, &argument_count)?;
        (uc, environment)
    } else {
        let mut uc = windows::bit64::process::create_engine(tracer);
        let environment = windows::bit64::process::setup(&mut uc, &input)?;
        (uc, environment)
    };
    let next_section = pe.optional_header.image_base + pe.next_section_rva()?;
    map_image_heap(&mut uc, round_up(next_section, PAGE_SIZE))?;
    console("running trace");
    let setup_finished = Instant::now();
    let mapped_start = environment.image_start;
    discover(&mut uc, pe, &environment)?;
    install_environment(&mut uc, pe, environment, options.input)?;
    if arch.bits == 32 {
        windows::bit32::process::initialize_tls(&mut uc, pe, heap_allocate)?;
    }
    let tracer = uc.data_mut();
    tracer.process.files.add_file(name, Rc::clone(&pe.data));
    tracer.discovery.encoded_string_keys = recover_keys(&pe.data);
    tracer
        .process
        .files
        .add_file(windows::NTDLL, Rc::clone(&catalog.ntdll_bytes));
    if let Some(ntdll64) = &catalog.wow64_ntdll_bytes {
        tracer
            .process
            .files
            .add_file(windows::NTDLL64, Rc::clone(ntdll64));
    }
    let syscalls = catalog
        .syscall_catalog()?
        .into_iter()
        .map(|(number, names)| {
            let handler = names
                .first()
                .and_then(|name| api::handler(&tracer.platform, &handler_key(name)));
            (number, Rc::new(Syscall { names, handler }))
        })
        .collect();
    tracer.imports.syscall_catalog = syscalls;
    console(&format!(
        "finished in {:.1} seconds",
        setup_finished.elapsed().as_secs_f64()
    ));
    return Ok((uc, mapped_start));
}

fn is_text_entrypoint(pe: &Pe) -> bool {
    let entry = u64::from(pe.optional_header.address_of_entry_point);
    let code = pe.sections.iter().find(|section| {
        section.is_executable() && section.characteristics & IMAGE_SCN_MEM_READ.0 != 0
    });
    return code.is_some_and(|section| {
        u64::from(section.virtual_address) <= entry && entry < section.end_rva()
    });
}

fn emulate_to_entry(
    options: &Options,
    pe: &Pe,
    catalog: &Rc<Catalog>,
) -> Result<(Engine, u64, ImportReport)> {
    let image_base = pe.optional_header.image_base;
    let entry = windows::entry_point(pe);
    let image_end = image_base + pe.image_size();
    if !(image_base <= entry && entry < image_end) {
        return Err(error("entry outside image"));
    }
    let name = options
        .input
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_default();
    console(&format!("loaded {} entry 0x{:x}", name, entry));
    if is_text_entrypoint(pe) {
        return Err(error("entrypoint outside vm"));
    }
    let import_slots = collect_imports(pe)?;
    let (mut uc, mapped_start) = start(options, pe, catalog, &name, &import_slots)?;
    let entry_started = Instant::now();
    console("emulating unpacker");
    let failure = emulate(&mut uc, entry, options.single_step)?;
    let stop_reason = uc.data().stop_reason();
    let reached =
        stop_reason.is_some_and(|event| event.kind == EventKind::EmulationReachedUnpackedEntry);
    if failure.is_some() || !reached {
        let reason = stop_reason.map_or("no_stop".to_string(), |event| event.kind.name());
        return Err(error(format!(
            "unpack failed {}",
            failure.unwrap_or(reason)
        )));
    }
    console(&format!(
        "entrypoint reached in {:.1} seconds",
        entry_started.elapsed().as_secs_f64()
    ));
    let report = import_report(&uc, &import_slots)?;
    return Ok((uc, mapped_start, report));
}

fn recover_emulated_imports(options: &Options, mut pe: Pe, catalog: &Rc<Catalog>) -> Result<()> {
    let (uc, _, report) = emulate_to_entry(options, &pe, catalog)?;
    let arch = options.arch;
    let slots = report
        .encoded_imports
        .iter()
        .map(|record| record.slot_rva)
        .chain(report.resolved_imports.iter().map(|record| record.slot_rva));
    for slot in slots {
        let offset = pe.file_offset(slot, arch.ptr)?;
        let value = guest::read_ptr(&uc, arch, report.image_base + slot)?;
        arch.write_ptr(pe.data_mut(), offset, value)?;
    }
    let ranges: Vec<(u64, u64)> = pe
        .sections
        .iter()
        .map(|section| (u64::from(section.virtual_address), section.end_rva()))
        .collect();
    let evidence = ImportReport {
        recovered_iat: Vec::new(),
        ..report
    };
    let (rebuilt, reconstruction) = reconstruct_imports(
        backend_for(arch),
        pe,
        &evidence,
        &ranges,
        Some(&uc.data().imports.targets),
    )?;
    let metadata = import_address_metadata(&rebuilt, &evidence, &reconstruction)?;
    export(options.output, &rebuilt, &metadata)?;
    console_reconstruction(&reconstruction);
    return Ok(());
}

fn unpack(options: &Options, pe: &Pe, catalog: &Rc<Catalog>) -> Result<()> {
    let (uc, mapped_start, report) = emulate_to_entry(options, pe, catalog)?;
    if uc.data().discovery.packed_ranges.is_empty() {
        return Err(error("file not packed"));
    }
    console("rebuilding binary");
    let reconstruction = rebuild(&uc, pe, &report, options, mapped_start)
        .map_err(|failure| error(format!("export failed {}", failure.0)))?;
    console("export complete");
    console_reconstruction(&reconstruction);
    match reconstruction.exceptions {
        Exceptions::Cleared => console("exception directory cleared"),
        Exceptions::Repaired { dropped } if dropped != 0 => {
            console(&format!("exception entries dropped {}", dropped))
        }
        Exceptions::Repaired { .. } => {}
    }
    return Ok(());
}

fn recover_imports(options: &Options, pe: Pe, catalog: &Rc<Catalog>) -> Result<()> {
    let recovered = find_static_imports(&pe, catalog, options.arch)?;
    if recovered.imports.is_empty() {
        return recover_emulated_imports(options, pe, catalog);
    }
    let (rebuilt, reconstruction) = recover_static_imports(pe, options.arch, &recovered)?;
    let metadata = static_import_metadata(&rebuilt, &recovered, &reconstruction)?;
    export(options.output, &rebuilt, &metadata)?;
    console_reconstruction(&reconstruction);
    return Ok(());
}

pub fn run(options: &Options) -> Result<()> {
    let started = Instant::now();
    let bytes = fs::read(options.input)?;
    let pe = if options.imports_only {
        Pe::parse(bytes)?
    } else {
        Pe::load(bytes)?
    };
    ensure_arch(&pe, options.arch)?;
    let mut catalog = Catalog::open(options.project_root, options.arch)?;
    catalog.add_local_modules(&pe, options.input)?;
    let catalog = Rc::new(catalog);
    if options.imports_only {
        recover_imports(options, pe, &catalog)?;
    } else {
        unpack(options, &pe, &catalog)?;
    }
    console(&format!(
        "{:.1} seconds elapsed",
        started.elapsed().as_secs_f64()
    ));
    return Ok(());
}

pub fn project_root() -> PathBuf {
    return PathBuf::from(env!("CARGO_MANIFEST_DIR"));
}
