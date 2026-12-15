pub mod bit32;
pub mod bit64;
pub mod blocks;
pub mod page_trap;
pub mod single_step;
pub mod traps;
pub mod writes;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use x86rc_emu::{Context, Permission, Register};

use crate::api::{self, Handler};
use crate::arch::Arch;
use crate::binary::write_u32;
use crate::catalog::Catalog;
use crate::diagnostics::Diagnostics;
use crate::error::{error, Error, Result};
use crate::imports::bit64::arx::ArxImportDecoder;
use crate::imports::{ImportTarget, Symbol, Targets};
use crate::report::{Event, EventKind, Object};
use crate::windows::bit32::wow64::Bit32Modules;
use crate::windows::bit64::process::Bit64Modules;
use crate::windows::files::FileModel;
use crate::windows::{
    add_export_symbols, handler_key, map_emu_module, round_up, EmuModules, ExportKey, NTDLL,
    PAGE_SIZE,
};

pub type Engine = x86rc_emu::Engine<Tracer>;

pub const HEAP_ALIGNMENT: u64 = 0x10;

pub struct Section {
    pub start: u64,
    pub end: u64,
    pub name: String,
    pub raw_size: u64,
    pub raw_offset: u64,
    pub virtual_size: u64,
}

#[derive(Default)]
pub struct Discovery {
    pub entry_address: u64,
    pub sections: Vec<Section>,
    pub packed_ranges: Vec<(u64, u64, String)>,
    pub loader_exit_ranges: Vec<(u64, u64, String)>,
    pub stack_copy_candidates: HashSet<u64>,
    pub encoded_string_keys: Vec<u32>,
}

fn range_at(ranges: &[(u64, u64, String)], address: u64) -> Option<&(u64, u64, String)> {
    return ranges
        .iter()
        .find(|(start, end, _)| *start <= address && address < *end);
}

impl Discovery {
    pub fn packed_range(&self, address: u64) -> Option<&(u64, u64, String)> {
        return range_at(&self.packed_ranges, address);
    }

    pub fn loader_exit_range(&self, address: u64) -> Option<&(u64, u64, String)> {
        return range_at(&self.loader_exit_ranges, address);
    }
}

#[derive(Default)]
pub struct KnownExports {
    pub fast_call: Option<u64>,
    pub fast_return: Option<u64>,
    pub wow64_transition: Option<u64>,
    pub rtl_unwind: HashSet<u64>,
    pub rtl_unwind_ex: HashSet<u64>,
}

impl KnownExports {
    pub fn new(
        module_bases: &BTreeMap<String, u64>,
        export_lookup: &HashMap<(u64, ExportKey), u64>,
    ) -> KnownExports {
        let ntdll = module_bases.get(NTDLL).copied();
        let find = |name: &str| {
            ntdll.and_then(|base| {
                export_lookup
                    .get(&(base, ExportKey::Name(name.to_string())))
                    .copied()
            })
        };
        let in_any_module = |name: &str| {
            export_lookup
                .iter()
                .filter(|((_, key), _)| matches!(key, ExportKey::Name(export) if export == name))
                .map(|(_, address)| *address)
                .collect()
        };
        return KnownExports {
            fast_call: find("kifastsystemcall"),
            fast_return: find("kifastsystemcallret"),
            wow64_transition: find("wow64transition"),
            rtl_unwind: in_any_module("rtlunwind"),
            rtl_unwind_ex: in_any_module("rtlunwindex"),
        };
    }
}

pub struct Process {
    pub image_start: u64,
    pub image_end: u64,
    pub module_bases: BTreeMap<String, u64>,
    pub module_paths: HashMap<u64, String>,
    pub export_lookup: HashMap<(u64, ExportKey), u64>,
    pub known: KnownExports,
    pub files: FileModel,
    pub last_error: u64,
    pub thread_hidden_from_debugger: bool,
    pub system_affinity_mask: u64,
    pub process_affinity_mask: u64,
    pub thread_affinity_mask: u64,
    pub heap_cursor: u64,
    pub heap_end: u64,
    pub image_heap: (u64, u64),
    pub heap_allocations: HashMap<u64, u64>,
    pub local_allocations: HashSet<u64>,
}

impl Process {
    pub fn new(arch: &Arch) -> Process {
        return Process {
            image_start: 0,
            image_end: 0,
            module_bases: BTreeMap::new(),
            module_paths: HashMap::new(),
            export_lookup: HashMap::new(),
            known: KnownExports::default(),
            files: FileModel::new(arch.file_view_base),
            last_error: 0,
            thread_hidden_from_debugger: false,
            system_affinity_mask: 1,
            process_affinity_mask: 1,
            thread_affinity_mask: 1,
            heap_cursor: arch.emu_heap_base + PAGE_SIZE,
            heap_end: arch.emu_heap_base + arch.emu_heap_size,
            image_heap: (0, 0),
            heap_allocations: HashMap::new(),
            local_allocations: HashSet::new(),
        };
    }
}

#[derive(Default)]
pub struct Unpack {
    pub written_pages: HashSet<u64>,
    pub resolved_import_writes: BTreeMap<u64, u64>,
    pub ordinary_blocks: HashSet<u64>,
    pub stop_reason: Option<usize>,
}

pub struct Syscall {
    pub names: Vec<String>,
    pub handler: Option<Handler>,
}

#[derive(Default)]
pub struct ImportCapture {
    pub targets: Targets,
    pub syscall_catalog: HashMap<u64, Rc<Syscall>>,
    pub arx: Option<ArxImportDecoder>,
}

#[derive(Default)]
pub struct Trace {
    pub events: Vec<Event>,
    pub blocks: u64,
    pub step_area_mapped: bool,
    pub diagnostics: Option<Diagnostics>,
}

pub enum Platform {
    Bit32(bit32::State),
    Bit64(bit64::State),
}

pub struct Tracer {
    pub arch: &'static Arch,
    pub catalog: Rc<Catalog>,
    pub discovery: Discovery,
    pub process: Process,
    pub unpack: Unpack,
    pub imports: ImportCapture,
    pub trace: Trace,
    pub platform: Platform,
    pub failure: Option<Error>,
}

impl Tracer {
    pub fn new(
        arch: &'static Arch,
        catalog: Rc<Catalog>,
        diagnostics: Option<Diagnostics>,
    ) -> Tracer {
        let platform = if arch.bits == 32 {
            Platform::Bit32(bit32::State::default())
        } else {
            Platform::Bit64(bit64::State::default())
        };
        return Tracer {
            arch,
            catalog,
            discovery: Discovery::default(),
            process: Process::new(arch),
            unpack: Unpack::default(),
            imports: ImportCapture::default(),
            trace: Trace {
                diagnostics,
                ..Trace::default()
            },
            platform,
            failure: None,
        };
    }

    pub fn in_module(&self, address: u64) -> bool {
        return self.process.image_start <= address && address < self.process.image_end;
    }

    pub fn image_range(&self) -> (u64, u64) {
        return (self.process.image_start, self.process.image_end);
    }

    pub fn stopped(&self) -> bool {
        return self.unpack.stop_reason.is_some();
    }

    pub fn restored_pages(&self, dirty: &[u64]) -> BTreeSet<u64> {
        let ranges = &self.discovery.packed_ranges;
        let packed = |page: &u64| {
            ranges
                .iter()
                .any(|&(start, end, _)| start < (page + 1) * PAGE_SIZE && page * PAGE_SIZE < end)
        };
        return dirty
            .iter()
            .map(|address| address / PAGE_SIZE)
            .filter(packed)
            .chain(self.unpack.written_pages.iter().copied())
            .collect();
    }

    pub fn restored_ranges(&self, dirty: &[u64]) -> Vec<(u64, u64)> {
        let mut ranges: Vec<(u64, u64)> = self
            .restored_pages(dirty)
            .into_iter()
            .flat_map(|page| {
                self.discovery
                    .packed_ranges
                    .iter()
                    .map(move |&(start, end, _)| {
                        (start.max(page * PAGE_SIZE), end.min((page + 1) * PAGE_SIZE))
                    })
            })
            .filter(|(left, right)| left < right)
            .collect();
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (start, end) in ranges {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        let base = self.process.image_start;
        return merged
            .into_iter()
            .map(|(start, end)| (start - base, end - base))
            .collect();
    }

    pub fn stop_reason(&self) -> Option<&Event> {
        return self
            .unpack
            .stop_reason
            .and_then(|index| self.trace.events.get(index));
    }

    pub fn fail(&mut self, failure: Error) {
        if self.failure.is_none() {
            self.failure = Some(failure);
        }
    }
}

pub fn fail<E: Into<Error>>(uc: &mut Engine, outcome: std::result::Result<(), E>) {
    if let Err(failure) = outcome {
        uc.data_mut().fail(failure.into());
    }
}

pub fn read_register(uc: &Engine, register: Register) -> u64 {
    return uc.reg_read(register).unwrap_or(0);
}

pub fn ip(uc: &Engine) -> u64 {
    read_register(uc, uc.data().arch.ip)
}

pub fn register_state(uc: &Engine, arch: &Arch) -> Object {
    return arch
        .gpr
        .iter()
        .chain([&("rflags", Register::Eflags)])
        .map(|(name, register)| (name.to_string(), read_register(uc, *register).into()))
        .collect();
}

pub fn merge(mut base: Object, extra: Object) -> Object {
    base.extend(extra);
    return base;
}

pub fn is_mapped(uc: &Engine, address: u64) -> bool {
    uc.mem_regions()
        .iter()
        .any(|region| region.begin <= address && address <= region.end)
}

pub fn map_step_area(uc: &mut Engine, permissions: Permission) -> Result<()> {
    let arch = uc.data().arch;
    if !uc.data().trace.step_area_mapped {
        uc.mem_map(arch.step_area, arch.step_size, permissions)?;
        uc.data_mut().trace.step_area_mapped = true;
    }
    return Ok(());
}

pub fn restore_context(uc: &mut Engine, saved: &Option<Context>) {
    if let Some(saved) = saved {
        uc.context_restore(saved);
    }
}

pub fn write_exception_record(uc: &mut Engine, address: u64, code: u64, ip: u64) -> Result<()> {
    let arch = uc.data().arch;
    let information = round_up(12 + 2 * arch.ptr, arch.ptr);
    let mut record = vec![0u8; (information + 15 * arch.ptr) as usize];
    write_u32(&mut record, 0, code)?;
    arch.write_ptr(&mut record, 8 + arch.ptr_len(), ip)?;
    uc.mem_write(address, &record)?;
    return Ok(());
}

pub fn add_event(uc: &mut Engine, kind: EventKind, address: u64, details: Object) {
    let tracer = uc.data_mut();
    let event = Event {
        kind,
        address,
        instruction_count: tracer.trace.blocks,
        details,
    };
    if let Some(diagnostics) = &tracer.trace.diagnostics {
        if let Err(failure) = diagnostics.record(&event) {
            tracer.fail(failure);
        }
    }
    tracer.trace.events.push(event);
}

pub fn stop_event(uc: &mut Engine) {
    let Some(index) = uc.data().trace.events.len().checked_sub(1) else {
        return;
    };
    if let Platform::Bit32(_) = uc.data().platform {
        bit32::trap_flag::close(uc);
    }
    uc.emu_stop();
    uc.data_mut().unpack.stop_reason = Some(index);
}

pub fn stop(uc: &mut Engine, kind: EventKind, address: u64, details: Object) {
    add_event(uc, kind, address, details);
    stop_event(uc);
}

pub fn heap_allocate(uc: &mut Engine, size: u64) -> Result<u64> {
    let size = size.max(1);
    return try_heap_allocate(uc, size)?.ok_or_else(|| {
        error(format!(
            "synthetic heap exhausted allocating 0x{:X} bytes",
            size
        ))
    });
}

pub fn map_image_heap(uc: &mut Engine, start: u64) -> Result<()> {
    let limit = start + uc.data().arch.emu_heap_size;
    let end = uc
        .mem_regions()
        .iter()
        .filter(|region| region.end >= start)
        .map(|region| region.begin.max(start))
        .fold(limit, u64::min);
    if end > start {
        uc.mem_map(start, end - start, Permission::ALL)?;
    }
    let process = &mut uc.data_mut().process;
    process.image_heap = (start, end);
    process.heap_cursor = start;
    process.heap_end = end;
    Ok(())
}

pub fn load_emu_module(uc: &mut Engine, name: &str) -> Result<()> {
    let tracer = uc.data();
    let catalog = Rc::clone(&tracer.catalog);
    let Ok(records) = catalog.exports(name) else {
        return Ok(());
    };
    let mut symbols = BTreeSet::new();
    add_export_symbols(&mut symbols, records)?;
    let arch = tracer.arch;
    let base =
        arch.emu_module_base + tracer.process.module_bases.len() as u64 * arch.emu_module_stride;
    let wow64 = match &tracer.platform {
        Platform::Bit32(state) => Some(state.wow64),
        Platform::Bit64(_) => None,
    };
    let argument_count =
        |symbol: &str| api::bit32::handler(symbol).map(|handler| handler.argument_count);
    let mut modules = EmuModules::default();
    match wow64 {
        Some(wow64) => {
            let format = Bit32Modules {
                wow64,
                argument_count: &argument_count,
            };
            map_emu_module(uc, &catalog, &format, name, &symbols, base, &mut modules)?;
        }
        None => map_emu_module(
            uc,
            &catalog,
            &Bit64Modules,
            name,
            &symbols,
            base,
            &mut modules,
        )?,
    }
    let tracer = uc.data_mut();
    for (target, key) in modules.target_labels {
        let handler = match &key.1 {
            Symbol::Name(name) => api::handler(&tracer.platform, &handler_key(name)),
            Symbol::Ordinal(_) => None,
        };
        tracer
            .imports
            .targets
            .insert(target, Rc::new(ImportTarget { key, handler }));
    }
    let process = &mut tracer.process;
    process.export_lookup.extend(modules.export_lookup);
    process.module_bases.extend(modules.module_bases);
    process.module_paths.insert(base, catalog.module_path(name));
    return Ok(());
}

pub fn try_heap_allocate(uc: &mut Engine, size: u64) -> Result<Option<u64>> {
    let tracer = uc.data_mut();
    let arch = tracer.arch;
    let process = &mut tracer.process;
    let size = size.max(1);
    let span = round_up(size, HEAP_ALIGNMENT);
    let mut address = round_up(process.heap_cursor, HEAP_ALIGNMENT);
    if address.saturating_add(span) > process.heap_end && process.heap_end == process.image_heap.1 {
        address = arch.emu_heap_base + PAGE_SIZE;
        process.heap_end = arch.emu_heap_base + arch.emu_heap_size;
    }
    let end = address.saturating_add(span);
    if end > process.heap_end {
        return Ok(None);
    }
    process.heap_cursor = end;
    process.heap_allocations.insert(address, size);
    uc.mem_write(address, &vec![0; size as usize])?;
    return Ok(Some(address));
}
