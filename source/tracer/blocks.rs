use serde_json::json;
use x86rc_emu::Register;

use crate::accelerate::crc::visit_crc_probe;
use crate::accelerate::crc_legacy::{accelerate_crc, CrcAcceleration};
use crate::api::{emulate_import, import_stack_bytes, ApiResult, Call, Handler};
use crate::arch::Arch;
use crate::error::Result;
use crate::guest::read_ptr;
use crate::imports::ImportTarget;
use crate::report::{hex, to_object, EventKind};
use crate::tracer::writes::record_image_write;
use crate::tracer::{add_event, bit32, bit64, fail, merge, read_register, stop, Engine, Platform};
use crate::windows::PAGE_SIZE;
use crate::x86::{DIRECTION_FLAG, REP_MOVSB, TRAP_FLAG, WOW64_CODE_SELECTOR};

const ORDINARY_LIMIT: usize = 32768;

pub fn is_interesting(uc: &Engine, address: u64) -> bool {
    let tracer = uc.data();
    let discovery = &tracer.discovery;
    return !tracer.in_module(address)
        || address == discovery.entry_address
        || discovery.crc_loops.contains(address)
        || discovery.is_decoder(address)
        || tracer.imports.targets.contains_key(&address)
        || discovery.packed_range(address).is_some()
        || (discovery.stack_copy_candidates.contains(&address) && is_stack_copy(uc, address));
}

fn inside_stack(arch: &Arch, count: u64, source: u64, destination: u64) -> bool {
    let inside = |pointer: u64| {
        arch.stack_base <= pointer && pointer <= arch.stack_base + arch.stack_size - count
    };
    return (1..=arch.stack_size).contains(&count) && inside(source) && inside(destination);
}

fn is_stack_copy(uc: &Engine, address: u64) -> bool {
    let arch = uc.data().arch;
    let mut code = [0u8; 2];
    if uc.mem_read(address, &mut code).is_err() || code != REP_MOVSB {
        return false;
    }
    return read_register(uc, Register::Eflags) & (TRAP_FLAG | DIRECTION_FLAG) == 0
        && !(arch.bits == 32 && read_register(uc, Register::Cs) == WOW64_CODE_SELECTOR)
        && inside_stack(
            arch,
            read_register(uc, arch.cx),
            read_register(uc, arch.si),
            read_register(uc, arch.di),
        );
}

pub fn on_block(uc: &mut Engine, address: u64) {
    if let Platform::Bit32(_) = uc.data().platform {
        if bit32::special_block(uc, address) {
            return;
        }
    }
    let handled = match uc.data().platform {
        Platform::Bit64(_) => bit64::trap_flag::on_block(uc, address),
        Platform::Bit32(_) => bit32::trap_flag::on_block(uc, address),
    };
    if handled {
        return;
    }
    let tracer = uc.data();
    if tracer.unpack.ordinary_blocks.contains(&address) || check_restored_entry(uc, address) {
        return;
    }
    if accelerate(uc, address) {
        return;
    }
    if let Some(target) = uc.data().imports.targets.get(&address).cloned() {
        emulate_stub(uc, address, &target);
        return;
    }
    if !uc.data().in_module(address) {
        stop(
            uc,
            EventKind::ModuleExit,
            address,
            to_object(json!({ "target": address })),
        );
        return;
    }
    let tracer = uc.data_mut();
    if tracer.unpack.ordinary_blocks.len() < ORDINARY_LIMIT && !tracer.discovery.is_special(address)
    {
        tracer.unpack.ordinary_blocks.insert(address);
    }
}

fn check_restored_entry(uc: &mut Engine, address: u64) -> bool {
    let tracer = uc.data();
    let Some((start, end, name)) = tracer.discovery.packed_range(address) else {
        return false;
    };
    let observed = tracer.unpack.written_pages.contains(&(address / PAGE_SIZE));
    let kind = if observed {
        EventKind::EmulationReachedUnpackedEntry
    } else {
        EventKind::UnrestoredCodeEntry
    };
    let details = to_object(json!({
        "section": name,
        "observed_write": observed,
        "at_pe_entry": address == tracer.discovery.entry_address,
        "first_block": tracer.trace.blocks == 1,
        "block_count": tracer.trace.blocks,
        "section_start": hex(*start),
        "section_end": hex(*end),
        "section_header": tracer.discovery.sections.iter().find(|section| section.start == *start).map(|section| json!({ "raw_size": section.raw_size, "raw_offset": section.raw_offset, "virtual_size": section.virtual_size })),
        "written_page_count": tracer.unpack.written_pages.len(),
    }));
    stop(uc, kind, address, details);
    return true;
}

fn accelerate(uc: &mut Engine, address: u64) -> bool {
    if uc.data().discovery.is_decoder(address) && try_decompress(uc, address) {
        return true;
    }
    if uc.data().discovery.stack_copy_candidates.contains(&address) && try_stack_copy(uc, address) {
        return true;
    }
    let Some(candidate) = uc.data().discovery.crc_loops.get(address).cloned() else {
        return false;
    };
    let tracer = uc.data();
    let arch = tracer.arch;
    let (image_start, image_end) = tracer.image_range();
    let views = file_views(uc);
    let outcome = accelerate_crc(
        uc,
        arch,
        address,
        &candidate,
        image_start,
        image_end,
        &views,
    );
    return report_crc(uc, address, outcome);
}

fn file_views(uc: &Engine) -> Vec<(u64, u64)> {
    return uc
        .data()
        .process
        .files
        .views()
        .iter()
        .map(|view| (view.base, view.base + view.size))
        .collect();
}

fn report_crc(uc: &mut Engine, address: u64, outcome: Result<Option<CrcAcceleration>>) -> bool {
    match outcome {
        Ok(Some(acceleration)) => {
            let details = to_object(&acceleration);
            add_event(uc, EventKind::DiscoveredCrcAccelerated, address, details);
        }
        Ok(None) => {}
        Err(failure) => {
            stop(
                uc,
                EventKind::DiscoveredCrcError,
                address,
                to_object(json!({ "error": failure.0 })),
            );
            return true;
        }
    }
    return false;
}

pub fn on_crc_probe(uc: &mut Engine, address: u64) {
    let tracer = uc.data_mut();
    let arch = tracer.arch;
    let (image_start, image_end) = tracer.image_range();
    let mut probe = tracer
        .unpack
        .crc_probes
        .remove(&address)
        .unwrap_or_default();
    let views = file_views(uc);
    let outcome = visit_crc_probe(uc, arch, &mut probe, image_start, image_end, &views);
    uc.data_mut().unpack.crc_probes.insert(address, probe);
    report_crc(uc, address, outcome);
}

fn try_decompress(uc: &mut Engine, address: u64) -> bool {
    let discovery = &mut uc.data_mut().discovery;
    let Some(mut decoders) = discovery.decompressors.take() else {
        return false;
    };
    let ranges = std::mem::take(&mut discovery.packed_ranges);
    let tracer = uc.data();
    let (image_start, image_end) = tracer.image_range();
    let (decompression, reason) = decoders.try_decode(uc, address, image_start, image_end, &ranges);
    let discovery = &mut uc.data_mut().discovery;
    discovery.decompressors = Some(decoders);
    discovery.packed_ranges = ranges;
    if let Some(reason) = reason {
        add_event(
            uc,
            EventKind::LzmaFallback,
            address,
            to_object(json!({ "reason": reason })),
        );
    }
    let Some(decompression) = decompression else {
        return false;
    };
    record_image_write(
        uc,
        decompression.destination,
        decompression.uncompressed_size,
        0,
    );
    add_event(
        uc,
        EventKind::LzmaAccelerated,
        address,
        to_object(&decompression),
    );
    return true;
}

fn try_stack_copy(uc: &mut Engine, address: u64) -> bool {
    return match stack_copy(uc, address) {
        Ok(copied) => copied,
        Err(failure) => {
            uc.data_mut().fail(failure);
            true
        }
    };
}

fn stack_copy(uc: &mut Engine, address: u64) -> Result<bool> {
    let arch = uc.data().arch;
    if uc.mem_read_as_vec(address, 2)? != REP_MOVSB {
        return Ok(false);
    }
    let count = uc.reg_read(arch.cx)?;
    let source = uc.reg_read(arch.si)?;
    let destination = uc.reg_read(arch.di)?;
    if uc.reg_read(Register::Eflags)? & DIRECTION_FLAG != 0
        || !inside_stack(arch, count, source, destination)
    {
        return Ok(false);
    }
    let data = if source < destination && destination < source + count {
        let prefix = uc.mem_read_as_vec(source, (destination - source) as usize)?;
        prefix
            .iter()
            .copied()
            .cycle()
            .take(count as usize)
            .collect()
    } else {
        uc.mem_read_as_vec(source, count as usize)?
    };
    uc.mem_write(destination, &data)?;
    uc.reg_write(arch.si, source + count)?;
    uc.reg_write(arch.di, destination + count)?;
    uc.reg_write(arch.cx, 0)?;
    uc.reg_write(arch.ip, address + 2)?;
    return Ok(true);
}

fn emulate_stub(uc: &mut Engine, address: u64, target: &ImportTarget) {
    let arch = uc.data().arch;
    let label = target.label();
    let reply = match emulate_import(
        uc,
        target.handler,
        Some(Register::Rcx),
        Call {
            arch,
            argument_base: None,
        },
    ) {
        Ok(reply) => reply,
        Err(failure) => {
            stop(
                uc,
                EventKind::ImportStubError,
                address,
                to_object(json!({ "import_name": label, "error": failure.0 })),
            );
            return;
        }
    };
    let result = reply.result.value();
    let mut base = to_object(
        json!({ "import_name": label, "target": address, "action": "stub", "transfer": "block_entry" }),
    );
    let Some(result) = result else {
        let kind = if let ApiResult::HardError = reply.result {
            EventKind::GuestHardError
        } else {
            EventKind::UnknownImport
        };
        stop(uc, kind, address, merge(base, reply.details));
        return;
    };
    base.insert("result".to_string(), result.into());
    add_event(
        uc,
        EventKind::ImportStub,
        address,
        merge(base, reply.details),
    );
    let outcome = return_from_stub(uc, target.handler, result);
    fail(uc, outcome);
}

fn return_from_stub(uc: &mut Engine, handler: Option<Handler>, result: u64) -> Result<()> {
    let tracer = uc.data();
    let arch = tracer.arch;
    let extra = import_stack_bytes(&tracer.platform, handler);
    let sp = uc.reg_read(arch.sp)?;
    let return_address = read_ptr(uc, arch, sp)?;
    uc.reg_write(arch.ax, result)?;
    uc.reg_write(arch.sp, sp + arch.ptr + extra)?;
    uc.reg_write(arch.ip, return_address)?;
    return Ok(());
}
