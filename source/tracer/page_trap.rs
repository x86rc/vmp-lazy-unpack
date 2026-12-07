use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::rc::Rc;

use x86rc_emu::{Access, InstructionHook, MemoryHook, Permission};

use crate::error::Result;
use crate::tracer::blocks::on_block;
use crate::tracer::single_step::{finish, install_common};
use crate::tracer::{fail, is_mapped, map_step_area, traps, Engine, Platform};
use crate::windows::{round_down, round_up, PAGE_SIZE};

const TIMESTAMP_DELTA: u64 = 43_000_000;

type Trap = (Access, u64, usize, i64);

fn strip_executable(uc: &mut Engine) -> Result<()> {
    let tracer = uc.data();
    let (image_start, image_end) = tracer.image_range();
    let sentinel_page = matches!(tracer.platform, Platform::Bit32(_))
        .then_some(round_down(tracer.arch.return_sentinel, PAGE_SIZE));
    for region in uc.mem_regions() {
        let size = region.end - region.begin + 1;
        let keep = !region.permission.contains(Permission::EXEC)
            || (region.end >= image_start && region.begin < image_end)
            || (sentinel_page == Some(region.begin) && size == PAGE_SIZE);
        if !keep {
            uc.mem_protect(
                region.begin,
                size,
                region.permission.without(Permission::EXEC),
            )?;
        }
    }
    return Ok(());
}

fn protect(uc: &mut Engine) -> Result<()> {
    map_step_area(uc, Permission::READ | Permission::WRITE)?;
    for index in 0..uc.data().discovery.packed_ranges.len() {
        let (start, end, _) = uc.data().discovery.packed_ranges[index];
        let (first, last) = (round_down(start, PAGE_SIZE), round_up(end, PAGE_SIZE));
        if last > first {
            uc.mem_protect(first, last - first, Permission::READ | Permission::WRITE)?;
        }
    }
    return strip_executable(uc);
}

fn block(uc: &mut Engine, address: u64) {
    uc.data_mut().trace.blocks += 1;
    on_block(uc, address);
}

fn dispatch(uc: &mut Engine, (access, address, size, value): Trap) -> Result<()> {
    let fetch = matches!(access, Access::FetchProtected | Access::FetchUnmapped);
    if !fetch || !is_mapped(uc, address) {
        traps::on_invalid_memory(uc, access, address, size, value);
        return Ok(());
    }
    block(uc, address);
    let ip = uc.reg_read(uc.data().arch.ip)?;
    if !uc.data().stopped() && ip == address {
        if uc.data().in_module(address) {
            uc.mem_protect(round_down(address, PAGE_SIZE), PAGE_SIZE, Permission::ALL)?;
        } else {
            traps::on_invalid_memory(uc, access, address, size, value);
        }
    }
    return Ok(());
}

fn exit_points(uc: &Engine) -> BTreeSet<u64> {
    let discovery = &uc.data().discovery;
    let mut points = BTreeSet::from([discovery.entry_address]);
    points.extend(
        discovery
            .crc_loops
            .iter()
            .map(|candidate| candidate.address),
    );
    points.extend(
        discovery
            .decompressors
            .iter()
            .flat_map(|decoders| decoders.candidates.keys().copied()),
    );
    points.extend(discovery.stack_copy_candidates.iter().copied());
    return points;
}

fn set_exits(uc: &mut Engine, points: &BTreeSet<u64>) {
    uc.set_exits(&points.iter().copied().collect::<Vec<_>>());
}

fn set_timestamp(uc: &mut Engine, timestamp: &Cell<u64>, with_processor: bool) {
    let value = timestamp.get() + TIMESTAMP_DELTA;
    timestamp.set(value);
    let arch = uc.data().arch;
    let written = uc
        .reg_write(arch.ax, value & 0xFFFF_FFFF)
        .and_then(|_| uc.reg_write(arch.dx, value >> 32))
        .and_then(|_| {
            if with_processor {
                return uc.reg_write(arch.cx, 0);
            }
            return Ok(());
        });
    fail(uc, written);
}

fn drive(uc: &mut Engine, entry: u64, trap: &RefCell<Option<Trap>>) -> Result<Option<String>> {
    let mut points = exit_points(uc);
    set_exits(uc, &points);
    protect(uc)?;
    let arch = uc.data().arch;
    let mut address = entry;
    while !uc.data().stopped() {
        *trap.borrow_mut() = None;
        if let Err(failure) = uc.emu_start(address, None, None, None) {
            if !uc.data().stopped() {
                let Some(captured) = trap.borrow_mut().take() else {
                    return Ok(Some(failure.to_string()));
                };
                dispatch(uc, captured)?;
            }
        }
        if uc.data().failure.is_some() {
            return Ok(None);
        }
        strip_executable(uc)?;
        address = uc.reg_read(arch.ip)?;
        if !uc.data().stopped() && points.contains(&address) {
            let previous = address;
            block(uc, address);
            address = uc.reg_read(arch.ip)?;
            if !uc.data().stopped() && address == previous {
                points.remove(&previous);
                set_exits(uc, &points);
            }
        }
    }
    return Ok(None);
}

pub fn run(uc: &mut Engine, entry: u64) -> Result<Option<String>> {
    let trap: Rc<RefCell<Option<Trap>>> = Rc::new(RefCell::new(None));
    let timestamp = Rc::new(Cell::new(0u64));
    let mut handles = Vec::new();
    install_common(uc, &mut handles);
    let captured = trap.clone();
    handles.push(uc.add_mem_hook(
        MemoryHook::Invalid,
        1,
        0,
        move |_: &mut Engine, access, address, size, value| {
            *captured.borrow_mut() = Some((access, address, size, value));
            Ok(false)
        },
    ));
    for (instruction, with_processor) in [
        (InstructionHook::Rdtsc, false),
        (InstructionHook::Rdtscp, true),
    ] {
        let timestamp = timestamp.clone();
        handles.push(uc.add_instruction_hook(instruction, move |uc| {
            set_timestamp(uc, &timestamp, with_processor);
            Ok(true)
        }));
    }
    let outcome = drive(uc, entry, &trap);
    finish(uc, handles, outcome)
}
