use object::pe::ImageRuntimeFunctionEntry;
use object::{pod, LittleEndian as LE};
use serde_json::json;
use x86rc_emu::{Context, Permission, Register};

use crate::arch::{BIT64, GPR64, XMM};
use crate::binary::{read_u32, read_u64, write_u32, write_u64};
use crate::error::{error, Result};
use crate::guest;
use crate::report::{to_object, EventKind, Object};
use crate::tracer::traps::{
    clear_trap_flag, dispatch_event, return_event, single_step_trap, unsupported_event,
};
use crate::tracer::{
    add_event, fail, map_step_area, restore_context, stop, write_exception_record, Engine, Platform,
};
use crate::windows::constants::STATUS_SINGLE_STEP;
use crate::windows::round_up;
use crate::x86::TRAP_FLAG;

const CONTEXT_SIZE: usize = 0x4D0;
const AREA_CONTEXT: u64 = BIT64.step_area + 0x1000;
const AREA_RECORD: u64 = BIT64.step_area + 0x2000;
const AREA_DISPATCHER: u64 = BIT64.step_area + 0x2100;
const AREA_RETURN: u64 = BIT64.step_area + 0x3000;

fn context_registers() -> impl Iterator<Item = &'static Register> {
    GPR64.iter().chain([&Register::Rip])
}

#[derive(Default)]
pub struct TrapFlag {
    pub base: u64,
    pub directory: (u64, u64),
    pub active: bool,
    saved: Option<Context>,
    original: Vec<u8>,
    original_rip: u64,
    establisher: u64,
    function_range: (u64, u64),
    handler_data: u64,
}

impl TrapFlag {
    pub fn new(base: u64, directory: (u64, u64)) -> TrapFlag {
        return TrapFlag {
            base,
            directory,
            ..TrapFlag::default()
        };
    }
}

fn trap_flag<'a>(uc: &'a Engine) -> &'a TrapFlag {
    let Platform::Bit64(state) = &uc.data().platform else {
        unreachable!("64-bit trap flag on a 32-bit process");
    };
    return &state.trap_flag;
}

fn trap_flag_mut<'a>(uc: &'a mut Engine) -> &'a mut TrapFlag {
    let Platform::Bit64(state) = &mut uc.data_mut().platform else {
        unreachable!("64-bit trap flag on a 32-bit process");
    };
    return &mut state.trap_flag;
}

pub fn interrupt(uc: &mut Engine, number: u32) {
    let active = trap_flag(uc).active;
    let Some((rip, flags)) = single_step_trap(uc, number, active) else {
        return;
    };
    if let Err(failure) = start(uc, rip, flags) {
        unsupported_event(uc, rip, failure.0);
    }
}

fn start(uc: &mut Engine, rip: u64, flags: u64) -> Result<()> {
    let flag = trap_flag(uc);
    let (base, (rva, size)) = (flag.base, flag.directory);
    if size == 0 || size % 12 != 0 || size > 12 * 1_000_000 {
        return Err(error("invalid exception directory"));
    }
    let table = uc.mem_read_as_vec(base + rva, size as usize)?;
    let functions = pod::slice_from_all_bytes::<ImageRuntimeFunctionEntry>(&table)
        .map_err(|_| error("invalid exception directory"))?;
    let offset = rip.wrapping_sub(base);
    let mut matches = functions.iter().enumerate().filter(|(_, function)| {
        u64::from(function.begin_address.get(LE)) <= offset
            && offset < u64::from(function.end_address.get(LE))
    });
    let (Some((index, function)), None) = (matches.next(), matches.next()) else {
        return Err(error("single step function missing or ambiguous"));
    };
    let [begin, end, unwind] = [
        function.begin_address,
        function.end_address,
        function.unwind_info_address_or_data,
    ]
    .map(|field| u64::from(field.get(LE)));
    let mut header = [0u8; 4];
    uc.mem_read(base + unwind, &mut header)?;
    let [version_flags, prologue, count, frame] = header;
    if version_flags & 7 != 1 || !matches!(version_flags >> 3, 1 | 3) {
        return Err(error("unsupported single step handler"));
    }
    let frame_register = usize::from(frame & 15);
    if ![3, 5, 6, 7, 12, 13, 14, 15].contains(&frame_register)
        || rip - base < begin + u64::from(prologue)
    {
        return Err(error("unsupported single step frame"));
    }
    let establisher = uc
        .reg_read(GPR64[frame_register])?
        .wrapping_sub(u64::from(frame >> 4) * 16);
    let tail = base + unwind + 4 + round_up(u64::from(count), 2) * 2;
    let handler = base + guest::read_u32(uc, tail)?;
    if !uc.data().in_module(handler) {
        return Err(error("exception handler outside image"));
    }
    map_step_area(uc, Permission::ALL)?;
    let mut blob = vec![0u8; CONTEXT_SIZE];
    write_u32(&mut blob, 0x30, 0x10_001F)?;
    write_u32(&mut blob, 0x34, uc.reg_read(Register::Mxcsr)?)?;
    write_u32(&mut blob, 0x44, flags)?;
    for (index, register) in context_registers().enumerate() {
        write_u64(&mut blob, 0x78 + index * 8, uc.reg_read(*register)?)?;
    }
    for (index, register) in XMM.iter().enumerate() {
        blob[0x1A0 + index * 16..0x1B0 + index * 16]
            .copy_from_slice(&uc.reg_read_long(*register)?[..16]);
    }
    uc.mem_write(AREA_CONTEXT, &blob)?;
    write_exception_record(uc, AREA_RECORD, STATUS_SINGLE_STEP, rip)?;
    let dispatch: Vec<u8> = [
        rip,
        base,
        base + rva + index as u64 * 12,
        establisher,
        0,
        AREA_CONTEXT,
        handler,
        tail + 4,
        0,
        0,
    ]
    .into_iter()
    .flat_map(u64::to_le_bytes)
    .collect();
    uc.mem_write(AREA_DISPATCHER, &dispatch)?;
    let saved = uc.context_save();
    let state = trap_flag_mut(uc);
    state.saved = Some(saved);
    state.original = blob;
    state.original_rip = rip;
    state.establisher = establisher;
    state.function_range = (base + begin, base + end);
    state.handler_data = tail + 4;
    state.active = true;
    let stack = BIT64.step_area + BIT64.step_size - 0x108;
    guest::write_u64(uc, stack, AREA_RETURN)?;
    let registers = [
        (Register::Rcx, AREA_RECORD),
        (Register::Rdx, establisher),
        (Register::R8, AREA_CONTEXT),
        (Register::R9, AREA_DISPATCHER),
        (Register::Rsp, stack),
        (Register::Eflags, flags & !TRAP_FLAG),
        (Register::Rip, handler),
    ];
    for (register, value) in registers {
        uc.reg_write(register, value)?;
    }
    dispatch_event(uc, rip, handler, establisher);
    return Ok(());
}

pub fn on_block(uc: &mut Engine, address: u64) -> bool {
    if !trap_flag(uc).active {
        return false;
    }
    if uc.data().process.known.rtl_unwind_ex.contains(&address) {
        let outcome = unwind(uc);
        fail(uc, outcome);
        return true;
    }
    return match block(uc, address) {
        Ok(handled) => handled,
        Err(failure) => {
            uc.data_mut().fail(failure);
            true
        }
    };
}

fn block(uc: &mut Engine, address: u64) -> Result<bool> {
    if address != AREA_RETURN {
        return Ok(uc.data().in_module(address));
    }
    let disposition = uc.reg_read(Register::Rax)? & 0xFFFF_FFFF;
    let state = trap_flag_mut(uc);
    state.active = false;
    let original_rip = state.original_rip;
    if disposition != 0 {
        stop(
            uc,
            EventKind::SingleStepUnsupported,
            original_rip,
            to_object(json!({ "disposition": disposition })),
        );
        return Ok(true);
    }
    let blob = uc.mem_read_as_vec(AREA_CONTEXT, CONTEXT_SIZE)?;
    let saved = trap_flag_mut(uc).saved.take();
    restore_context(uc, &saved);
    let original = std::mem::take(&mut trap_flag_mut(uc).original);
    let mut changes = Object::new();
    for (index, register) in context_registers().enumerate() {
        let offset = 0x78 + index * 8;
        let value = read_u64(&blob, offset)?;
        if value != read_u64(&original, offset)? {
            changes.insert(format!("{:?}", register).to_lowercase(), value.into());
        }
        uc.reg_write(*register, value)?;
    }
    let flags = u64::from(read_u32(&blob, 0x44)?);
    uc.reg_write(Register::Eflags, flags)?;
    uc.reg_write(Register::Mxcsr, u64::from(read_u32(&blob, 0x34)?))?;
    for (index, register) in XMM.iter().enumerate() {
        uc.reg_write_long(*register, &blob[0x1A0 + index * 16..0x1B0 + index * 16])?;
    }
    return_event(uc, original_rip, changes, flags);
    return Ok(true);
}

fn supported_scope(uc: &Engine, flag: &TrapFlag, target_ip: u64) -> Result<bool> {
    let count = guest::read_u32(uc, flag.handler_data)?;
    if count == 0 || count > 256 {
        return Ok(false);
    }
    let scopes = uc.mem_read_as_vec(flag.handler_data + 4, count as usize * 16)?;
    let offset = flag.original_rip.wrapping_sub(flag.base);
    let mut matched = false;
    for row in scopes.chunks_exact(16) {
        let begin = u64::from(read_u32(row, 0)?);
        let end = u64::from(read_u32(row, 4)?);
        let jump = u64::from(read_u32(row, 12)?);
        if jump == 0 {
            return Ok(false);
        }
        matched |= begin <= offset && offset < end && flag.base + jump == target_ip;
    }
    return Ok(matched);
}

fn unwind(uc: &mut Engine) -> Result<()> {
    let target_frame = uc.reg_read(Register::Rcx)?;
    let target_ip = uc.reg_read(Register::Rdx)?;
    let return_value = uc.reg_read(Register::R9)?;
    let flag = trap_flag(uc);
    let original_rip = flag.original_rip;
    let supported = target_frame == flag.establisher
        && (flag.function_range.0..flag.function_range.1).contains(&target_ip)
        && supported_scope(uc, flag, target_ip).unwrap_or(false);
    let target = to_object(json!({ "target_frame": target_frame, "target_ip": target_ip }));
    if !supported {
        stop(uc, EventKind::SingleStepUnsupported, original_rip, target);
        return Ok(());
    }
    let saved = trap_flag_mut(uc).saved.take();
    restore_context(uc, &saved);
    uc.reg_write(Register::Rsp, target_frame)?;
    uc.reg_write(Register::Rip, target_ip)?;
    uc.reg_write(Register::Rax, return_value)?;
    clear_trap_flag(uc)?;
    trap_flag_mut(uc).active = false;
    add_event(uc, EventKind::SingleStepUnwind, original_rip, target);
    return Ok(());
}
