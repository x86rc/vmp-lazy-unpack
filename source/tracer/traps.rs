use serde_json::{json, Value};
use x86rc_emu::{Access, Register};

use crate::api::{emulate_import, Call};
use crate::arch::Arch;
use crate::error::Result;
use crate::report::{bytes_value, hex, to_object, EventKind, Object};
use crate::tracer::{
    add_event, fail, ip, merge, read_register, register_state, stop, stop_event, Engine,
};
use crate::x86::TRAP_FLAG;

fn handle_cpuid(uc: &Engine, leaf: u32, subleaf: u32) -> Option<[u32; 4]> {
    if leaf == 1 {
        let [eax, ebx, ecx, edx] = uc.cpuid(leaf, subleaf);
        return Some([eax, ebx, ecx & !(1 << 31), edx]);
    }
    (0x4000_0000..0x5000_0000).contains(&leaf).then_some([0; 4])
}

pub fn guest_cpuid(uc: &Engine, leaf: u32, subleaf: u32) -> [u32; 4] {
    handle_cpuid(uc, leaf, subleaf).unwrap_or_else(|| uc.cpuid(leaf, subleaf))
}

pub fn on_cpuid(uc: &mut Engine) -> bool {
    let arch = uc.data().arch;
    let leaf = read_register(uc, arch.ax);
    let subleaf = read_register(uc, arch.cx);
    let values = handle_cpuid(uc, leaf as u32, subleaf as u32).map(|values| values.map(u64::from));
    let mut event = to_object(
        json!({ "leaf": hex(leaf), "subleaf": hex(subleaf), "action": if values.is_some() { "emulated" } else { "native" } }),
    );
    if let Some(values) = values {
        let registers = [arch.ax, Register::Ebx, arch.cx, arch.dx];
        let mut output = Object::new();
        for ((name, register), value) in ["eax", "ebx", "ecx", "edx"]
            .into_iter()
            .zip(registers)
            .zip(values)
        {
            let written = uc.reg_write(register, value);
            fail(uc, written);
            output.insert(name.to_string(), hex(value));
        }
        event.insert("output".to_string(), output.into());
    }
    let address = ip(uc);
    add_event(uc, EventKind::Cpuid, address, event);
    return values.is_some();
}

pub fn on_invalid_memory(
    uc: &mut Engine,
    access: Access,
    address: u64,
    size: usize,
    value: i64,
) -> bool {
    let at = ip(uc);
    stop(
        uc,
        EventKind::InvalidMemory,
        at,
        to_object(
            json!({ "access": access as i32, "memory_address": address, "size": size, "value": value }),
        ),
    );
    return false;
}

pub fn on_peb_read(uc: &mut Engine, address: u64, size: usize) {
    let at = ip(uc);
    let value = uc
        .mem_read_as_vec(address, size)
        .map_or(Value::from("unavailable"), |bytes| bytes_value(&bytes));
    let details = to_object(
        json!({ "memory_address": address, "peb_offset": address.wrapping_sub(uc.data().arch.peb_base), "size": size, "value": value }),
    );
    add_event(uc, EventKind::PebMemoryRead, at, details);
}

pub fn single_step_trap(uc: &mut Engine, number: u32, active: bool) -> Option<(u64, u64)> {
    let address = ip(uc);
    let flags = read_register(uc, Register::Eflags);
    if number == 1 && flags & TRAP_FLAG != 0 && !active {
        return Some((address, flags));
    }
    stop(
        uc,
        EventKind::UnhandledInterrupt,
        address,
        to_object(json!({ "interrupt": number })),
    );
    return None;
}

pub fn clear_trap_flag(uc: &mut Engine) -> Result<()> {
    let flags = uc.reg_read(Register::Eflags)?;
    uc.reg_write(Register::Eflags, flags & !TRAP_FLAG)?;
    return Ok(());
}

pub fn dispatch_event(uc: &mut Engine, ip: u64, handler: u64, frame: u64) {
    add_event(
        uc,
        EventKind::SingleStepDispatch,
        ip,
        to_object(json!({ "handler": handler, "establisher_frame": frame })),
    );
}

pub fn return_event(uc: &mut Engine, ip: u64, changes: Object, flags: u64) {
    add_event(
        uc,
        EventKind::SingleStepReturn,
        ip,
        to_object(json!({ "changes": changes, "eflags": flags })),
    );
}

pub fn unsupported_event(uc: &mut Engine, ip: u64, message: String) {
    stop(
        uc,
        EventKind::SingleStepUnsupported,
        ip,
        to_object(json!({ "error": message })),
    );
}

pub fn handle_syscall(
    uc: &mut Engine,
    call_arch: &'static Arch,
    register: Option<Register>,
    address: Option<u64>,
    argument_base: Option<u64>,
    convention: Option<&str>,
) -> Option<u64> {
    let address = address.unwrap_or_else(|| read_register(uc, call_arch.ip));
    let mut number = read_register(uc, call_arch.ax);
    let mut extra = Object::new();
    if let Some(convention) = convention {
        number &= 0xFFFF_FFFF;
        extra = to_object(json!({ "convention": convention, "argument_base": argument_base }));
    }
    let syscall = uc.data().imports.syscall_catalog.get(&number).cloned();
    let names: &[String] = syscall.as_ref().map_or(&[], |syscall| &syscall.names);
    let flags = read_register(uc, Register::Eflags);
    let mut result = None;
    if let Some(syscall) = syscall.as_ref().filter(|syscall| !syscall.names.is_empty()) {
        match emulate_import(
            uc,
            syscall.handler,
            register,
            Call {
                arch: call_arch,
                argument_base,
            },
        ) {
            Ok(reply) => {
                result = reply.result.value();
                extra.extend(reply.details);
            }
            Err(failure) => {
                extra.insert("error".to_string(), failure.0.into());
            }
        }
    }
    if convention.is_some() && result.is_none_or(|value| value & 0x8000_0000 != 0) {
        let frame = argument_base.unwrap_or_else(|| read_register(uc, call_arch.sp));
        let bytes = uc
            .mem_read_as_vec(frame, 64)
            .map_or(Value::Null, |bytes| bytes_value(&bytes));
        extra.extend(to_object(
            json!({ "registers": register_state(uc, call_arch), "argument_bytes": bytes }),
        ));
    }
    let base = to_object(
        json!({ "syscall_number": number, "syscall_names": names, "action": result.map_or("unsupported", |_| "model"), "result": result }),
    );
    add_event(uc, EventKind::Syscall, address, merge(base, extra));
    let Some(result) = result else {
        stop_event(uc);
        return None;
    };
    let mut written = uc.reg_write(call_arch.ax, result);
    if call_arch.bits == 64 {
        written = written
            .and_then(|_| uc.reg_write(Register::Rcx, address + 2))
            .and_then(|_| uc.reg_write(Register::R11, flags));
    }
    fail(uc, written);
    return Some(result);
}
