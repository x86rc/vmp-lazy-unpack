pub mod trap_flag;

use std::collections::HashMap;

use x86rc_emu::{Register, SharedMemory};

use crate::arch::{BIT32, BIT64};
use crate::guest;
use crate::report::{EventKind, Object};
use crate::tracer::traps::handle_syscall;
use crate::tracer::{fail, read_register, stop, Engine, Platform, Tracer};
use crate::windows::bit32::memory::VirtualMemory32;
use crate::windows::bit32::wow64::{FAST_CALL, FAST_RETURN, WOW64_CALL};
use crate::x86::WOW64_CODE_SELECTOR;

#[derive(Default)]
pub struct State {
    pub wow64: bool,
    pub virtual_memory: VirtualMemory32,
    pub section_memory: VirtualMemory32,
    pub pagefile_views: HashMap<u64, SharedMemory>,
    pub trap_flag: trap_flag::TrapFlag,
}

pub fn state(tracer: &mut Tracer) -> &mut State {
    let Platform::Bit32(state) = &mut tracer.platform else {
        unreachable!("32-bit state on a 64-bit process");
    };
    return state;
}

pub fn special_block(uc: &mut Engine, address: u64) -> bool {
    let known = &uc.data().process.known;
    let (fast_call, fast_return, wow64, rtl_unwind) = (
        known.fast_call,
        known.fast_return,
        known.wow64_transition,
        known.rtl_unwind,
    );
    let gate = [FAST_CALL, FAST_RETURN, WOW64_CALL].contains(&address)
        || [fast_call, fast_return, wow64].contains(&Some(address));
    if gate {
        if address == WOW64_CALL || Some(address) == wow64 {
            let sp = read_register(uc, Register::Esp);
            if handle_syscall(uc, &BIT32, None, None, Some(sp + 8), Some("wow64")).is_some() {
                let return_address = guest::read_u32(uc, sp).unwrap_or(0);
                let moved = uc
                    .reg_write(Register::Eip, return_address)
                    .and_then(|_| uc.reg_write(Register::Esp, sp + 4));
                fail(uc, moved);
            }
        } else {
            let target = [(fast_call, FAST_CALL), (fast_return, FAST_RETURN)]
                .into_iter()
                .find_map(|(known, target)| (known == Some(address)).then_some(target));
            if let Some(target) = target {
                let written = uc.reg_write(Register::Eip, target);
                fail(uc, written);
            }
        }
        return true;
    }
    if state(uc.data_mut()).trap_flag.active && Some(address) == rtl_unwind {
        trap_flag::unwind(uc);
        return true;
    }
    return false;
}

pub fn on_sysenter(uc: &mut Engine) {
    let frame = read_register(uc, Register::Edx);
    if handle_syscall(uc, &BIT32, None, None, Some(frame + 8), Some("sysenter")).is_none() {
        return;
    }
    let written = uc
        .reg_write(Register::Esp, frame)
        .and_then(|_| uc.reg_write(Register::Ecx, frame))
        .and_then(|_| uc.reg_write(Register::Edx, FAST_RETURN))
        .and_then(|_| uc.reg_write(Register::Eip, FAST_RETURN));
    fail(uc, written);
}

pub fn on_interrupt(uc: &mut Engine, number: u32) {
    if number != 0x2E {
        trap_flag::interrupt(uc, number);
        return;
    }
    let address = read_register(uc, Register::Eip).wrapping_sub(2);
    if state(uc.data_mut()).wow64 && read_register(uc, Register::Cs) != WOW64_CODE_SELECTOR {
        trap_flag::illegal_instruction(uc, address);
        return;
    }
    let base = read_register(uc, Register::Edx);
    handle_syscall(uc, &BIT32, None, Some(address), Some(base), Some("int2e"));
}

pub fn on_syscall(uc: &mut Engine) {
    let wow64 = state(uc.data_mut()).wow64;
    if wow64 && read_register(uc, Register::Cs) == WOW64_CODE_SELECTOR {
        handle_syscall(uc, &BIT64, Some(Register::R10), None, None, Some("32bit"));
        return;
    }
    let address = read_register(uc, Register::Eip);
    stop(
        uc,
        EventKind::UnsupportedSyscallMode,
        address,
        Object::new(),
    );
}
