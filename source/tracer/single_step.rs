use x86rc_emu::{HookId, InstructionHook, MemoryHook, Register};

use crate::arch::BIT64;
use crate::error::Result;
use crate::tracer::blocks::{is_interesting, on_block, on_crc_probe};
use crate::tracer::writes::on_write;
use crate::tracer::{bit32, bit64, traps, Engine, Platform};

pub fn install_common(uc: &mut Engine, handles: &mut Vec<HookId>) {
    let tracer = uc.data();
    let (image_start, image_end) = tracer.image_range();
    let bit32 = matches!(tracer.platform, Platform::Bit32(_));
    handles.push(uc.add_mem_hook(
        MemoryHook::Write,
        image_start,
        image_end - 1,
        |uc: &mut Engine, _, address, size, value| {
            on_write(uc, address, size, value);
            Ok(true)
        },
    ));
    for head in uc.data().discovery.crc_probe_heads.clone() {
        handles.push(
            uc.add_block_hook(head, head, |uc: &mut Engine, address, _| {
                on_crc_probe(uc, address);
                Ok(())
            }),
        );
    }
    if uc.data().trace.diagnostics.is_some() {
        let peb = uc.data().arch.peb_base;
        handles.push(uc.add_mem_hook(
            MemoryHook::Read,
            peb,
            peb + 0xFFF,
            |uc: &mut Engine, _, address, size, _| {
                traps::on_peb_read(uc, address, size);
                Ok(true)
            },
        ));
    }
    if bit32 {
        handles.push(
            uc.add_instruction_hook(InstructionHook::Syscall, |uc: &mut Engine| {
                bit32::on_syscall(uc);
                Ok(false)
            }),
        );
        handles.push(
            uc.add_instruction_hook(InstructionHook::Sysenter, |uc: &mut Engine| {
                bit32::on_sysenter(uc);
                Ok(false)
            }),
        );
    } else {
        handles.push(
            uc.add_instruction_hook(InstructionHook::Syscall, |uc: &mut Engine| {
                traps::handle_syscall(uc, &BIT64, Some(Register::R10), None, None, None);
                Ok(false)
            }),
        );
    }
    handles.push(uc.add_interrupt_hook(|uc: &mut Engine, number| {
        match uc.data().platform {
            Platform::Bit32(_) => bit32::on_interrupt(uc, number),
            Platform::Bit64(_) => bit64::trap_flag::interrupt(uc, number),
        }
        Ok(true)
    }));
    handles.push(
        uc.add_instruction_hook(InstructionHook::Cpuid, |uc: &mut Engine| {
            Ok(traps::on_cpuid(uc))
        }),
    );
}

pub fn finish(
    uc: &mut Engine,
    handles: Vec<HookId>,
    outcome: Result<Option<String>>,
) -> Result<Option<String>> {
    for handle in handles {
        let _ = uc.remove_hook(handle);
    }
    if let Platform::Bit32(_) = uc.data().platform {
        bit32::trap_flag::release_monitor(uc);
    }
    if let Some(failure) = uc.data_mut().failure.take() {
        return Err(failure);
    }
    return outcome;
}

pub fn run(uc: &mut Engine, entry: u64) -> Result<Option<String>> {
    let mut handles = vec![uc.add_block_hook(1, 0, |uc: &mut Engine, address, _| {
        uc.data_mut().trace.blocks += 1;
        if is_interesting(uc, address) {
            on_block(uc, address);
        }
        Ok(())
    })];
    install_common(uc, &mut handles);
    handles.push(uc.add_mem_hook(
        MemoryHook::Invalid,
        1,
        0,
        |uc: &mut Engine, access, address, size, value| {
            Ok(traps::on_invalid_memory(uc, access, address, size, value))
        },
    ));
    let outcome = uc.emu_start(entry, None, None, None);
    let outcome = Ok(outcome.err().map(|failure| failure.to_string()));
    finish(uc, handles, outcome)
}
