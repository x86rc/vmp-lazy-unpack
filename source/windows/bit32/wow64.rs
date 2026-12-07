use x86rc_emu::{Engine, Register};

use crate::arch::{Arch, BIT32};
use crate::binary::{encode_u32, write_u16, write_u32};
use crate::catalog::is_syscall_name;
use crate::error::Result;
use crate::guest;
use crate::windows::{handler_key, ModuleFormat, KUSER_SHARED_DATA_BASE, STUBS_RVA, STUB_SIZE};

pub const FAST_CALL: u64 = BIT32.return_sentinel + 0x100;
pub const FAST_RETURN: u64 = BIT32.return_sentinel + 0x110;
pub const WOW64_CALL: u64 = BIT32.return_sentinel + 0x120;
pub const BOOTSTRAP: u64 = BIT32.return_sentinel + 0x200;

const BOOTSTRAP_STOP: u64 = BOOTSTRAP + 0x40;
const BOOTSTRAP_INSTRUCTIONS: usize = 6;
const FAST_CALL_CODE: [u8; 4] = [0x8B, 0xD4, 0x0F, 0x34];
const FAST_RETURN_CODE: u8 = 0xC3;
const WOW64_GATE_CALL: [u8; 7] = [0x64, 0xFF, 0x15, 0xC0, 0x00, 0x00, 0x00];
const FAST_GATE_CALL: [u8; 6] = [0xFF, 0x15, 0x00, 0x03, 0xFE, 0x7F];
const GDT_BASE: u64 = BIT32.teb_base + 0x800;
const GDT_LIMIT: u32 = 0x100;
const SEGMENTS: [(u64, u64, u64, u64); 5] = [
    (0x10, 0, 0x93, 0xCF),
    (0x20, 0, 0xFB, 0xCF),
    (0x28, 0, 0xF3, 0xCF),
    (0x30, 0, 0xFB, 0xAF),
    (0x50, BIT32.teb_base, 0xF3, 0xCF),
];
const KERNEL_STACK_SELECTOR: u64 = 0x10;
const USER_DATA_SELECTOR: u64 = 0x2B;
const TEB_SELECTOR: u64 = 0x53;

pub struct Bit32Modules<'a> {
    pub wow64: bool,
    pub argument_count: &'a dyn Fn(&str) -> Option<u32>,
}

impl ModuleFormat for Bit32Modules<'_> {
    fn arch(&self) -> &'static Arch {
        return &BIT32;
    }

    fn write_syscall_stub(&self, stub: &mut [u8], number: u64) -> Result<()> {
        stub[0] = 0xB8;
        write_u32(stub, 1, number)?;
        stub[5] = 0xC3;
        return Ok(());
    }

    fn patch_ntdll(&self, blob: &mut [u8], assignments: &[(&str, u64)]) -> Result<()> {
        for &(symbol, index) in assignments {
            let offset = (STUBS_RVA + index * STUB_SIZE) as usize;
            match symbol {
                "KiFastSystemCall" => blob[offset..offset + 4].copy_from_slice(&FAST_CALL_CODE),
                "KiFastSystemCallRet" => blob[offset] = FAST_RETURN_CODE,
                "Wow64Transition" => write_u32(blob, offset, WOW64_CALL)?,
                _ if is_syscall_name(symbol) && blob[offset] == 0xB8 => {
                    let Some(count) = (self.argument_count)(&handler_key(symbol)) else {
                        continue;
                    };
                    let gate: &[u8] = if self.wow64 {
                        &WOW64_GATE_CALL
                    } else {
                        &FAST_GATE_CALL
                    };
                    let tail = offset + 5 + gate.len();
                    blob[offset + 5..tail].copy_from_slice(gate);
                    blob[tail] = 0xC2;
                    write_u16(blob, tail + 1, u64::from(count) * 4)?;
                }
                _ => {}
            }
        }
        return Ok(());
    }
}

pub fn prepare_user_mode<D>(uc: &mut Engine<D>, stack_pointer: u64, wow64: bool) -> Result<()> {
    uc.mem_write(FAST_CALL, &FAST_CALL_CODE)?;
    uc.mem_write(FAST_RETURN, &[FAST_RETURN_CODE])?;
    uc.mem_write(WOW64_CALL, &[0xCC])?;
    guest::write_u32(uc, KUSER_SHARED_DATA_BASE + 0x300, FAST_CALL)?;
    guest::write_u32(uc, KUSER_SHARED_DATA_BASE + 0x304, FAST_RETURN)?;
    for (offset, base, access, flags) in SEGMENTS {
        let descriptor = 0xFFFF
            | ((base & 0xFF_FFFF) << 16)
            | (access << 40)
            | (flags << 48)
            | (((base >> 24) & 0xFF) << 56);
        guest::write_u64(uc, GDT_BASE + offset, descriptor)?;
    }
    let mut register = [0u8; 24];
    register[8..16].copy_from_slice(&GDT_BASE.to_le_bytes());
    register[16..20].copy_from_slice(&GDT_LIMIT.to_le_bytes());
    uc.reg_write_long(Register::Gdtr, &register)?;

    let mut code = vec![0x6A, 0x2B, 0x68];
    code.extend_from_slice(&encode_u32(stack_pointer)?);
    code.extend_from_slice(&[0x68, 0x02, 0x02, 0x00, 0x00, 0x6A, 0x23, 0x68]);
    code.extend_from_slice(&encode_u32(BOOTSTRAP_STOP)?);
    if wow64 {
        code.push(0x48);
    }
    code.push(0xCF);
    uc.mem_write(BOOTSTRAP, &code)?;
    if wow64 {
        uc.reg_write(Register::Rsp, stack_pointer)?;
    } else {
        uc.reg_write(Register::Ss, KERNEL_STACK_SELECTOR)?;
        uc.reg_write(BIT32.sp, stack_pointer)?;
    }
    uc.emu_start(
        BOOTSTRAP,
        Some(BOOTSTRAP_STOP),
        None,
        Some(BOOTSTRAP_INSTRUCTIONS),
    )?;
    uc.reg_write(Register::Ds, USER_DATA_SELECTOR)?;
    uc.reg_write(Register::Es, USER_DATA_SELECTOR)?;
    uc.reg_write(Register::Fs, TEB_SELECTOR)?;
    guest::write_u32(uc, BIT32.teb_base, 0xFFFF_FFFF)?;
    if wow64 {
        guest::write_u32(uc, BIT32.teb_base + 0xC0, WOW64_CALL)?;
    }
    return Ok(());
}
