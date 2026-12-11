use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register as IcedRegister};
use x86rc_emu::Register;

use crate::tracer::Engine;

const MAX_INSTRUCTION: usize = 15;

fn xmm(register: IcedRegister) -> Option<Register> {
    return Some(match register {
        IcedRegister::XMM0 => Register::Xmm0,
        IcedRegister::XMM1 => Register::Xmm1,
        IcedRegister::XMM2 => Register::Xmm2,
        IcedRegister::XMM3 => Register::Xmm3,
        IcedRegister::XMM4 => Register::Xmm4,
        IcedRegister::XMM5 => Register::Xmm5,
        IcedRegister::XMM6 => Register::Xmm6,
        IcedRegister::XMM7 => Register::Xmm7,
        IcedRegister::XMM8 => Register::Xmm8,
        IcedRegister::XMM9 => Register::Xmm9,
        IcedRegister::XMM10 => Register::Xmm10,
        IcedRegister::XMM11 => Register::Xmm11,
        IcedRegister::XMM12 => Register::Xmm12,
        IcedRegister::XMM13 => Register::Xmm13,
        IcedRegister::XMM14 => Register::Xmm14,
        IcedRegister::XMM15 => Register::Xmm15,
        _ => return None,
    });
}

fn general(register: IcedRegister) -> Option<Register> {
    return Some(match register {
        IcedRegister::RAX | IcedRegister::EAX | IcedRegister::AX => Register::Rax,
        IcedRegister::RCX | IcedRegister::ECX | IcedRegister::CX => Register::Rcx,
        IcedRegister::RDX | IcedRegister::EDX | IcedRegister::DX => Register::Rdx,
        IcedRegister::RBX | IcedRegister::EBX | IcedRegister::BX => Register::Rbx,
        IcedRegister::RSP | IcedRegister::ESP | IcedRegister::SP => Register::Rsp,
        IcedRegister::RBP | IcedRegister::EBP | IcedRegister::BP => Register::Rbp,
        IcedRegister::RSI | IcedRegister::ESI | IcedRegister::SI => Register::Rsi,
        IcedRegister::RDI | IcedRegister::EDI | IcedRegister::DI => Register::Rdi,
        IcedRegister::R8 | IcedRegister::R8D | IcedRegister::R8W => Register::R8,
        IcedRegister::R9 | IcedRegister::R9D | IcedRegister::R9W => Register::R9,
        IcedRegister::R10 | IcedRegister::R10D | IcedRegister::R10W => Register::R10,
        IcedRegister::R11 | IcedRegister::R11D | IcedRegister::R11W => Register::R11,
        IcedRegister::R12 | IcedRegister::R12D | IcedRegister::R12W => Register::R12,
        IcedRegister::R13 | IcedRegister::R13D | IcedRegister::R13W => Register::R13,
        IcedRegister::R14 | IcedRegister::R14D | IcedRegister::R14W => Register::R14,
        IcedRegister::R15 | IcedRegister::R15D | IcedRegister::R15W => Register::R15,
        _ => return None,
    });
}

fn read_general(uc: &Engine, register: IcedRegister) -> Option<u64> {
    let mapped = general(register)?;
    let value = uc.reg_read(mapped).ok()?;
    let size = register.size();
    return Some(if size < 8 {
        value & ((1u64 << (size * 8)) - 1)
    } else {
        value
    });
}

fn memory_address(uc: &Engine, instruction: &Instruction) -> Option<u64> {
    let arch = uc.data().arch;
    let mut address = if instruction.is_ip_rel_memory_operand() {
        instruction.ip_rel_memory_address()
    } else {
        let mut address = instruction.memory_displacement64();
        let base = instruction.memory_base();
        if base != IcedRegister::None {
            address = address.wrapping_add(read_general(uc, base)?);
        }
        let index = instruction.memory_index();
        if index != IcedRegister::None {
            let scale = u64::from(instruction.memory_index_scale());
            address = address.wrapping_add(read_general(uc, index)?.wrapping_mul(scale));
        }
        address
    };
    if arch.bits == 32 {
        address &= arch.mask;
    }
    return Some(address);
}

fn read_xmm(uc: &Engine, register: Register) -> Option<[u8; 16]> {
    let bytes = uc.reg_read_long(register).ok()?;
    return bytes.as_ref().try_into().ok();
}

fn operand_kind(instruction: &Instruction, index: u32) -> Option<OpKind> {
    return Some(match index {
        0 => instruction.op0_kind(),
        1 => instruction.op1_kind(),
        _ => return None,
    });
}

fn operand_register(instruction: &Instruction, index: u32) -> Option<IcedRegister> {
    return Some(match index {
        0 => instruction.op0_register(),
        _ => instruction.op1_register(),
    });
}

fn read_operand(uc: &Engine, instruction: &Instruction, index: u32, width: usize) -> Option<Vec<u8>> {
    let kind = operand_kind(instruction, index)?;
    let register = operand_register(instruction, index)?;
    return match kind {
        OpKind::Memory => {
            let address = memory_address(uc, instruction)?;
            Some(uc.mem_read_as_vec(address, width).ok()?)
        }
        OpKind::Register => {
            if register.is_xmm() {
                let value = read_xmm(uc, xmm(register)?)?;
                Some(value[..width].to_vec())
            } else if register.is_gpr() {
                let value = read_general(uc, register)?;
                Some(value.to_le_bytes()[..width].to_vec())
            } else {
                None
            }
        }
        _ => None,
    };
}

fn write_operand(
    uc: &mut Engine,
    instruction: &Instruction,
    index: u32,
    width: usize,
    value: &[u8],
) -> Option<()> {
    let kind = operand_kind(instruction, index)?;
    let register = operand_register(instruction, index)?;
    match kind {
        OpKind::Memory => {
            let address = memory_address(uc, instruction)?;
            uc.mem_write(address, &value[..width]).ok()?;
        }
        OpKind::Register => {
            if register.is_xmm() {
                let target = xmm(register)?;
                let mut bytes = [0u8; 16];
                bytes[..width].copy_from_slice(&value[..width]);
                uc.reg_write_long(target, &bytes).ok()?;
            } else if register.is_gpr() {
                let target = general(register)?;
                let mut bytes = [0u8; 8];
                bytes[..width].copy_from_slice(&value[..width]);
                uc.reg_write(target, u64::from_le_bytes(bytes)).ok()?;
            } else {
                return None;
            }
        }
        _ => return None,
    }
    return Some(());
}

fn transfer(uc: &mut Engine, instruction: &Instruction, width: usize) -> Option<()> {
    let value = read_operand(uc, instruction, 1, width)?;
    return write_operand(uc, instruction, 0, width, &value);
}

fn combine(uc: &mut Engine, instruction: &Instruction, width: usize) -> Option<()> {
    let left = read_operand(uc, instruction, 0, width)?;
    let right = read_operand(uc, instruction, 1, width)?;
    let value: Vec<u8> = left.iter().zip(&right).map(|(a, b)| a ^ b).collect();
    return write_operand(uc, instruction, 0, width, &value);
}

fn emulate(uc: &mut Engine, address: u64, size: u32) -> x86rc_emu::Result<bool> {
    let size = (size as usize).min(MAX_INSTRUCTION);
    if size == 0 {
        return Ok(false);
    }
    let mut bytes = [0u8; MAX_INSTRUCTION];
    uc.mem_read(address, &mut bytes[..size])?;
    let bits = uc.data().arch.bits;
    let mut decoder = Decoder::with_ip(bits, &bytes[..size], address, DecoderOptions::NONE);
    let instruction = decoder.decode();
    if instruction.is_invalid() {
        return Ok(false);
    }
    let outcome = match instruction.mnemonic() {
        Mnemonic::Movdqu | Mnemonic::Movdqa | Mnemonic::Movups | Mnemonic::Movaps => {
            transfer(uc, &instruction, 16)
        }
        Mnemonic::Movq => transfer(uc, &instruction, 8),
        Mnemonic::Movd => transfer(uc, &instruction, 4),
        Mnemonic::Xorps | Mnemonic::Xorpd | Mnemonic::Pxor => combine(uc, &instruction, 16),
        _ => None,
    };
    return Ok(outcome.is_some());
}

pub fn install(uc: &mut Engine) {
    uc.add_unsupported_hook(|uc, address, size| emulate(uc, address, size));
}