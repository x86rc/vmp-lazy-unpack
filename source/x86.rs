use std::sync::LazyLock;

use iced_x86::{
    Code, Decoder, DecoderOptions, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind,
    Register,
};

use crate::error::{error, Result};

pub const MAX_INSTRUCTION_LENGTH: usize = 15;
pub const TRAP_FLAG: u64 = 0x100;
pub const REP_MOVSB: [u8; 2] = [0xF3, 0xA4];
pub const WOW64_CODE_SELECTOR: u64 = 0x33;
pub const DIRECTION_FLAG: u64 = 0x400;

static REGISTER_NAMES: LazyLock<Vec<String>> = LazyLock::new(|| {
    Register::values()
        .map(|register| format!("{:?}", register).to_lowercase())
        .collect()
});

pub struct SkipData<'a> {
    decoder: Decoder<'a>,
    ip: u64,
}

impl Iterator for SkipData<'_> {
    type Item = (u64, usize, Option<Instruction>);

    fn next(&mut self) -> Option<Self::Item> {
        if !self.decoder.can_decode() {
            return None;
        }
        let position = self.decoder.position();
        let instruction = self.decoder.decode();
        if !instruction.is_invalid() {
            return Some((instruction.ip(), instruction.len(), Some(instruction)));
        }
        let address = self.ip.wrapping_add(position as u64);
        self.decoder.set_position(position + 1).ok()?;
        self.decoder.set_ip(address.wrapping_add(1));
        return Some((address, 1, None));
    }
}

pub fn decode(bits: u32, data: &[u8], ip: u64) -> Option<Instruction> {
    let mut decoder = Decoder::try_with_ip(bits, data, ip, DecoderOptions::NONE).ok()?;
    let instruction = decoder.decode();
    if instruction.is_invalid() {
        return None;
    }
    return Some(instruction);
}

pub fn decode_all(bits: u32, data: &[u8], ip: u64) -> Vec<Instruction> {
    let Ok(mut decoder) = Decoder::try_with_ip(bits, data, ip, DecoderOptions::NONE) else {
        return Vec::new();
    };
    let mut instructions = Vec::new();
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        instructions.push(instruction);
    }
    return instructions;
}

pub fn decode_skipdata(bits: u32, data: &[u8], ip: u64) -> Result<SkipData<'_>> {
    let decoder = Decoder::try_with_ip(bits, data, ip, DecoderOptions::NONE)
        .map_err(|source| error(source.to_string()))?;
    return Ok(SkipData { decoder, ip });
}

pub fn is_jump(mnemonic: Mnemonic) -> bool {
    return (Mnemonic::Ja..=Mnemonic::Js).contains(&mnemonic)
        || matches!(mnemonic, Mnemonic::Jknzd | Mnemonic::Jkzd);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BranchKind {
    Call,
    Jmp,
    Jcc(u8),
}

#[derive(Clone, Copy, Debug)]
pub struct Branch {
    pub offset: usize,
    pub length: usize,
    pub target: u64,
    pub kind: BranchKind,
}

impl Branch {
    pub fn is_short(&self) -> bool {
        return self.length == 2;
    }
}

pub fn branch_at(data: &[u8], base: u64, offset: usize) -> Option<Branch> {
    let (kind, opcode_length, displacement_length) = match data.get(offset..)? {
        [0xE8, ..] => (BranchKind::Call, 1, 4),
        [0xE9, ..] => (BranchKind::Jmp, 1, 4),
        [0xEB, ..] => (BranchKind::Jmp, 1, 1),
        [opcode @ 0x70..=0x7F, ..] => (BranchKind::Jcc(opcode & 15), 1, 1),
        [0x0F, opcode @ 0x80..=0x8F, ..] => (BranchKind::Jcc(opcode & 15), 2, 4),
        _ => return None,
    };
    let length = opcode_length + displacement_length;
    let raw = data.get(offset + opcode_length..offset + length)?;
    let displacement = signed(
        raw.iter()
            .rev()
            .fold(0, |value, byte| value << 8 | u64::from(*byte)),
        raw.len() as u32 * 8,
    );
    return Some(Branch {
        offset,
        length,
        target: base
            .wrapping_add((offset + length) as u64)
            .wrapping_add_signed(displacement),
        kind,
    });
}

pub fn branches(data: &[u8], base: u64) -> impl Iterator<Item = Branch> + '_ {
    return (0..data.len()).filter_map(move |offset| branch_at(data, base, offset));
}

pub fn is_far_branch(instruction: &Instruction) -> bool {
    return matches!(
        instruction.code(),
        Code::Call_ptr1616
            | Code::Call_ptr1632
            | Code::Call_m1616
            | Code::Call_m1664
            | Code::Jmp_ptr1616
            | Code::Jmp_ptr1632
            | Code::Jmp_m1616
            | Code::Jmp_m1664
    );
}

pub fn register_name(register: Register) -> &'static str {
    return REGISTER_NAMES[register as usize].as_str();
}

pub fn signed(value: u64, bits: u32) -> i64 {
    let shift = 64 - bits.clamp(1, 64);
    return ((value << shift) as i64) >> shift;
}

pub fn immediate_size(kind: OpKind) -> Option<usize> {
    return match kind {
        OpKind::Immediate8 | OpKind::Immediate8_2nd => Some(1),
        OpKind::Immediate16 | OpKind::Immediate8to16 => Some(2),
        OpKind::Immediate32 | OpKind::Immediate8to32 => Some(4),
        OpKind::Immediate64 | OpKind::Immediate8to64 | OpKind::Immediate32to64 => Some(8),
        _ => None,
    };
}

pub fn is_branch(instruction: &Instruction, index: u32) -> bool {
    return matches!(
        instruction.try_op_kind(index),
        Ok(OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64)
    );
}

pub fn operand_size(instruction: &Instruction, index: u32) -> usize {
    let Ok(kind) = instruction.try_op_kind(index) else {
        return 0;
    };
    return match kind {
        OpKind::Register => instruction.op_register(index).size(),
        OpKind::Memory => instruction.memory_size().size(),
        other => immediate_size(other).unwrap_or(0),
    };
}

pub fn written_registers<'a>(
    factory: &'a mut InstructionInfoFactory,
    instruction: &Instruction,
) -> impl Iterator<Item = Register> + 'a {
    return factory
        .info(instruction)
        .used_registers()
        .iter()
        .filter(|used| {
            matches!(
                used.access(),
                OpAccess::Write
                    | OpAccess::CondWrite
                    | OpAccess::ReadWrite
                    | OpAccess::ReadCondWrite
            )
        })
        .map(|used| used.register());
}
