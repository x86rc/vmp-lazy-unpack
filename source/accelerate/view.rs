use iced_x86::{Instruction, InstructionInfoFactory, Mnemonic, OpKind, Register};

use crate::accelerate::{CodeRange, Convention};
use crate::binary::clamped_slice;
use crate::pe::Pe;
use crate::x86;

#[derive(Clone, Copy, Debug)]
pub(super) struct Located<'a> {
    pub instruction: Instruction,
    pub bytes: &'a [u8],
}

#[derive(Clone, Copy)]
pub(super) struct Section<'a> {
    pub base: u64,
    pub data: &'a [u8],
}

impl<'a> Section<'a> {
    pub(super) fn contains(&self, address: u64) -> bool {
        return address.wrapping_sub(self.base) < self.data.len() as u64;
    }

    pub(super) fn branches(&self) -> impl Iterator<Item = x86::Branch> + 'a {
        return x86::branches(self.data, self.base);
    }

    pub(super) fn decode(&self, bits: u32, address: u64) -> Option<Located<'a>> {
        let window = self.data.get(address.checked_sub(self.base)? as usize..)?;
        let window = &window[..window.len().min(x86::MAX_INSTRUCTION_LENGTH)];
        let instruction = x86::decode(bits, window, address)?;
        return Some(Located {
            instruction,
            bytes: &window[..instruction.len()],
        });
    }
}

pub(super) fn executable_sections(pe: &Pe) -> Vec<Section<'_>> {
    return pe
        .sections
        .iter()
        .filter(|section| section.is_executable())
        .map(|section| {
            let data = pe.section_data(section);
            Section {
                base: pe.optional_header.image_base + u64::from(section.virtual_address),
                data: clamped_slice(data, 0, u64::from(section.virtual_size)),
            }
        })
        .collect();
}

pub(super) fn find_section<'a, 'b>(
    sections: &'b [Section<'a>],
    address: u64,
) -> Option<&'b Section<'a>> {
    return sections.iter().find(|section| section.contains(address));
}

pub(super) fn instruction_ranges(instructions: &[Located]) -> Vec<CodeRange> {
    let mut ranges: Vec<CodeRange> = Vec::new();
    for located in instructions {
        let address = located.instruction.ip();
        if let Some(range) = ranges.last_mut() {
            if range.start + range.code.len() as u64 == address {
                range.code.extend_from_slice(located.bytes);
                continue;
            }
        }
        ranges.push(CodeRange {
            start: address,
            code: located.bytes.to_vec(),
        });
    }
    return ranges;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Memory {
    pub base: Register,
    pub index: Register,
    pub scale: u32,
    pub disp: i64,
    pub segment: Register,
    pub size: usize,
}

impl Memory {
    pub(super) fn indexed(&self) -> bool {
        return self.index != Register::None;
    }

    pub(super) fn stack_relative(&self) -> bool {
        return root(self.base) == Register::RSP && !self.indexed();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Operand {
    Register(Register),
    Immediate(i64),
    Memory(Memory),
    Other,
}

impl Operand {
    pub(super) fn register(&self) -> Option<Register> {
        return match self {
            Operand::Register(register) => Some(*register),
            _ => None,
        };
    }

    pub(super) fn size(&self) -> usize {
        return match self {
            Operand::Register(register) => register.size(),
            Operand::Memory(memory) => memory.size,
            _ => 0,
        };
    }

    pub(super) fn immediate(&self) -> Option<i64> {
        return match self {
            Operand::Immediate(value) => Some(*value),
            _ => None,
        };
    }

    pub(super) fn memory(&self) -> Option<Memory> {
        return match self {
            Operand::Memory(memory) => Some(*memory),
            _ => None,
        };
    }
}

pub(super) fn root(register: Register) -> Register {
    return gpr_root(register).unwrap_or(register);
}

pub(super) fn gpr_root(register: Register) -> Option<Register> {
    if register.is_gpr() {
        return Some(register.full_register());
    }
    return None;
}

pub(super) fn high_byte(register: Register) -> bool {
    return matches!(
        register,
        Register::AH | Register::BH | Register::CH | Register::DH
    );
}

pub(super) fn is_setcc(mnemonic: Mnemonic) -> bool {
    return (Mnemonic::Seta..=Mnemonic::Sets).contains(&mnemonic);
}

fn displacement(instruction: &Instruction) -> i64 {
    if instruction.memory_displ_size() == 8 || instruction.is_ip_rel_memory_operand() {
        return instruction.memory_displacement64() as i64;
    }
    let absolute =
        instruction.memory_base() == Register::None && instruction.memory_index() == Register::None;
    if absolute {
        return i64::from(instruction.memory_displacement32());
    }
    return i64::from(instruction.memory_displacement32() as i32);
}

fn string_base(kind: OpKind) -> Option<Register> {
    return Some(match kind {
        OpKind::MemorySegSI => Register::SI,
        OpKind::MemorySegESI => Register::ESI,
        OpKind::MemorySegRSI => Register::RSI,
        OpKind::MemorySegDI | OpKind::MemoryESDI => Register::DI,
        OpKind::MemorySegEDI | OpKind::MemoryESEDI => Register::EDI,
        OpKind::MemorySegRDI | OpKind::MemoryESRDI => Register::RDI,
        _ => return None,
    });
}

pub(super) fn operand(instruction: &Instruction, index: u32) -> Operand {
    let Ok(kind) = instruction.try_op_kind(index) else {
        return Operand::Other;
    };
    let memory = |base: Register, index: Register, scale: u32, disp: i64| {
        Operand::Memory(Memory {
            base,
            index,
            scale,
            disp,
            segment: instruction.segment_prefix(),
            size: instruction.memory_size().size(),
        })
    };
    return match kind {
        OpKind::Register => Operand::Register(instruction.op_register(index)),
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
            Operand::Immediate(instruction.near_branch_target() as i64)
        }
        kind if x86::immediate_size(kind).is_some() => {
            Operand::Immediate(instruction.immediate(index) as i64)
        }
        OpKind::Memory if instruction.is_ip_rel_memory_operand() => {
            memory(Register::None, Register::None, 1, displacement(instruction))
        }
        OpKind::Memory => memory(
            instruction.memory_base(),
            instruction.memory_index(),
            instruction.memory_index_scale(),
            displacement(instruction),
        ),
        kind => match string_base(kind) {
            Some(base) => memory(base, Register::None, 1, 0),
            None => Operand::Other,
        },
    };
}

pub(super) fn written_roots(
    factory: &mut InstructionInfoFactory,
    instruction: &Instruction,
) -> Vec<Register> {
    return x86::written_registers(factory, instruction)
        .filter_map(gpr_root)
        .collect();
}

pub(super) fn writes_flags(instruction: &Instruction) -> bool {
    return instruction.rflags_modified() != 0;
}

pub(super) fn stack_delta(instruction: &Instruction, convention: &Convention) -> Option<i64> {
    let pointer = convention.arch.ptr as i64;
    let name = instruction.mnemonic();
    let flag_stack = convention.flag_stack_mnemonics;
    let second = operand(instruction, 1);
    let stack_destination = operand(instruction, 0)
        .register()
        .is_some_and(|register| root(register) == Register::RSP);
    return match name {
        Mnemonic::Push => Some(-pointer),
        Mnemonic::Pop if !stack_destination => Some(pointer),
        _ if flag_stack.is_some_and(|(push, _)| push == name) => Some(-pointer),
        _ if flag_stack.is_some_and(|(_, pop)| pop == name) => Some(pointer),
        Mnemonic::Add | Mnemonic::Sub if stack_destination && instruction.op_count() == 2 => {
            let amount = second.immediate()?;
            Some(if name == Mnemonic::Add {
                amount
            } else {
                amount.saturating_neg()
            })
        }
        Mnemonic::Lea if stack_destination && instruction.op_count() == 2 => second
            .memory()
            .filter(Memory::stack_relative)
            .map(|memory| memory.disp),
        _ => None,
    };
}
