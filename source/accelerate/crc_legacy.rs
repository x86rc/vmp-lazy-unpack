use std::collections::HashMap;

use iced_x86::{Instruction, Mnemonic, Register};
use serde::Serialize;
use x86rc_emu::Engine;

use crate::accelerate::view::{self, Located, Section};
use crate::accelerate::{code_spans, ensure_code, overlaps, span, writable, CodeRange, Convention};
use crate::arch::Arch;
use crate::binary::read_u32;
use crate::error::{error, Result};
use crate::pe::Pe;
use crate::x86::{self, BranchKind};

const MAX_SCATTERED_INSTRUCTIONS: usize = 512;
const MAX_STACK_DEPTH: i64 = 256;
const MAX_CRC_BYTES: u64 = 0x1000_0000;
const TABLE_BYTES: u64 = 1024;
const READ_CHUNK: usize = 0x1_0000;
const CORE_SHAPE: [Mnemonic; 9] = [
    Mnemonic::Movzx,
    Mnemonic::Xor,
    Mnemonic::And,
    Mnemonic::Mov,
    Mnemonic::Shr,
    Mnemonic::Xor,
    Mnemonic::Inc,
    Mnemonic::Xor,
    Mnemonic::Dec,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrcRegisters {
    pub source: x86rc_emu::Register,
    pub count: x86rc_emu::Register,
    pub table: x86rc_emu::Register,
    pub crc: x86rc_emu::Register,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrcLoop {
    pub address: u64,
    pub code_ranges: Vec<CodeRange>,
    pub registers: CrcRegisters,
    pub stack_depth: u64,
    pub state_xor: u32,
}

#[derive(Debug, Default)]
pub struct CrcLoops {
    loops: Vec<CrcLoop>,
    index: HashMap<u64, usize>,
}

impl CrcLoops {
    pub fn len(&self) -> usize {
        return self.loops.len();
    }

    pub fn get(&self, address: u64) -> Option<&CrcLoop> {
        return self
            .index
            .get(&address)
            .map(|position| &self.loops[*position]);
    }

    pub fn contains(&self, address: u64) -> bool {
        return self.index.contains_key(&address);
    }

    pub fn iter(&self) -> impl Iterator<Item = &CrcLoop> {
        return self.loops.iter();
    }

    fn insert(&mut self, candidate: CrcLoop) {
        if let Some(position) = self.index.get(&candidate.address) {
            self.loops[*position] = candidate;
            return;
        }
        self.index.insert(candidate.address, self.loops.len());
        self.loops.push(candidate);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CrcAcceleration {
    pub source: u64,
    pub table: u64,
    pub skipped_iterations: u64,
    pub state_xor: u32,
}

#[derive(Clone, Copy, Default)]
struct Flags {
    sf: Option<bool>,
    zf: Option<bool>,
    of: Option<bool>,
    cf: Option<bool>,
    pf: Option<bool>,
}

impl Flags {
    fn logical() -> Flags {
        return Flags {
            cf: Some(false),
            of: Some(false),
            ..Flags::default()
        };
    }

    fn set_result(&mut self, result: u64, sign: u64) {
        self.sf = Some(result & sign != 0);
        self.zf = Some(result == 0);
        self.pf = Some((result & 255).count_ones().is_multiple_of(2));
    }
}

fn not_flag(flag: Option<bool>) -> Option<bool> {
    return flag.map(|value| !value);
}

fn condition(mnemonic: Mnemonic, flags: &Flags) -> Option<bool> {
    let below_or_equal = if flags.cf == Some(true) || flags.zf == Some(true) {
        Some(true)
    } else if flags.cf == Some(false) && flags.zf == Some(false) {
        Some(false)
    } else {
        None
    };
    return match mnemonic {
        Mnemonic::Js | Mnemonic::Sets => flags.sf,
        Mnemonic::Jns | Mnemonic::Setns => not_flag(flags.sf),
        Mnemonic::Je | Mnemonic::Sete => flags.zf,
        Mnemonic::Jne | Mnemonic::Setne => not_flag(flags.zf),
        Mnemonic::Jb | Mnemonic::Setb => flags.cf,
        Mnemonic::Jae | Mnemonic::Setae => not_flag(flags.cf),
        Mnemonic::Jo | Mnemonic::Seto => flags.of,
        Mnemonic::Jno | Mnemonic::Setno => not_flag(flags.of),
        Mnemonic::Jp | Mnemonic::Setp => flags.pf,
        Mnemonic::Jnp | Mnemonic::Setnp => not_flag(flags.pf),
        Mnemonic::Jbe | Mnemonic::Setbe => below_or_equal,
        Mnemonic::Ja | Mnemonic::Seta => not_flag(below_or_equal),
        _ => None,
    };
}

fn is_scratch_operation(mnemonic: Mnemonic) -> bool {
    return matches!(
        mnemonic,
        Mnemonic::Mov
            | Mnemonic::Not
            | Mnemonic::Neg
            | Mnemonic::Inc
            | Mnemonic::Dec
            | Mnemonic::Add
            | Mnemonic::Sub
            | Mnemonic::Adc
            | Mnemonic::Sbb
            | Mnemonic::Xor
            | Mnemonic::And
            | Mnemonic::Or
            | Mnemonic::Shl
            | Mnemonic::Sal
            | Mnemonic::Shr
            | Mnemonic::Sar
            | Mnemonic::Rol
            | Mnemonic::Ror
            | Mnemonic::Rcl
            | Mnemonic::Rcr
    );
}

fn is_prefix_instruction(instruction: &Instruction) -> bool {
    let mnemonic = instruction.mnemonic();
    return is_scratch_operation(mnemonic)
        || matches!(
            mnemonic,
            Mnemonic::Bswap | Mnemonic::Btc | Mnemonic::Btr | Mnemonic::Bts
        );
}

fn is_scattered_instruction(instruction: &Instruction) -> bool {
    if x86::is_jump(instruction.mnemonic()) || view::is_setcc(instruction.mnemonic()) {
        return true;
    }
    return is_prefix_instruction(instruction)
        || matches!(
            instruction.mnemonic(),
            Mnemonic::Movzx
                | Mnemonic::Lea
                | Mnemonic::Push
                | Mnemonic::Pop
                | Mnemonic::Call
                | Mnemonic::Nop
        );
}

fn operand_register(instruction: &Instruction, index: u32) -> Option<Register> {
    return view::operand(instruction, index).register();
}

fn operand_root(instruction: &Instruction, index: u32) -> Option<Register> {
    return operand_register(instruction, index).and_then(view::gpr_root);
}

fn mask_of(bits: u32) -> u64 {
    if bits == 64 {
        return u64::MAX;
    }
    return (1u64 << bits) - 1;
}

fn scratch_operation(
    instruction: &Instruction,
    stack: i64,
    memory: &mut HashMap<i64, Option<u8>>,
    flags: &mut Flags,
) {
    let Some(destination) = view::operand(instruction, 0).memory() else {
        return;
    };
    let start = stack + destination.disp;
    let size = destination.size as i64;
    let value = (0..size).try_fold(0u64, |partial, index| {
        let byte = memory.get(&(start + index)).copied().flatten()?;
        return Some(partial | (u64::from(byte) << (8 * index)));
    });
    let bits = destination.size as u32 * 8;
    let mask = mask_of(bits);
    let sign = 1u64 << (bits - 1);
    let immediate = view::operand(instruction, 1)
        .immediate()
        .map(|value| value as u64 & mask);
    let mnemonic = instruction.mnemonic();
    let result = match mnemonic {
        Mnemonic::Mov => immediate,
        _ if view::is_setcc(mnemonic) => condition(mnemonic, flags).map(u64::from),
        Mnemonic::Not => value.map(|value| value ^ mask),
        Mnemonic::Shl | Mnemonic::Sal | Mnemonic::Shr | Mnemonic::Sar => {
            let count = immediate.unwrap_or(0) & if bits == 64 { 63 } else { 31 };
            if count == 0 {
                value
            } else {
                *flags = Flags::default();
                value.map(|value| {
                    let left = matches!(mnemonic, Mnemonic::Shl | Mnemonic::Sal);
                    let computed = if left {
                        (((value as u128) << count) as u64) & mask
                    } else if mnemonic == Mnemonic::Shr {
                        value >> count
                    } else {
                        ((x86::signed(value, bits) >> count) as u64) & mask
                    };
                    let carry_shift = if left {
                        u64::from(bits).wrapping_sub(count)
                    } else {
                        count - 1
                    };
                    flags.cf = (count < u64::from(bits)).then(|| (value >> carry_shift) & 1 != 0);
                    flags.set_result(computed, sign);
                    if count == 1 {
                        flags.of = Some(if left {
                            (computed & sign != 0) ^ flags.cf.unwrap_or(false)
                        } else {
                            mnemonic == Mnemonic::Shr && value & sign != 0
                        });
                    }
                    computed
                })
            }
        }
        Mnemonic::Inc
        | Mnemonic::Dec
        | Mnemonic::Add
        | Mnemonic::Sub
        | Mnemonic::Neg
        | Mnemonic::Xor
        | Mnemonic::And
        | Mnemonic::Or => {
            let carry = flags.cf;
            *flags = match mnemonic {
                Mnemonic::Xor | Mnemonic::And | Mnemonic::Or => Flags::logical(),
                Mnemonic::Inc | Mnemonic::Dec => Flags {
                    cf: carry,
                    ..Flags::default()
                },
                _ => Flags::default(),
            };
            value.map(|value| {
                let operand = match mnemonic {
                    Mnemonic::Inc | Mnemonic::Dec => 1,
                    _ => immediate.unwrap_or(0),
                };
                let computed = match mnemonic {
                    Mnemonic::Inc | Mnemonic::Add => {
                        let computed = value.wrapping_add(operand) & mask;
                        flags.of = Some(!(value ^ operand) & (value ^ computed) & sign != 0);
                        if mnemonic == Mnemonic::Add {
                            flags.cf =
                                Some(u128::from(value) + u128::from(operand) > u128::from(mask));
                        }
                        computed
                    }
                    Mnemonic::Dec | Mnemonic::Sub => {
                        let computed = value.wrapping_sub(operand) & mask;
                        flags.of = Some((value ^ operand) & (value ^ computed) & sign != 0);
                        if mnemonic == Mnemonic::Sub {
                            flags.cf = Some(value < operand);
                        }
                        computed
                    }
                    Mnemonic::Neg => {
                        flags.cf = Some(value != 0);
                        flags.of = Some(value == sign);
                        value.wrapping_neg() & mask
                    }
                    Mnemonic::Xor => value ^ operand,
                    Mnemonic::And => value & operand,
                    _ => value | operand,
                };
                flags.set_result(computed, sign);
                computed
            })
        }
        Mnemonic::Rol | Mnemonic::Ror | Mnemonic::Rcl | Mnemonic::Rcr => {
            flags.cf = None;
            flags.of = None;
            None
        }
        _ => {
            *flags = Flags::default();
            None
        }
    };
    for index in 0..size {
        memory.insert(
            start + index,
            result.map(|result| (result >> (8 * index)) as u8),
        );
    }
}

fn is_position_independent_prologue(instructions: &[Located; 5]) -> bool {
    let [call, pop, add, jump, overwrite] =
        instructions.each_ref().map(|located| &located.instruction);
    let Some(addend) = view::operand(add, 1).immediate() else {
        return false;
    };
    let popped = operand_register(pop, 0);
    return call.mnemonic() == Mnemonic::Call
        && view::operand(call, 0).immediate() == Some(call.next_ip() as i64)
        && pop.mnemonic() == Mnemonic::Pop
        && operand_root(pop, 0).is_some()
        && add.mnemonic() == Mnemonic::Add
        && add.op_count() == 2
        && operand_register(add, 0) == popped
        && jump.mnemonic() == Mnemonic::Jmp
        && operand_register(jump, 0) == popped
        && call.next_ip() as i64 + addend == jump.next_ip() as i64
        && overwrite.mnemonic() == Mnemonic::Mov
        && view::operand(overwrite, 0).size() == 4
        && operand_root(overwrite, 0) == operand_root(pop, 0)
        && view::operand(overwrite, 1).immediate().is_some();
}

fn register_pair(instruction: &Instruction, left: Register, right: Register) -> bool {
    return instruction.op_count() == 2
        && operand_register(instruction, 0) == Some(left)
        && operand_register(instruction, 1) == Some(right);
}

fn register_immediate(instruction: &Instruction, left: Register, value: i64) -> bool {
    return instruction.op_count() == 2
        && operand_register(instruction, 0) == Some(left)
        && view::operand(instruction, 1).immediate() == Some(value);
}

fn require(condition: bool) -> Option<()> {
    return condition.then_some(());
}

fn recognize_instructions(
    convention: &Convention,
    instructions: &[Located],
    address: u64,
) -> Option<CrcLoop> {
    let last = &instructions.last()?.instruction;
    require(
        last.mnemonic() == Mnemonic::Jne
            && last.op_count() == 1
            && view::operand(last, 0).immediate() == Some(address as i64),
    )?;
    let mnemonic_at = |position: usize| instructions[position].instruction.mnemonic();
    let movzx_position = |core: &[usize]| {
        core.iter()
            .position(|position| mnemonic_at(*position) == Mnemonic::Movzx)
    };
    let pointer = convention.arch.ptr as i64;
    let mut stack = 0i64;
    let (skipped, mut depth) = if instructions
        .first_chunk()
        .is_some_and(is_position_independent_prologue)
    {
        (4, pointer)
    } else {
        (0, 0i64)
    };
    let mut after_count_dec = false;
    let mut scratch: HashMap<i64, Option<u8>> = HashMap::new();
    let mut flags = Flags::default();
    let mut core: Vec<usize> = Vec::new();
    for index in skipped..instructions.len() - 1 {
        let located = &instructions[index];
        let instruction = &located.instruction;
        let name = instruction.mnemonic();
        let count = instruction.op_count();
        let first = view::operand(instruction, 0);
        let next_address = instructions[index + 1].instruction.ip() as i64;
        if name == Mnemonic::Jmp && count == 1 && first.immediate() == Some(next_address) {
            continue;
        }
        if x86::is_jump(name)
            && count == 1
            && first.immediate().is_some()
            && (first.immediate() == Some(instruction.next_ip() as i64)
                || condition(name, &flags) == Some(false))
        {
            continue;
        }
        let pushed = match name {
            Mnemonic::Call if count == 1 && first.immediate() == Some(next_address) => {
                Some(instruction.next_ip() as i64)
            }
            Mnemonic::Push
                if located
                    .bytes
                    .first()
                    .is_some_and(|byte| matches!(byte, 0x68 | 0x6A)) =>
            {
                first.immediate()
            }
            _ => None,
        };
        if let Some(value) = pushed {
            stack -= pointer;
            depth = depth.max(-stack);
            for byte in 0..pointer {
                scratch.insert(stack + byte, Some((value >> (byte * 8)) as u8));
            }
            continue;
        }
        if name == Mnemonic::Lea {
            if let Some(delta) = view::stack_delta(instruction, convention) {
                require((0..=-stack).contains(&delta))?;
                stack += delta;
                continue;
            }
        }
        if let Some(memory) = first.memory() {
            if is_scratch_operation(name) || view::is_setcc(name) {
                require(
                    memory.segment == Register::None
                        && memory.stack_relative()
                        && (1..count).all(|position| {
                            view::operand(instruction, position).immediate().is_some()
                        }),
                )?;
                let offset = stack + memory.disp;
                require(stack <= offset && offset < 0 && offset + memory.size as i64 <= 0)?;
                if view::is_setcc(name)
                    || matches!(
                        name,
                        Mnemonic::Adc | Mnemonic::Sbb | Mnemonic::Rcl | Mnemonic::Rcr
                    )
                {
                    let loaded = movzx_position(&core)?;
                    require(
                        core[loaded + 1..]
                            .iter()
                            .any(|position| mnemonic_at(*position) == Mnemonic::Xor),
                    )?;
                }
                require(!after_count_dec || matches!(name, Mnemonic::Not | Mnemonic::Mov))?;
                scratch_operation(instruction, stack, &mut scratch, &mut flags);
                continue;
            }
        }
        if name == Mnemonic::Nop {
            continue;
        }
        if name == Mnemonic::Dec && first.register().is_some() && movzx_position(&core).is_some() {
            after_count_dec = true;
        }
        if !matches!(
            name,
            Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Lea | Mnemonic::Bswap
        ) {
            flags = match name {
                Mnemonic::Xor | Mnemonic::And | Mnemonic::Or => Flags::logical(),
                _ => Flags::default(),
            };
        }
        core.push(index);
    }
    require(stack == 0 && depth <= MAX_STACK_DEPTH)?;
    let (prefix, core) = core.split_at(movzx_position(&core)?);
    require(
        core.len() == CORE_SHAPE.len()
            && core
                .iter()
                .zip(CORE_SHAPE)
                .all(|(position, mnemonic)| mnemonic_at(*position) == mnemonic),
    )?;
    let [load, mix, mask, lookup, shift, combine, advance, key_op, count_op]: [&Instruction; 9] =
        std::array::from_fn(|position| &instructions[core[position]].instruction);
    let temp = operand_register(load, 0)?;
    let loaded = view::operand(load, 1).memory()?;
    require(load.op_count() == 2 && temp.size() == 4 && loaded.size == 1)?;
    let temp_root = view::gpr_root(temp);
    require(temp_root != Some(Register::RSP))?;
    for position in prefix {
        let instruction = &instructions[*position].instruction;
        let count = instruction.op_count();
        require(
            is_prefix_instruction(instruction)
                && count != 0
                && operand_root(instruction, 0) == temp_root
                && (1..count).all(|index| {
                    let operand = view::operand(instruction, index);
                    operand.immediate().is_some()
                        || operand.register().and_then(view::gpr_root) == temp_root
                }),
        )?;
    }
    require(loaded.segment == Register::None && loaded.scale == 1)?;
    let mut address_roots: Vec<Option<Register>> = [loaded.base, loaded.index]
        .into_iter()
        .filter(|register| *register != Register::None)
        .map(view::gpr_root)
        .collect();
    if address_roots.contains(&temp_root) {
        require(prefix.len() == 1)?;
        let setup = &instructions[prefix[0]].instruction;
        let value = view::operand(setup, 1).immediate()?;
        require(
            setup.mnemonic() == Mnemonic::Mov
                && setup.op_count() == 2
                && operand_register(setup, 0) == Some(temp)
                && (value & 0xffff_ffff) + loaded.disp == 0,
        )?;
        let position = address_roots.iter().position(|root| *root == temp_root)?;
        address_roots.remove(position);
    } else {
        require(loaded.disp == 0)?;
    }
    require(address_roots.len() == 1)?;
    let source = address_roots[0]?;
    require(shift.op_count() == 2 && view::operand(shift, 0).size() == 4)?;
    let crc = operand_register(shift, 0)?;
    require(
        register_pair(mix, temp, crc)
            && register_immediate(mask, temp, 255)
            && register_immediate(shift, crc, 8)
            && register_pair(combine, crc, temp),
    )?;
    let table_memory = view::operand(lookup, 1).memory()?;
    require(
        lookup.op_count() == 2
            && operand_register(lookup, 0) == Some(temp)
            && table_memory.size == 4,
    )?;
    let table = view::gpr_root(table_memory.base)?;
    require(
        table_memory.segment == Register::None
            && table_memory.disp == 0
            && table_memory.scale == 4
            && view::gpr_root(table_memory.index) == temp_root,
    )?;
    require(
        advance.op_count() == 1
            && operand_root(advance, 0) == Some(source)
            && view::operand(advance, 0).size() as i64 == pointer,
    )?;
    require(count_op.op_count() == 1 && view::operand(count_op, 0).size() as i64 == pointer)?;
    let count_root = operand_root(count_op, 0)?;
    let crc_root = view::gpr_root(crc)?;
    let roots = [
        temp_root?,
        crc_root,
        table,
        source,
        count_root,
        Register::RSP,
    ];
    require(
        roots
            .iter()
            .enumerate()
            .all(|(position, root)| !roots[..position].contains(root)),
    )?;
    require(key_op.op_count() == 2 && operand_register(key_op, 0) == Some(crc))?;
    let state_xor = view::operand(key_op, 1).immediate()?;
    let registers = CrcRegisters {
        source: convention.role_register(source)?,
        count: convention.role_register(count_root)?,
        table: convention.role_register(table)?,
        crc: convention.crc_register(crc)?,
    };
    return Some(CrcLoop {
        address,
        code_ranges: view::instruction_ranges(instructions),
        registers,
        stack_depth: depth as u64,
        state_xor: state_xor as u32,
    });
}

struct CrcScanner<'a> {
    convention: &'static Convention,
    instructions: Vec<Located<'a>>,
}

impl<'a> CrcScanner<'a> {
    fn recognize(&mut self, section: &Section<'a>, head: u64, tail: u64) -> Option<CrcLoop> {
        self.instructions.clear();
        let mut address = head;
        for _ in 0..MAX_SCATTERED_INSTRUCTIONS {
            let located = section.decode(self.convention.arch.bits, address)?;
            let instruction = &located.instruction;
            let end = instruction.next_ip();
            if self
                .instructions
                .iter()
                .any(|other| address < other.instruction.next_ip() && other.instruction.ip() < end)
            {
                return None;
            }
            self.instructions.push(located);
            if address == tail {
                return recognize_instructions(self.convention, &self.instructions, head);
            }
            if matches!(instruction.mnemonic(), Mnemonic::Jmp | Mnemonic::Call) {
                if instruction.op_count() != 1 {
                    return None;
                }
                address = view::operand(instruction, 0).immediate()? as u64;
                continue;
            }
            if !is_scattered_instruction(instruction) {
                return None;
            }
            address = end;
        }
        return None;
    }
}

pub fn discover_crc_loops(pe: &Pe, convention: &'static Convention) -> CrcLoops {
    let mut result = CrcLoops::default();
    let mut scanner = CrcScanner {
        convention,
        instructions: Vec::new(),
    };
    for section in &view::executable_sections(pe) {
        for length in [6, 2] {
            for branch in section
                .branches()
                .filter(|branch| branch.kind == BranchKind::Jcc(5) && branch.length == length)
            {
                let tail = section.base + branch.offset as u64;
                if branch.target == tail || !section.contains(branch.target) {
                    continue;
                }
                if let Some(candidate) = scanner.recognize(section, branch.target, tail) {
                    result.insert(candidate);
                }
            }
        }
    }
    return result;
}

pub fn accelerate_crc<D>(
    uc: &mut Engine<D>,
    arch: &Arch,
    address: u64,
    candidate: &CrcLoop,
    image_start: u64,
    image_end: u64,
    file_ranges: &[(u64, u64)],
) -> Result<Option<CrcAcceleration>> {
    if candidate.address != address {
        return Err(error("crc candidate address mismatch"));
    }
    ensure_code(
        uc,
        &candidate.code_ranges,
        "crc loop bytes changed since discovery",
    )?;
    let roles = candidate.registers;
    let count = uc.reg_read(roles.count)?;
    let source = uc.reg_read(roles.source)?;
    let table = uc.reg_read(roles.table)?;
    if !crc_skippable(source, count, table, image_start, image_end, file_ranges) {
        return Ok(None);
    }
    let stack = uc.reg_read(arch.sp)?;
    let depth = candidate.stack_depth;
    let Some(floor) = stack.checked_sub(depth) else {
        return Ok(None);
    };
    if !writable(&uc.mem_regions(), floor, depth) {
        return Ok(None);
    }
    let frame = span(floor, depth);
    if overlaps(span(source, count), frame)
        || overlaps(span(table, TABLE_BYTES), frame)
        || code_spans(&candidate.code_ranges).any(|range| overlaps(range, frame))
    {
        return Ok(None);
    }
    let crc = uc.reg_read(roles.crc)? as u32;
    let acceleration = skip_crc(
        uc,
        table,
        source,
        count,
        crc,
        candidate.state_xor,
        |uc, crc, source| {
            uc.reg_write(roles.crc, u64::from(crc))?;
            uc.reg_write(roles.source, source)?;
            uc.reg_write(roles.count, 1)?;
            return Ok(());
        },
    )?;
    return Ok(Some(acceleration));
}

pub fn crc_skippable(
    source: u64,
    count: u64,
    table: u64,
    image_start: u64,
    image_end: u64,
    file_ranges: &[(u64, u64)],
) -> bool {
    let source_end = u128::from(source) + u128::from(count);
    let inside = |start: u64, end: u64| start <= source && source_end <= u128::from(end);
    return count > 1
        && count <= MAX_CRC_BYTES
        && (inside(image_start, image_end)
            || file_ranges.iter().any(|(start, end)| inside(*start, *end)))
        && image_start <= table
        && u128::from(table) + u128::from(TABLE_BYTES) <= u128::from(image_end);
}

pub fn skip_crc<D>(
    uc: &mut Engine<D>,
    table: u64,
    source: u64,
    count: u64,
    crc: u32,
    state_xor: u32,
    write: impl FnOnce(&mut Engine<D>, u32, u64) -> Result<()>,
) -> Result<CrcAcceleration> {
    let crc = compute_crc(uc, table, source, count - 1, crc, state_xor)?;
    write(uc, crc, source + count - 1)?;
    return Ok(CrcAcceleration {
        source,
        table,
        skipped_iterations: count - 1,
        state_xor,
    });
}

fn compute_crc<D>(
    uc: &Engine<D>,
    table: u64,
    source: u64,
    count: u64,
    mut crc: u32,
    state_xor: u32,
) -> Result<u32> {
    let table_bytes = uc.mem_read_as_vec(table, TABLE_BYTES as usize)?;
    let values = (0..256)
        .map(|index| read_u32(&table_bytes, index * 4))
        .collect::<Result<Vec<u32>>>()?;
    let mut buffer = vec![0u8; READ_CHUNK.min(count as usize)];
    for start in (0..count).step_by(READ_CHUNK) {
        let length = (count - start).min(READ_CHUNK as u64) as usize;
        uc.mem_read(source + start, &mut buffer[..length])?;
        for byte in &buffer[..length] {
            crc = (crc >> 8) ^ values[((crc ^ u32::from(*byte)) & 255) as usize] ^ state_xor;
        }
    }
    return Ok(crc);
}
