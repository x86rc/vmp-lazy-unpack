use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use iced_x86::{Instruction, InstructionInfoFactory, Mnemonic, Register};
use serde_json::json;

use crate::accelerate::lzma::LzmaSite;
use crate::accelerate::view::{self, Located, Operand, Section};
use crate::accelerate::Convention;
use crate::report::to_object;
use crate::x86;

const MAX_NODES: usize = 64;
const MAX_PENDING: usize = 128;
const STEP_BUDGET: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Op {
    Add,
    And,
    Mul,
    Or,
    Shl,
    Shr,
    Sub,
    Xor,
}

impl Op {
    fn commutative(&self) -> bool {
        return matches!(self, Op::Add | Op::And | Op::Mul | Op::Or | Op::Xor);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Value {
    Int(i128),
    Node(Rc<Node>),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Comparison {
    left: Value,
    right: Value,
    left_register: Option<Register>,
    right_register: Option<Register>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Node {
    Register(Register, usize),
    Memory(Value, usize, u64),
    Stack(i64),
    Unknown(u64, Option<Register>),
    Opaque(u64),
    Low(Value, u32),
    Partial(Option<Value>, Value, usize, u32),
    Signed(Value, usize),
    Flags(Option<Comparison>),
    Binary(Op, Value, Value),
}

impl Value {
    fn node(node: Node) -> Value {
        return Value::Node(Rc::new(node));
    }

    fn stack(offset: i64) -> Value {
        return Value::node(Node::Stack(offset));
    }

    fn as_int(&self) -> Option<i128> {
        return match self {
            Value::Int(value) => Some(*value),
            _ => None,
        };
    }

    fn as_node(&self) -> Option<&Node> {
        return match self {
            Value::Node(node) => Some(node),
            _ => None,
        };
    }

    fn as_stack(&self) -> Option<i64> {
        return match self.as_node() {
            Some(Node::Stack(offset)) => Some(*offset),
            _ => None,
        };
    }

    fn count_exceeds(&self, limit: usize) -> bool {
        let mut count = 0;
        let mut pending: Vec<&Value> = vec![self];
        while let Some(value) = pending.pop() {
            let Value::Node(node) = value else {
                continue;
            };
            count += 1;
            if count > limit {
                return true;
            }
            match &**node {
                Node::Memory(address, _, _) => pending.push(address),
                Node::Low(inner, _) | Node::Signed(inner, _) => pending.push(inner),
                Node::Partial(old, inner, _, _) => {
                    pending.push(inner);
                    if let Some(old) = old {
                        pending.push(old);
                    }
                }
                Node::Flags(Some(comparison)) => {
                    count += 1;
                    pending.push(&comparison.right);
                    pending.push(&comparison.left);
                }
                Node::Binary(_, left, right) => {
                    pending.push(right);
                    pending.push(left);
                }
                _ => {}
            }
        }
        return count > limit;
    }
}

fn int_mask(bits: u32) -> i128 {
    if bits >= 127 {
        return i128::MAX;
    }
    return (1i128 << bits) - 1;
}

fn sign_extended(value: Value, size: usize) -> Value {
    let bits = size as u32 * 8;
    return match value {
        Value::Int(number) if number & (1i128 << (bits - 1)) != 0 => {
            Value::Int(number - (1i128 << bits))
        }
        Value::Int(number) => Value::Int(number),
        other => Value::node(Node::Signed(other, size)),
    };
}

fn bound_parts(value: &Value) -> Option<(Value, Value)> {
    let Some(Node::Binary(Op::Mul, left, right)) = value.as_node() else {
        return None;
    };
    for (shifted, probability) in [(left, right), (right, left)] {
        let Some(Node::Binary(Op::Shr, range, amount)) = shifted.as_node() else {
            continue;
        };
        if amount.as_int() == Some(11)
            && matches!(probability.as_node(), Some(Node::Memory(_, 2, _)))
        {
            return Some((range.clone(), probability.clone()));
        }
    }
    return None;
}

fn normalized_source(code: &Value) -> Option<Value> {
    let Some(Node::Binary(Op::Or | Op::Add | Op::Xor, left, right)) = code.as_node() else {
        return None;
    };
    for (shifted, byte) in [(left, right), (right, left)] {
        let Some(Node::Binary(Op::Shl, _, amount)) = shifted.as_node() else {
            continue;
        };
        if amount.as_int() != Some(8) {
            continue;
        }
        if let Some(Node::Memory(address, 1, _)) = byte.as_node() {
            return Some(address.clone());
        }
    }
    return None;
}

fn register_nodes(value: &Value, out: &mut Vec<(Register, usize)>) {
    let Some(node) = value.as_node() else {
        return;
    };
    match node {
        Node::Register(root, size) => out.push((*root, *size)),
        Node::Memory(address, _, _) => register_nodes(address, out),
        Node::Low(inner, _) | Node::Signed(inner, _) => register_nodes(inner, out),
        Node::Partial(old, inner, _, _) => {
            if let Some(old) = old {
                register_nodes(old, out);
            }
            register_nodes(inner, out);
        }
        Node::Flags(Some(comparison)) => register_nodes(&comparison.right, out),
        Node::Binary(_, left, right) => {
            register_nodes(left, out);
            register_nodes(right, out);
        }
        _ => {}
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Zero,
    One,
}

#[derive(Clone)]
struct Bit {
    branch: u64,
    probability: Value,
    bound: Value,
    range: Value,
    code: Value,
    code_register: Register,
    side: Side,
}

#[derive(Clone)]
struct State {
    pc: u64,
    registers: HashMap<Register, Value>,
    stack: HashMap<(i64, usize), Value>,
    sp: i64,
    comparison: Option<Comparison>,
    bit: Option<Bit>,
    store: Option<(u64, Value)>,
    visited: HashSet<u64>,
}

impl State {
    fn new(pc: u64) -> State {
        return State {
            pc,
            registers: HashMap::new(),
            stack: HashMap::new(),
            sp: 0,
            comparison: None,
            bit: None,
            store: None,
            visited: HashSet::new(),
        };
    }

    fn fork(&self, pc: u64) -> State {
        let mut state = self.clone();
        state.pc = pc;
        return state;
    }

    fn register(&self, root: Register) -> Option<&Value> {
        return self.registers.get(&root);
    }

    fn set_register(&mut self, root: Register, value: Value) {
        self.registers.insert(root, value);
    }

    fn push(&mut self, pointer: i64, value: Value) {
        self.sp -= pointer;
        self.stack.insert((self.sp, pointer as usize), value);
    }

    fn pop(&mut self, pointer: i64) -> Option<Value> {
        let value = self.stack.get(&(self.sp, pointer as usize)).cloned();
        self.sp += pointer;
        return value;
    }
}

pub(super) struct Matcher<'a> {
    convention: &'static Convention,
    sections: &'a [Section<'a>],
    instructions: HashMap<u64, Option<Located<'a>>>,
    factory: InstructionInfoFactory,
    opaque: Cell<u64>,
}

impl<'a> Matcher<'a> {
    pub(super) fn new(convention: &'static Convention, sections: &'a [Section<'a>]) -> Matcher<'a> {
        return Matcher {
            convention,
            sections,
            instructions: HashMap::new(),
            factory: InstructionInfoFactory::new(),
            opaque: Cell::new(0),
        };
    }

    pub(super) fn convention(&self) -> &'static Convention {
        return self.convention;
    }

    pub(super) fn pointer(&self) -> i64 {
        return self.convention.arch.ptr as i64;
    }

    pub(super) fn decode(&mut self, address: u64) -> Option<Located<'a>> {
        if let Some(cached) = self.instructions.get(&address) {
            return *cached;
        }
        let located = view::find_section(self.sections, address)
            .and_then(|section| section.decode(self.convention.arch.bits, address));
        self.instructions.insert(address, located);
        return located;
    }

    fn opaque(&self) -> Value {
        let id = self.opaque.get() + 1;
        self.opaque.set(id);
        return Value::node(Node::Opaque(id));
    }

    fn expression(&self, op: Op, left: Value, right: Value) -> Value {
        if let (Value::Int(a), Value::Int(b)) = (&left, &right) {
            let folded = match op {
                Op::Add => a.wrapping_add(*b),
                Op::Sub => a.wrapping_sub(*b),
                Op::Mul => a.wrapping_mul(*b),
                Op::And => a & b,
                Op::Or => a | b,
                Op::Xor => a ^ b,
                Op::Shl => a.wrapping_shl((b & 63) as u32),
                Op::Shr => a >> (b & 63),
            };
            return Value::Int(folded);
        }
        if matches!(op, Op::Add | Op::Sub | Op::Or | Op::Xor) && right.as_int() == Some(0) {
            return left;
        }
        if op == Op::Mul && right.as_int() == Some(1) {
            return left;
        }
        if matches!(op, Op::Sub | Op::Xor) && left == right {
            return Value::Int(0);
        }
        let result = Value::node(Node::Binary(op, left.clone(), right.clone()));
        if result.count_exceeds(MAX_NODES) {
            return self.opaque();
        }
        if op.commutative() && left > right {
            return Value::node(Node::Binary(op, right, left));
        }
        return result;
    }

    fn low(&self, value: Value, bits: u32) -> Value {
        if let Value::Int(number) = value {
            return Value::Int(number & int_mask(bits));
        }
        match value.as_node() {
            Some(Node::Memory(_, size, _)) | Some(Node::Register(_, size))
                if *size as u32 * 8 <= bits =>
            {
                return value;
            }
            Some(Node::Low(_, inner_bits)) if *inner_bits <= bits => return value,
            _ => {}
        }
        let mut value = value;
        if let Some(Node::Binary(op, left, right)) = value.as_node() {
            if !matches!(op, Op::Shl | Op::Shr) {
                let unwrap = |part: &Value| match part.as_node() {
                    Some(Node::Low(inner, inner_bits)) if *inner_bits == bits => inner.clone(),
                    _ => part.clone(),
                };
                value = self.expression(*op, unwrap(left), unwrap(right));
            }
        }
        return Value::node(Node::Low(value, bits));
    }

    fn read_register(&self, state: &State, register: Register, size: usize) -> Value {
        let root = view::root(register);
        if root == Register::RSP {
            return Value::stack(state.sp);
        }
        let mut value = state
            .register(root)
            .cloned()
            .unwrap_or_else(|| Value::node(Node::Register(root, size)));
        let mut shift: u32 = if view::high_byte(register) { 8 } else { 0 };
        while let Some(Node::Partial(_, inner, partial_size, partial_shift)) = value.as_node() {
            if !(*partial_shift <= shift
                && shift + size as u32 * 8 <= *partial_shift + *partial_size as u32 * 8)
            {
                break;
            }
            shift -= *partial_shift;
            let inner = inner.clone();
            value = inner;
        }
        if let Value::Int(number) = value {
            return Value::Int((number >> shift) & int_mask(size as u32 * 8));
        }
        if shift != 0 {
            value = self.expression(Op::Shr, value, Value::Int(i128::from(shift)));
        }
        if size < 4 {
            return self.low(value, size as u32 * 8);
        }
        return value;
    }

    fn address(&self, state: &State, memory: view::Memory) -> Value {
        let mut base = if memory.base != Register::None {
            self.read_register(state, memory.base, 8)
        } else {
            Value::Int(0)
        };
        if let Some(offset) = base.as_stack() {
            if !memory.indexed() {
                return Value::stack(offset.wrapping_add(memory.disp));
            }
        }
        if memory.indexed() {
            let index = self.read_register(state, memory.index, 8);
            let scaled = self.expression(Op::Mul, index, Value::Int(i128::from(memory.scale)));
            base = self.expression(Op::Add, base, scaled);
        }
        return self.expression(Op::Add, base, Value::Int(i128::from(memory.disp)));
    }

    fn read(&self, state: &State, instruction: &Instruction, operand: Operand) -> Value {
        return match operand {
            Operand::Immediate(value) => Value::Int(i128::from(value)),
            Operand::Register(register) => self.read_register(state, register, register.size()),
            Operand::Memory(memory) => {
                let address = self.address(state, memory);
                if let Some(offset) = address.as_stack() {
                    return state
                        .stack
                        .get(&(offset, memory.size))
                        .cloned()
                        .unwrap_or_else(|| Value::node(Node::Unknown(instruction.ip(), None)));
                }
                Value::node(Node::Memory(address, memory.size, instruction.ip()))
            }
            Operand::Other => Value::node(Node::Unknown(instruction.ip(), None)),
        };
    }

    fn write(
        &self,
        state: &mut State,
        instruction: &Instruction,
        operand: Operand,
        value: Value,
    ) -> bool {
        match operand {
            Operand::Register(register) => {
                let root = view::root(register);
                let size = register.size();
                if root == Register::RSP {
                    let Some(offset) = value.as_stack() else {
                        return false;
                    };
                    state.sp = offset;
                } else if size >= 4 {
                    let stored = match value {
                        Value::Int(number) => Value::Int(number & int_mask(size as u32 * 8)),
                        other => other,
                    };
                    state.set_register(root, stored);
                } else {
                    let old = state.register(root).cloned();
                    let shift: u32 = if view::high_byte(register) { 8 } else { 0 };
                    let combined = match (&old, &value) {
                        (Some(Value::Int(old_number)), Value::Int(new_number)) => {
                            let mask = int_mask(size as u32 * 8) << shift;
                            Value::Int((old_number & !mask) | ((new_number << shift) & mask))
                        }
                        _ => {
                            let node = Value::node(Node::Partial(old, value, size, shift));
                            if node.count_exceeds(MAX_NODES) {
                                self.opaque()
                            } else {
                                node
                            }
                        }
                    };
                    state.set_register(root, combined);
                }
            }
            Operand::Memory(memory) => {
                let address = self.address(state, memory);
                if let Some(start) = address.as_stack() {
                    state.stack.retain(|(offset, size), _| {
                        !(start < offset + *size as i64 && *offset < start + memory.size as i64)
                    });
                    state.stack.insert((start, memory.size), value);
                } else if memory.size == 2 {
                    if let Some(bit) = &state.bit {
                        if let Some(Node::Memory(probability_address, _, _)) =
                            bit.probability.as_node()
                        {
                            if address == *probability_address {
                                state.store = Some((instruction.ip(), value));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        return true;
    }

    fn step(&mut self, state: &mut State, located: &Located) -> bool {
        let instruction = &located.instruction;
        let name = instruction.mnemonic();
        let count = instruction.op_count();
        let pointer = self.pointer();
        let first = view::operand(instruction, 0);
        let flag_stack = self.convention.flag_stack_mnemonics;
        let unknown = || Value::node(Node::Unknown(instruction.ip(), None));
        let written = match name {
            mnemonic if flag_stack.is_some_and(|(push, _)| push == mnemonic) => {
                state.push(pointer, Value::node(Node::Flags(state.comparison.clone())));
                None
            }
            mnemonic if flag_stack.is_some_and(|(_, pop)| pop == mnemonic) => {
                state.comparison = match state.pop(pointer).as_ref().and_then(Value::as_node) {
                    Some(Node::Flags(comparison)) => comparison.clone(),
                    _ => None,
                };
                return true;
            }
            Mnemonic::Push if count == 1 => {
                let value = self.read(state, instruction, first);
                state.push(pointer, value);
                None
            }
            Mnemonic::Pop if count == 1 => Some(state.pop(pointer).unwrap_or_else(unknown)),
            Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd if count == 2 => {
                let source = view::operand(instruction, 1);
                let value = self.read(state, instruction, source);
                Some(if matches!(name, Mnemonic::Movsx | Mnemonic::Movsxd) {
                    sign_extended(value, source.size())
                } else {
                    value
                })
            }
            Mnemonic::Lea if count == 2 => Some(match view::operand(instruction, 1) {
                Operand::Memory(memory) => self.address(state, memory),
                _ => unknown(),
            }),
            Mnemonic::Cmp if count == 2 => {
                let second = view::operand(instruction, 1);
                state.comparison = Some(Comparison {
                    left: self.read(state, instruction, first),
                    right: self.read(state, instruction, second),
                    left_register: first.register().map(view::root),
                    right_register: second.register().map(view::root),
                });
                return true;
            }
            mnemonic @ (Mnemonic::Add
            | Mnemonic::Sub
            | Mnemonic::And
            | Mnemonic::Or
            | Mnemonic::Xor
            | Mnemonic::Shl
            | Mnemonic::Sal
            | Mnemonic::Shr
            | Mnemonic::Sar
            | Mnemonic::Imul)
                if count == 2 || count == 3 =>
            {
                let left_operand = if count == 3 {
                    view::operand(instruction, 1)
                } else {
                    first
                };
                let right_operand = view::operand(instruction, count - 1);
                let left = self.read(state, instruction, left_operand);
                let mut right = self.read(state, instruction, right_operand);
                let shift = matches!(
                    mnemonic,
                    Mnemonic::Shl | Mnemonic::Sal | Mnemonic::Shr | Mnemonic::Sar
                );
                if let (true, Value::Int(number)) = (shift, &right) {
                    right = Value::Int(number & if first.size() == 8 { 63 } else { 31 });
                }
                Some(match (left.as_stack(), right.as_int()) {
                    (Some(offset), Some(amount))
                        if matches!(mnemonic, Mnemonic::Add | Mnemonic::Sub) =>
                    {
                        let amount = if mnemonic == Mnemonic::Add {
                            amount
                        } else {
                            -amount
                        };
                        Value::stack(offset.wrapping_add(amount as i64))
                    }
                    _ => {
                        let op = match mnemonic {
                            Mnemonic::Add => Op::Add,
                            Mnemonic::Sub => Op::Sub,
                            Mnemonic::And => Op::And,
                            Mnemonic::Or => Op::Or,
                            Mnemonic::Xor => Op::Xor,
                            Mnemonic::Shl | Mnemonic::Sal => Op::Shl,
                            Mnemonic::Shr | Mnemonic::Sar => Op::Shr,
                            _ => Op::Mul,
                        };
                        self.expression(op, left, right)
                    }
                })
            }
            mnemonic @ (Mnemonic::Inc | Mnemonic::Dec) if count == 1 => {
                let current = self.read(state, instruction, first);
                let delta = if mnemonic == Mnemonic::Inc { 1 } else { -1 };
                Some(self.expression(Op::Add, current, Value::Int(delta)))
            }
            Mnemonic::Nop | Mnemonic::Clc | Mnemonic::Stc | Mnemonic::Cmc => None,
            _ => {
                for root in view::written_roots(&mut self.factory, instruction) {
                    if root == Register::RSP {
                        return false;
                    }
                    state.set_register(
                        root,
                        Value::node(Node::Unknown(instruction.ip(), Some(root))),
                    );
                }
                if let Operand::Memory(memory) = first {
                    if self.address(state, memory).as_stack().is_some() {
                        self.write(state, instruction, first, unknown());
                    }
                }
                None
            }
        };
        if let Some(value) = written {
            if !self.write(state, instruction, first, value) {
                return false;
            }
        }
        if self.convention.flag_writes_clear_comparison && view::writes_flags(instruction) {
            state.comparison = None;
        }
        return true;
    }

    pub(super) fn match_seed(&mut self, seed: &Located) -> Vec<LzmaSite> {
        let seed_instruction = &seed.instruction;
        let register = seed_instruction.op0_register();
        let root = view::root(register);
        let initial = Value::node(Node::Register(root, register.size()));
        let mut first = State::new(seed_instruction.ip());
        first.set_register(root, initial.clone());
        let mut pending = vec![first];
        let mut found: Vec<LzmaSite> = Vec::new();
        let mut steps = 0;
        let pointer = self.pointer();
        while let Some(mut state) = pending.pop() {
            if steps >= STEP_BUDGET {
                break;
            }
            while steps < STEP_BUDGET && !state.visited.contains(&state.pc) {
                state.visited.insert(state.pc);
                let Some(located) = self.decode(state.pc) else {
                    break;
                };
                steps += 1;
                let instruction = located.instruction;
                let next_pc = instruction.next_ip();
                let name = instruction.mnemonic();
                if matches!(name, Mnemonic::Jmp | Mnemonic::Call) {
                    let target = self.read(&state, &instruction, view::operand(&instruction, 0));
                    let Some(target) = target.as_int() else {
                        break;
                    };
                    if name == Mnemonic::Call {
                        state.push(pointer, Value::Int(i128::from(next_pc)));
                    }
                    let Ok(target) = u64::try_from(target) else {
                        break;
                    };
                    state.pc = target;
                    continue;
                }
                if name == Mnemonic::Ret {
                    let Some(Value::Int(target)) = state.pop(pointer) else {
                        break;
                    };
                    let Ok(target) = u64::try_from(target) else {
                        break;
                    };
                    state.pc = target;
                    continue;
                }
                if x86::is_jump(name) {
                    let Some(target) = view::operand(&instruction, 0).immediate() else {
                        break;
                    };
                    let target = target as u64;
                    let mut taken = state.fork(target);
                    if let Some(comparison) = state.comparison.clone() {
                        let bound_on_right = bound_parts(&comparison.right).is_some();
                        let (bound, code, code_register) = if bound_on_right {
                            (comparison.right, comparison.left, comparison.left_register)
                        } else {
                            (comparison.left, comparison.right, comparison.right_register)
                        };
                        let (lower, valid) = match (bound_on_right, name) {
                            (true, Mnemonic::Jb) | (false, Mnemonic::Ja) => (true, true),
                            (true, Mnemonic::Jae) | (false, Mnemonic::Jbe) => (false, true),
                            _ => (false, false),
                        };
                        if let (Some((range, probability)), true, Some(code_register)) =
                            (bound_parts(&bound), valid, code_register)
                        {
                            if range == *state.register(root).unwrap_or(&initial) {
                                let (fall, jump) = if lower {
                                    (Side::One, Side::Zero)
                                } else {
                                    (Side::Zero, Side::One)
                                };
                                let bit = Bit {
                                    branch: instruction.ip(),
                                    probability,
                                    bound,
                                    range,
                                    code,
                                    code_register,
                                    side: fall,
                                };
                                taken.bit = Some(Bit {
                                    side: jump,
                                    ..bit.clone()
                                });
                                state.bit = Some(bit);
                                state.store = None;
                                taken.store = None;
                            }
                        }
                    }
                    if target != next_pc && pending.len() < MAX_PENDING {
                        pending.push(taken);
                    }
                    state.pc = next_pc;
                    continue;
                }
                if !self.step(&mut state, &located) {
                    break;
                }
                if self.record_store(&state, root, seed_instruction, &initial, &mut found) {
                    break;
                }
                state.pc = next_pc;
            }
        }
        return found
            .into_iter()
            .filter(|site| {
                ["zero_store", "one_store", "source_register"]
                    .into_iter()
                    .all(|key| site.report.contains_key(key))
            })
            .collect();
    }

    fn record_store(
        &self,
        state: &State,
        root: Register,
        seed: &Instruction,
        initial: &Value,
        found: &mut Vec<LzmaSite>,
    ) -> bool {
        let (Some(bit), Some((store, value))) = (&state.bit, &state.store) else {
            return false;
        };
        let probability = &bit.probability;
        let limit = Value::Int(2048);
        let five = Value::Int(5);
        let zero = {
            let difference = self.expression(Op::Sub, limit, probability.clone());
            let shifted = self.expression(Op::Shr, difference, five.clone());
            self.expression(Op::Add, probability.clone(), shifted)
        };
        let one = {
            let shifted = self.expression(Op::Shr, probability.clone(), five);
            self.expression(Op::Sub, probability.clone(), shifted)
        };
        let expected = self.low(if bit.side == Side::Zero { zero } else { one }, 16);
        if *value != expected {
            return false;
        }
        let (range_value, code_value) = if bit.side == Side::Zero {
            (bit.bound.clone(), bit.code.clone())
        } else {
            (
                self.expression(Op::Sub, bit.range.clone(), bit.bound.clone()),
                self.expression(Op::Sub, bit.code.clone(), bit.bound.clone()),
            )
        };
        let code_default = Value::node(Node::Register(bit.code_register, 4));
        let code_current = state
            .register(bit.code_register)
            .cloned()
            .unwrap_or(code_default);
        if state.register(root) != Some(&range_value) || code_current != code_value {
            return false;
        }
        let Some(Node::Memory(_, _, probability_load)) = probability.as_node() else {
            return false;
        };
        let index = match found
            .iter()
            .position(|site| site.bound_branch == bit.branch)
        {
            Some(index) => index,
            None => {
                found.push(LzmaSite {
                    address: seed.ip(),
                    bound_branch: bit.branch,
                    report: to_object(json!({
                        "address": seed.ip(),
                        "bound_branch": bit.branch,
                        "range_register": x86::register_name(root),
                        "code_register": x86::register_name(bit.code_register),
                        "probability_load": *probability_load,
                    })),
                });
                found.len() - 1
            }
        };
        let report = &mut found[index].report;
        let side = if bit.side == Side::Zero {
            "zero_store"
        } else {
            "one_store"
        };
        report.insert(side.to_string(), (*store).into());
        let shifted_initial = self.expression(Op::Shl, initial.clone(), Value::Int(8));
        if let Some(source) = normalized_source(&bit.code) {
            if bit.range == shifted_initial {
                let mut registers = Vec::new();
                register_nodes(&source, &mut registers);
                for (register, size) in registers {
                    let incremented = self.expression(
                        Op::Add,
                        Value::node(Node::Register(register, size)),
                        Value::Int(1),
                    );
                    if state.register(register) == Some(&incremented) {
                        report.insert(
                            "source_register".to_string(),
                            x86::register_name(register).into(),
                        );
                    }
                }
            }
        }
        return true;
    }
}
