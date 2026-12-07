pub mod bit32;
pub mod bit64;
pub mod crc;
pub mod crc_legacy;
pub mod lzma;
mod matcher;
mod vectors;
mod view;

use std::ops::Range;

use iced_x86::{Mnemonic, Register};
use x86rc_emu::{Engine, Permission, Region};

use crate::arch::{Arch, XMM};
use crate::error::{error, Result};

#[derive(Clone, Copy, Debug)]
pub enum Argument {
    Register(x86rc_emu::Register),
    Stack(u64),
}

pub struct Convention {
    pub arch: &'static Arch,
    pub role_registers: &'static [x86rc_emu::Register],
    pub crc_registers: &'static [x86rc_emu::Register],
    pub nonvolatile: &'static [Register],
    pub home_displacements: &'static [i64],
    pub flag_stack_mnemonics: Option<(Mnemonic, Mnemonic)>,
    pub flag_writes_clear_comparison: bool,
    pub preserved_vectors: Range<usize>,
    pub arguments: [Argument; 7],
    pub state_size: u64,
    pub probabilities_offset: u64,
    pub frame_size: u64,
}

impl Convention {
    fn role_register(&self, root: Register) -> Option<x86rc_emu::Register> {
        return self
            .role_registers
            .get(root.number())
            .filter(|_| root.is_gpr64())
            .copied();
    }

    fn crc_register(&self, register: Register) -> Option<x86rc_emu::Register> {
        return self
            .crc_registers
            .get(register.number())
            .filter(|_| register.is_gpr32())
            .copied();
    }

    fn preserved(&self) -> impl Iterator<Item = x86rc_emu::Register> + '_ {
        return self
            .nonvolatile
            .iter()
            .filter_map(|root| self.role_register(*root))
            .chain(XMM[self.preserved_vectors.clone()].iter().copied());
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeRange {
    pub start: u64,
    pub code: Vec<u8>,
}

type Span = (i128, i128);

fn span(start: u64, length: u64) -> Span {
    return (i128::from(start), i128::from(start) + i128::from(length));
}

fn overlaps(left: Span, right: Span) -> bool {
    return left.0 < right.1 && right.0 < left.1;
}

fn code_spans(ranges: &[CodeRange]) -> impl Iterator<Item = Span> + '_ {
    return ranges
        .iter()
        .map(|range| span(range.start, range.code.len() as u64));
}

fn ensure_code<D>(uc: &Engine<D>, ranges: &[CodeRange], message: &'static str) -> Result<()> {
    for range in ranges {
        if uc.mem_read_as_vec(range.start, range.code.len())? != range.code {
            return Err(error(message));
        }
    }
    return Ok(());
}

fn writable(regions: &[Region], start: u64, length: u64) -> bool {
    return regions.iter().any(|region| {
        region.begin <= start
            && u128::from(start) + u128::from(length) <= u128::from(region.end) + 1
            && region.permission.contains(Permission::WRITE)
    });
}
