use iced_x86::Register;

use crate::accelerate::{Argument, Convention};
use crate::arch::{BIT32, GPR32};

pub static CONVENTION: Convention = Convention {
    arch: &BIT32,
    role_registers: GPR32.split_at(8).0,
    crc_registers: GPR32.split_at(8).0,
    nonvolatile: &[Register::RBX, Register::RBP, Register::RSI, Register::RDI],
    home_displacements: &[4, 8, 12, 16],
    flag_stack_mnemonics: None,
    flag_writes_clear_comparison: false,
    preserved_vectors: 0..8,
    arguments: [
        Argument::Stack(4),
        Argument::Stack(8),
        Argument::Stack(12),
        Argument::Stack(16),
        Argument::Stack(20),
        Argument::Stack(24),
        Argument::Stack(28),
    ],
    state_size: 16,
    probabilities_offset: 12,
    frame_size: 0x20,
};
