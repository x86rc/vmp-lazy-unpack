use iced_x86::{Mnemonic, Register};

use crate::accelerate::{Argument, Convention};
use crate::arch::{BIT64, GPR32, GPR64};

pub static CONVENTION: Convention = Convention {
    arch: &BIT64,
    role_registers: &GPR64,
    crc_registers: &GPR32,
    nonvolatile: &[
        Register::RBX,
        Register::RBP,
        Register::RSI,
        Register::RDI,
        Register::R12,
        Register::R13,
        Register::R14,
        Register::R15,
    ],
    home_displacements: &[8, 16, 24, 32],
    flag_stack_mnemonics: Some((Mnemonic::Pushfq, Mnemonic::Popfq)),
    flag_writes_clear_comparison: true,
    preserved_vectors: 6..16,
    arguments: [
        Argument::Register(x86rc_emu::Register::Rcx),
        Argument::Register(x86rc_emu::Register::Rdx),
        Argument::Register(x86rc_emu::Register::R8),
        Argument::Register(x86rc_emu::Register::R9),
        Argument::Stack(0x28),
        Argument::Stack(0x30),
        Argument::Stack(0x38),
    ],
    state_size: 24,
    probabilities_offset: 16,
    frame_size: 0x40,
};
