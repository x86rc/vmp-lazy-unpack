use iced_x86::{Instruction, Register};

use crate::arch::BIT64;
use crate::binary::read_i32;
use crate::error::{error, Result};
use crate::imports::Backend;

fn is_rex(byte: u8) -> bool {
    return (0x40..=0x4F).contains(&byte);
}

fn is_candidate(data: &[u8], offset: usize) -> bool {
    let head = data[offset];
    if (0x48..=0x4F).contains(&head)
        && offset + 7 <= data.len()
        && data[offset + 1] == 0x8B
        && data[offset + 2] & 0xC7 == 0x05
    {
        return true;
    }
    if is_rex(head)
        && offset + 7 <= data.len()
        && data[offset + 1] == 0xFF
        && matches!(data[offset + 2], 0x15 | 0x25 | 0x35)
    {
        return true;
    }
    return head == 0xFF
        && matches!(data[offset + 1], 0x15 | 0x25 | 0x35)
        && !(offset != 0 && is_rex(data[offset - 1]));
}

fn memory_target(instruction: &Instruction) -> Option<u64> {
    return (instruction.memory_base() == Register::RIP)
        .then(|| instruction.memory_displacement64());
}

fn relative(next: u64, destination: u64) -> Result<[u8; 4]> {
    let displacement = i32::try_from(i128::from(destination) - i128::from(next))
        .map_err(|_| error(format!("iat target out of rel32 range at 0x{:X}", next)))?;
    return Ok(displacement.to_le_bytes());
}

fn encode_reference(instruction: &Instruction, destination: u64) -> Result<[u8; 4]> {
    return relative(instruction.next_ip(), destination);
}

fn encode_thunk(address: u64, destination: u64) -> Result<[u8; 6]> {
    let mut thunk = [0xFF, 0x25, 0, 0, 0, 0];
    thunk[2..].copy_from_slice(&relative(address + 6, destination)?);
    return Ok(thunk);
}

fn thunk_target(output: &[u8], offset: usize, thunk_va: u64) -> Result<u64> {
    let displacement = read_i32(output, offset + 2)?;
    return Ok((thunk_va + 6).wrapping_add_signed(i64::from(displacement)));
}

pub static BACKEND: Backend = Backend {
    arch: &BIT64,
    minimum_instruction_length: 6,
    is_candidate,
    memory_target,
    encode_reference,
    encode_thunk,
    thunk_target,
    scans_api_wrappers: true,
};
