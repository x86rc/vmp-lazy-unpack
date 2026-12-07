use iced_x86::{Instruction, Register};

use crate::arch::BIT32;
use crate::binary::{encode_u32, read_u32};
use crate::error::Result;
use crate::imports::Backend;

fn is_candidate(data: &[u8], offset: usize) -> bool {
    let head = data[offset];
    if head == 0xFF && offset + 6 <= data.len() && matches!(data[offset + 1], 0x15 | 0x25 | 0x35) {
        return true;
    }
    if head == 0x8B && offset + 6 <= data.len() && data[offset + 1] & 0xC7 == 0x05 {
        return true;
    }
    return head == 0xA1;
}

fn memory_target(instruction: &Instruction) -> Option<u64> {
    let absolute =
        instruction.memory_base() == Register::None && instruction.memory_index() == Register::None;
    return absolute.then(|| instruction.memory_displacement64() & BIT32.mask);
}

fn encode_reference(_instruction: &Instruction, destination: u64) -> Result<[u8; 4]> {
    return encode_u32(destination);
}

fn encode_thunk(_address: u64, destination: u64) -> Result<[u8; 6]> {
    let mut thunk = [0xFF, 0x25, 0, 0, 0, 0];
    thunk[2..].copy_from_slice(&encode_u32(destination)?);
    return Ok(thunk);
}

fn thunk_target(output: &[u8], offset: usize, _thunk_va: u64) -> Result<u64> {
    return Ok(u64::from(read_u32(output, offset + 2)?));
}

pub static BACKEND: Backend = Backend {
    arch: &BIT32,
    minimum_instruction_length: 5,
    is_candidate,
    memory_target,
    encode_reference,
    encode_thunk,
    thunk_target,
    scans_api_wrappers: false,
};
