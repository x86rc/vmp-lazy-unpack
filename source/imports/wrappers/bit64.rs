use x86rc_emu::Register;

use crate::error::Result;
use crate::imports::Patch;

use super::{indirect_opcode, Profile};

pub(super) const REX_W: u8 = 0x48;
const LONG_LENGTH: usize = 7;

pub static PROFILE: Profile = Profile {
    scratch: &[Register::Rax, Register::R10, Register::R11],
    encoding_order: &ENCODING_ORDER,
    xmm_count: 16,
    accumulator_load_length: None,
    retarget,
};

const ENCODING_ORDER: [Register; 16] = [
    Register::Rax,
    Register::Rcx,
    Register::Rdx,
    Register::Rbx,
    Register::Rsp,
    Register::Rbp,
    Register::Rsi,
    Register::Rdi,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
    Register::R12,
    Register::R13,
    Register::R14,
    Register::R15,
];

fn retarget(patch: &Patch, destination: u64) -> Result<Option<Vec<u8>>> {
    let next = patch.instruction_va + patch.instruction_size as u64;
    let Ok(displacement) = i32::try_from(i128::from(destination) - i128::from(next)) else {
        return Ok(None);
    };
    if let Some(code) = patch.loaded_register {
        if patch.instruction_size != LONG_LENGTH {
            return Ok(None);
        }
        let mut bytes = vec![REX_W | (code >> 3) << 2, 0x8B, 0x05 | (code & 7) << 3];
        bytes.extend_from_slice(&displacement.to_le_bytes());
        return Ok(Some(bytes));
    }
    let mut bytes = Vec::with_capacity(LONG_LENGTH);
    if patch.instruction_size == LONG_LENGTH {
        bytes.push(REX_W);
    }
    bytes.extend_from_slice(&indirect_opcode(patch.mnemonic));
    bytes.extend_from_slice(&displacement.to_le_bytes());
    return Ok(Some(bytes));
}
