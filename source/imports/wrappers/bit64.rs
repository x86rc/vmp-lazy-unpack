use x86rc_emu::Register;

use crate::error::Result;
use crate::imports::Patch;

use super::{transfer_opcode, Profile};

pub(super) const REX_W: u8 = 0x48;
const LONG_LENGTH: usize = 7;

pub static PROFILE: Profile = Profile {
    scratch: &[Register::Rax, Register::R10, Register::R11],
    xmm_count: 16,
    retarget,
};

fn retarget(patch: &Patch, destination: u64) -> Result<Option<Vec<u8>>> {
    let next = patch.instruction_va + patch.instruction_size as u64;
    let Ok(displacement) = i32::try_from(i128::from(destination) - i128::from(next)) else {
        return Ok(None);
    };
    let mut bytes = Vec::with_capacity(LONG_LENGTH);
    if patch.instruction_size == LONG_LENGTH {
        bytes.push(REX_W);
    }
    bytes.extend_from_slice(&transfer_opcode(patch.mnemonic));
    bytes.extend_from_slice(&displacement.to_le_bytes());
    return Ok(Some(bytes));
}
