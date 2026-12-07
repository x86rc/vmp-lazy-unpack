use x86rc_emu::Register;

use crate::binary::encode_u32;
use crate::error::Result;
use crate::imports::Patch;

use super::{transfer_opcode, Profile};

const NO_OPERATION: u8 = 0x90;
const SHORT_LENGTH: usize = 6;

pub static PROFILE: Profile = Profile {
    scratch: &[Register::Eax, Register::Ecx, Register::Edx],
    xmm_count: 8,
    retarget,
};

fn retarget(patch: &Patch, destination: u64) -> Result<Option<Vec<u8>>> {
    let mut bytes = vec![NO_OPERATION; patch.instruction_size.saturating_sub(SHORT_LENGTH)];
    bytes.extend_from_slice(&transfer_opcode(patch.mnemonic));
    bytes.extend_from_slice(&encode_u32(destination)?);
    return Ok(Some(bytes));
}
