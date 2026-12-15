use x86rc_emu::Register;

use crate::binary::encode_u32;
use crate::error::Result;
use crate::imports::Patch;

use super::{indirect_opcode, Profile};

const NO_OPERATION: u8 = 0x90;
const SHORT_LENGTH: usize = 6;
const ACCUMULATOR_LOAD: u8 = 0xA1;
const ACCUMULATOR_LOAD_LENGTH: usize = 5;

pub static PROFILE: Profile = Profile {
    scratch: &[Register::Eax, Register::Ecx, Register::Edx],
    encoding_order: &ENCODING_ORDER,
    xmm_count: 8,
    accumulator_load_length: Some(ACCUMULATOR_LOAD_LENGTH as u64),
    retarget,
};

const ENCODING_ORDER: [Register; 8] = [
    Register::Eax,
    Register::Ecx,
    Register::Edx,
    Register::Ebx,
    Register::Esp,
    Register::Ebp,
    Register::Esi,
    Register::Edi,
];

fn retarget(patch: &Patch, destination: u64) -> Result<Option<Vec<u8>>> {
    if patch.instruction_size == ACCUMULATOR_LOAD_LENGTH {
        let mut bytes = vec![ACCUMULATOR_LOAD];
        bytes.extend_from_slice(&encode_u32(destination)?);
        return Ok(Some(bytes));
    }
    let mut bytes = vec![NO_OPERATION; patch.instruction_size.saturating_sub(SHORT_LENGTH)];
    if let Some(code) = patch.loaded_register {
        bytes.extend_from_slice(&[0x8B, 0x05 | code << 3]);
        bytes.extend_from_slice(&encode_u32(destination)?);
        return Ok(Some(bytes));
    }
    bytes.extend_from_slice(&indirect_opcode(patch.mnemonic));
    bytes.extend_from_slice(&encode_u32(destination)?);
    return Ok(Some(bytes));
}
