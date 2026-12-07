use crate::api::common::{firmware_table, set_error, FIRM_PROVIDER};
use crate::api::{writable_range, Arguments, Call, Reply};
use crate::error::Result;
use crate::tracer::Engine;
use crate::windows::constants::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOACCESS,
};

fn firmware_buffer(uc: &mut Engine, data: &[u8], output: u64, capacity: u64) -> Result<Reply> {
    let required = data.len() as u64;
    if capacity < required {
        return set_error(uc, ERROR_INSUFFICIENT_BUFFER, required);
    }
    if !writable_range(uc, output, required) {
        return set_error(uc, ERROR_NOACCESS, 0);
    }
    uc.mem_write(output, data)?;
    return Reply::status(required);
}

fn firmware_error(uc: &mut Engine, provider: u64) -> Result<Reply> {
    let code = if provider == FIRM_PROVIDER {
        ERROR_INVALID_FUNCTION
    } else {
        ERROR_INVALID_PARAMETER
    };
    return set_error(uc, code, 0);
}

pub fn enum_system_firmware_tables(
    uc: &mut Engine,
    _call: &Call,
    args: Arguments,
) -> Result<Reply> {
    let provider = args.dword(0);
    if let Some(data) = firmware_table(provider, 0, 0) {
        return firmware_buffer(uc, &data, args[1], args.dword(2));
    }
    return firmware_error(uc, provider);
}

pub fn get_system_firmware_table(uc: &mut Engine, _call: &Call, args: Arguments) -> Result<Reply> {
    let provider = args.dword(0);
    if let Some(data) = firmware_table(provider, 1, args.dword(1)) {
        return firmware_buffer(uc, &data, args[2], args.dword(3));
    }
    return firmware_error(uc, provider);
}
