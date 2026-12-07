use serde_json::json;

use crate::api::common::{self, set_error};
use crate::api::{writable_range, write_region, Arguments, Call, Reply};
use crate::error::Result;
use crate::guest::{read_ptr, write_u32_if_set};
use crate::report::{to_object, Object};
use crate::tracer::bit32::{state, State};
use crate::tracer::Engine;
use crate::windows::bit32::memory::{MemoryError, VirtualMemory32};
use crate::windows::constants::{
    ERROR_INVALID_ADDRESS, ERROR_INVALID_PARAMETER, ERROR_NOACCESS, ERROR_NOT_ENOUGH_MEMORY,
    STATUS_ACCESS_VIOLATION, STATUS_CONFLICTING_ADDRESSES, STATUS_INVALID_HANDLE,
    STATUS_MEMORY_NOT_ALLOCATED, STATUS_NOT_COMMITTED, STATUS_NO_MEMORY,
};

fn status_of(failure: MemoryError) -> u64 {
    return match failure {
        MemoryError::Status(status) => status,
        MemoryError::Emulator(_) => STATUS_ACCESS_VIOLATION,
    };
}

pub fn in_section(state: &State, address: u64) -> bool {
    return state.section_memory.allocation(address).is_some();
}

pub fn manager(state: &State, address: u64) -> &VirtualMemory32 {
    if in_section(state, address) {
        return &state.section_memory;
    }
    return &state.virtual_memory;
}

fn slot(state: &mut State, section: bool) -> &mut VirtualMemory32 {
    return if section {
        &mut state.section_memory
    } else {
        &mut state.virtual_memory
    };
}

pub fn with_memory<T>(
    uc: &mut Engine,
    section: bool,
    operation: impl FnOnce(&mut VirtualMemory32, &mut Engine) -> T,
) -> T {
    let mut memory = std::mem::take(slot(state(uc.data_mut()), section));
    let result = operation(&mut memory, uc);
    *slot(state(uc.data_mut()), section) = memory;
    return result;
}

fn managed_by_section(uc: &mut Engine, address: u64) -> Option<bool> {
    let state = state(uc.data_mut());
    let section = in_section(state, address);
    return manager(state, address).allocation(address).map(|_| section);
}

pub fn memory_arguments(
    uc: &Engine,
    call: &Call,
    process: u64,
    base: u64,
    size: u64,
) -> Result<(u64, u64), MemoryError> {
    if process != call.current_process() {
        return Err(MemoryError::Status(STATUS_INVALID_HANDLE));
    }
    if !writable_range(uc, base, call.arch.ptr) || !writable_range(uc, size, call.arch.ptr) {
        return Err(MemoryError::Status(STATUS_ACCESS_VIOLATION));
    }
    return Ok((
        read_ptr(uc, call.arch, base)?,
        read_ptr(uc, call.arch, size)?,
    ));
}

fn allocate(
    uc: &mut Engine,
    call: &Call,
    args: Arguments,
    details: &mut Object,
) -> Result<(u64, u64), MemoryError> {
    let [process, base, zero_bits, size] = *args;
    let (address, length) = memory_arguments(uc, call, process, base, size)?;
    let flags = call.stack_dword(uc, 4)? as u32;
    let protection = call.stack_dword(uc, 5)? as u32;
    *details = to_object(
        json!({ "requested_base": address, "region_size": length, "allocation_type": flags, "protection": protection }),
    );
    let region = with_memory(uc, false, |memory, uc| {
        memory.allocate(uc, address, length, zero_bits, flags, protection)
    })?;
    write_region(uc, call, (base, size), region)?;
    return Ok(region);
}

pub fn nt_allocate_virtual_memory(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let mut details = Object::new();
    return match allocate(uc, call, args, &mut details) {
        Ok((address, length)) => {
            details.insert("base_address".to_string(), address.into());
            details.insert("region_size".to_string(), length.into());
            Reply::value(0, details)
        }
        Err(failure) => Reply::value(status_of(failure), details),
    };
}

fn free(uc: &mut Engine, call: &Call, args: Arguments) -> Result<(), MemoryError> {
    let [process, base, size, flags] = *args;
    let (address, length) = memory_arguments(uc, call, process, base, size)?;
    let region = with_memory(uc, false, |memory, uc| {
        memory.free(uc, address, length, flags as u32)
    })?;
    write_region(uc, call, (base, size), region)?;
    return Ok(());
}

pub fn nt_free_virtual_memory(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    return Reply::status(free(uc, call, args).err().map_or(0, status_of));
}

fn protect(uc: &mut Engine, call: &Call, args: Arguments) -> Result<bool, MemoryError> {
    let [process, base, size, protection] = *args;
    let (address, length) = memory_arguments(uc, call, process, base, size)?;
    let Some(section) = managed_by_section(uc, address) else {
        return Ok(false);
    };
    let old_pointer = call.stack_slot(uc, 4)?;
    if !writable_range(uc, old_pointer, 4) {
        return Err(MemoryError::Status(STATUS_ACCESS_VIOLATION));
    }
    let (start, length, old) = with_memory(uc, section, |memory, uc| {
        memory.protect(uc, address, length, protection as u32)
    })?;
    write_u32_if_set(uc, old_pointer, old.into())?;
    write_region(uc, call, (base, size), (start, length))?;
    return Ok(true);
}

pub fn nt_protect_virtual_memory(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    return match protect(uc, call, args) {
        Ok(true) => Reply::status(0),
        Ok(false) => common::nt_protect_virtual_memory(uc, call, args),
        Err(failure) => Reply::status(status_of(failure)),
    };
}

fn memory_error(uc: &mut Engine, failure: MemoryError) -> Result<Reply> {
    let code = match status_of(failure) {
        STATUS_NO_MEMORY => ERROR_NOT_ENOUGH_MEMORY,
        STATUS_CONFLICTING_ADDRESSES | STATUS_MEMORY_NOT_ALLOCATED | STATUS_NOT_COMMITTED => {
            ERROR_INVALID_ADDRESS
        }
        STATUS_ACCESS_VIOLATION => ERROR_NOACCESS,
        _ => ERROR_INVALID_PARAMETER,
    };
    return set_error(uc, code, 0);
}

pub fn virtual_alloc(uc: &mut Engine, _call: &Call, args: Arguments) -> Result<Reply> {
    let [address, size, flags, protection] = *args;
    return match with_memory(uc, false, |memory, uc| {
        memory.allocate(uc, address, size, 0, flags as u32, protection as u32)
    }) {
        Ok((address, size)) => Reply::value(address, to_object(json!({ "allocation_size": size }))),
        Err(failure) => memory_error(uc, failure),
    };
}

pub fn virtual_free(uc: &mut Engine, _call: &Call, args: Arguments) -> Result<Reply> {
    let [address, size, flags, _] = *args;
    return match with_memory(uc, false, |memory, uc| {
        memory.free(uc, address, size, flags as u32)
    }) {
        Ok(_) => Reply::status(1),
        Err(failure) => memory_error(uc, failure),
    };
}

pub fn virtual_protect(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let [address, size, protection, old_pointer] = *args;
    let Some(section) = managed_by_section(uc, address) else {
        return common::virtual_protect(uc, call, args);
    };
    if !writable_range(uc, old_pointer, 4) {
        return memory_error(uc, MemoryError::Status(STATUS_ACCESS_VIOLATION));
    }
    return match with_memory(uc, section, |memory, uc| {
        memory.protect(uc, address, size, protection as u32)
    }) {
        Ok((_, _, old)) => {
            write_u32_if_set(uc, old_pointer, old.into())?;
            Reply::status(1)
        }
        Err(failure) => memory_error(uc, failure),
    };
}
