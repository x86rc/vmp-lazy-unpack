use serde_json::json;
use x86rc_emu::{Permission, SharedMemory};

use crate::api::bit32::memory::{memory_arguments, with_memory};
use crate::api::{writable_range, write_region, ApiResult, Arguments, Call, Reply};
use crate::error::Result;
use crate::guest::read_u64_if_set;
use crate::report::{to_object, Object};
use crate::tracer::bit32::state;
use crate::tracer::Engine;
use crate::windows::bit32::memory::{MemoryError, VirtualMemory32};
use crate::windows::constants::{
    MEM_TOP_DOWN, STATUS_ACCESS_VIOLATION, STATUS_CONFLICTING_ADDRESSES, STATUS_INVALID_HANDLE,
    STATUS_INVALID_PAGE_PROTECTION, STATUS_INVALID_PARAMETER, STATUS_INVALID_VIEW_SIZE,
    STATUS_MAPPED_ALIGNMENT, STATUS_MAPPED_FILE_SIZE_ZERO, STATUS_NOT_MAPPED_VIEW,
    STATUS_NO_MEMORY, STATUS_SECTION_PROTECTION, STATUS_SECTION_TOO_BIG,
};
use crate::windows::files::{Handle, View, PAGEFILE_SECTION_NAME, VIEW_LIMIT};
use crate::windows::{round_up, PAGE_SIZE, REGION_ALIGNMENT};

type Pagefile = (SharedMemory, u64, u32, u32);

fn refused(status: u64) -> Result<std::result::Result<u64, ApiResult>> {
    return Ok(Err(ApiResult::Return(status)));
}

pub fn create_pagefile_section(
    uc: &mut Engine,
    call: &Call,
    [object_attributes, protection, attributes, size]: [u64; 4],
) -> Result<std::result::Result<u64, ApiResult>> {
    if ![0x0800_0000, 0x0840_0000, 0x4800_0000].contains(&attributes) {
        return Ok(Err(ApiResult::Unsupported));
    }
    if object_attributes != 0 && call.object_name_pointer(uc, object_attributes)? != 0 {
        return Ok(Err(ApiResult::Unsupported));
    }
    match VirtualMemory32::permissions(protection as u32) {
        Ok(permissions) if permissions != Permission::NONE => {}
        Ok(_) => return refused(STATUS_INVALID_PAGE_PROTECTION),
        Err(status) => return refused(status),
    }
    if size == 0 {
        return refused(STATUS_MAPPED_FILE_SIZE_ZERO);
    }
    if size >= 1 << 63 {
        return refused(STATUS_INVALID_PARAMETER);
    }
    let size = round_up(size, PAGE_SIZE);
    if size > VIEW_LIMIT {
        return refused(STATUS_SECTION_TOO_BIG);
    }
    let section = Handle::Pagefile {
        backing: uc.shared_memory(size),
        size,
        protection: protection as u32,
        attributes: attributes as u32,
    };
    return Ok(Ok(uc.data_mut().process.files.add_handle(section)));
}

pub fn map_pagefile_view(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Option<Reply>> {
    let [handle, process, base_pointer, zero_bits] = *args;
    let Some(Handle::Pagefile {
        backing,
        size,
        protection,
        attributes,
    }) = uc.data().process.files.handles.get(&handle)
    else {
        return Ok(None);
    };
    let record = (*backing, *size, *protection, *attributes);
    let mut details = to_object(json!({ "section_handle": handle }));
    let outcome = map_pagefile(
        uc,
        call,
        record,
        [process, base_pointer, zero_bits],
        &mut details,
    );
    return Ok(Some(match outcome {
        Ok(Some(status)) => Reply::value(status, details)?,
        Ok(None) => Reply::unsupported(details)?,
        Err(MemoryError::Status(status)) => Reply::value(status, details)?,
        Err(MemoryError::Emulator(failure)) => {
            details.insert("memory_error".to_string(), failure.to_string().into());
            Reply::value(STATUS_ACCESS_VIOLATION, details)?
        }
    }));
}

fn map_pagefile(
    uc: &mut Engine,
    call: &Call,
    record: Pagefile,
    [process, base_pointer, zero_bits]: [u64; 3],
    details: &mut Object,
) -> Result<Option<u64>, MemoryError> {
    let (backing, record_size, record_protection, record_attributes) = record;
    let size_pointer = call.stack_slot(uc, 6)?;
    let (mut address, size) = memory_arguments(uc, call, process, base_pointer, size_pointer)?;
    let offset_pointer = call.stack_slot(uc, 5)?;
    if offset_pointer != 0 && !writable_range(uc, offset_pointer, 8) {
        return Ok(Some(STATUS_ACCESS_VIOLATION));
    }
    let offset = read_u64_if_set(uc, offset_pointer)?;
    let inherit = call.stack_dword(uc, 7)?;
    let flags = call.stack_dword(uc, 8)?;
    let mut protection = call.stack_dword(uc, 9)?;
    for (key, value) in [
        ("requested_base", address),
        ("region_size", size),
        ("section_offset", offset),
        ("protection", protection),
        ("allocation_type", flags),
    ] {
        details.insert(key.to_string(), value.into());
    }
    if !(1..=2).contains(&inherit) || zero_bits > 20 {
        return Ok(Some(STATUS_INVALID_PARAMETER));
    }
    if flags & !u64::from(MEM_TOP_DOWN) != 0 {
        return Ok(None);
    }
    let permissions = VirtualMemory32::permissions(protection as u32)?;
    if !VirtualMemory32::permissions(record_protection)?.contains(permissions) {
        return Ok(Some(STATUS_SECTION_PROTECTION));
    }
    if (address | offset) & (REGION_ALIGNMENT - 1) != 0 {
        return Ok(Some(STATUS_MAPPED_ALIGNMENT));
    }
    if offset >= record_size {
        return Ok(Some(STATUS_INVALID_VIEW_SIZE));
    }
    let size = if size != 0 {
        round_up(size, PAGE_SIZE)
    } else {
        record_size - offset
    };
    if offset + size > record_size {
        return Ok(Some(STATUS_INVALID_VIEW_SIZE));
    }
    if uc.data().process.files.view_total_size() + size > VIEW_LIMIT {
        return Ok(Some(STATUS_NO_MEMORY));
    }
    let limit = VirtualMemory32::address_limit(zero_bits);
    if address == 0 {
        address =
            VirtualMemory32::free_address(uc, size, limit, flags & u64::from(MEM_TOP_DOWN) != 0)?;
    }
    let overlaps = VirtualMemory32::overlaps_mapping(uc, address, size);
    if address < REGION_ALIGNMENT || address + size > limit || overlaps {
        return Ok(Some(STATUS_CONFLICTING_ADDRESSES));
    }
    uc.mem_map_shared(address, size, permissions, backing, offset)?;
    if record_attributes & 0x40_0000 != 0 {
        protection |= 0x200;
    }
    if record_attributes & 0x4000_0000 != 0 {
        protection |= 0x400;
    }
    with_memory(uc, true, |memory, _| {
        memory.add_view(address, size, protection as u32, record_protection)
    });
    let tracer = uc.data_mut();
    state(tracer).pagefile_views.insert(address, backing);
    tracer.process.files.add_view(View {
        base: address,
        size,
        name: PAGEFILE_SECTION_NAME.to_string(),
        image: false,
    });
    write_region(uc, call, (base_pointer, size_pointer), (address, size))?;
    details.insert("base_address".to_string(), address.into());
    details.insert("region_size".to_string(), size.into());
    return Ok(Some(0));
}

pub fn nt_unmap_view_of_section(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let [process, address, ..] = *args;
    if process != call.current_process() {
        return Reply::status(STATUS_INVALID_HANDLE);
    }
    let Some((base, size)) = uc
        .data()
        .process
        .files
        .view_containing(address)
        .map(|view| (view.base, view.size))
    else {
        return Reply::status(STATUS_NOT_MAPPED_VIEW);
    };
    uc.mem_unmap(base, size)?;
    let tracer = uc.data_mut();
    tracer.process.files.remove_view(base);
    let state = state(tracer);
    state.section_memory.remove_view(base);
    state.pagefile_views.remove(&base);
    return Reply::status(0);
}
