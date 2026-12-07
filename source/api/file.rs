use serde_json::json;
use x86rc_emu::Error;

use crate::api::common::put;
use crate::api::{writable_range, Arguments, Call, Reply};
use crate::error::Result;
use crate::guest::{read_u64, read_unicode_string, utf16_bytes, write_ptr, write_ptr_if_set};
use crate::report::{to_object, Object};
use crate::tracer::writes::record_image_write;
use crate::tracer::Engine;
use crate::windows::constants::{
    STATUS_ACCESS_DENIED, STATUS_ACCESS_VIOLATION, STATUS_BUFFER_OVERFLOW, STATUS_END_OF_FILE,
    STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_HANDLE, STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_TYPE_MISMATCH,
};
use crate::windows::files::{FileHandle, Handle};
use crate::windows::{round_up, PAGE_SIZE};

const USE_FILE_POINTER_POSITION: i64 = -2;

fn status_block_writable(uc: &Engine, call: &Call, address: u64) -> bool {
    return writable_range(uc, address, call.arch.ptr * 2);
}

fn io_status(
    uc: &mut Engine,
    call: &Call,
    address: u64,
    status: u64,
    information: u64,
) -> Result<u64> {
    if !status_block_writable(uc, call, address) {
        return Ok(STATUS_ACCESS_VIOLATION);
    }
    write_ptr_if_set(uc, call.arch, address, status)?;
    write_ptr(uc, call.arch, address + call.arch.ptr, information)?;
    return Ok(status);
}

fn reply_status(
    uc: &mut Engine,
    call: &Call,
    address: u64,
    status: u64,
    details: Object,
) -> Result<Reply> {
    let status = io_status(uc, call, address, status, 0)?;
    return Reply::value(status, details);
}

fn requested_name(uc: &Engine, call: &Call, attributes: u64) -> Result<Option<String>, Error> {
    if call.arch.bits == 32 {
        return call.object_name(uc, attributes).map(Some);
    }
    if attributes == 0 {
        return Ok(None);
    }
    return match call.object_name_pointer(uc, attributes)? {
        0 => Ok(None),
        descriptor => read_unicode_string(uc, call.arch, descriptor, 4096).map(Some),
    };
}

fn open_existing_file(
    uc: &mut Engine,
    call: &Call,
    args: Arguments,
    options: u64,
) -> Result<Reply> {
    let [output, _, attributes, status_block] = *args;
    let strict = call.arch.bits == 32;
    if strict
        && (!writable_range(uc, output, call.arch.ptr)
            || !status_block_writable(uc, call, status_block))
    {
        return Reply::status(STATUS_ACCESS_VIOLATION);
    }
    let name = match requested_name(uc, call, attributes) {
        Ok(name) => name,
        Err(_) if strict => return Reply::status(STATUS_ACCESS_VIOLATION),
        Err(failure) => return Err(failure.into()),
    };
    let mut details = Object::new();
    if let Some(name) = &name {
        details.insert("requested_file".to_string(), name.clone().into());
    }
    let files = &mut uc.data_mut().process.files;
    let handle = files.open(name.as_deref().unwrap_or_default());
    let mut status = STATUS_OBJECT_NAME_NOT_FOUND;
    if let Some(handle) = handle {
        if let Some(Handle::File(file)) = files.handles.get_mut(&handle).filter(|_| strict) {
            file.position = 0;
            file.access = args.dword(1) as u32;
            file.mode = (options & 0x3E) as u32;
        }
        write_ptr_if_set(uc, call.arch, output, handle)?;
        status = 0;
    }
    if strict {
        let information = u64::from(handle.is_some());
        let status = io_status(uc, call, status_block, status, information)?;
        return Reply::value(status, details);
    }
    if status_block != 0 {
        write_ptr(uc, call.arch, status_block, status)?;
        write_ptr(uc, call.arch, status_block + call.arch.ptr, 0)?;
    }
    return Reply::value(status, details);
}

pub fn nt_open_file(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let options = if call.arch.bits == 32 {
        call.stack_slot(uc, 5)?
    } else {
        0
    };
    return open_existing_file(uc, call, args, options);
}

pub fn nt_create_file(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let disposition = call.stack_dword(uc, 7)?;
    if disposition != 1 && disposition != 3 {
        return reply_status(
            uc,
            call,
            args[3],
            STATUS_ACCESS_DENIED,
            to_object(json!({ "create_disposition": disposition })),
        );
    }
    let options = call.stack_slot(uc, 8)?;
    return open_existing_file(uc, call, args, options);
}

fn file_record(uc: &Engine, handle: u64) -> std::result::Result<FileHandle, u64> {
    return match uc.data().process.files.handles.get(&handle) {
        Some(Handle::File(file)) => Ok(file.clone()),
        Some(_) => Err(STATUS_OBJECT_TYPE_MISMATCH),
        None => Err(STATUS_INVALID_HANDLE),
    };
}

fn set_position(uc: &mut Engine, handle: u64, value: u64) {
    if let Some(Handle::File(file)) = uc.data_mut().process.files.handles.get_mut(&handle) {
        file.position = value;
    }
}

pub fn nt_read_file(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let [handle, event, apc_routine, _] = *args;
    let status_block = call.stack_slot(uc, 4)?;
    let buffer = call.stack_slot(uc, 5)?;
    let length = call.stack_dword(uc, 6)?;
    let offset_pointer = call.stack_slot(uc, 7)?;
    let mut details =
        to_object(json!({ "handle": handle, "buffer": buffer, "requested_size": length }));
    let file = match file_record(uc, handle) {
        Ok(file) => file,
        Err(status) => return reply_status(uc, call, status_block, status, details),
    };
    if event != 0 || apc_routine != 0 {
        return reply_status(uc, call, status_block, STATUS_NOT_SUPPORTED, details);
    }
    if !status_block_writable(uc, call, status_block) {
        return Reply::value(STATUS_ACCESS_VIOLATION, details);
    }
    let mut offset = file.position as i64;
    if offset_pointer != 0 {
        let Ok(requested) = read_u64(uc, offset_pointer) else {
            return reply_status(uc, call, status_block, STATUS_ACCESS_VIOLATION, details);
        };
        if requested as i64 != USE_FILE_POINTER_POSITION {
            offset = requested as i64;
        }
    }
    if offset < 0 {
        return reply_status(uc, call, status_block, STATUS_INVALID_PARAMETER, details);
    }
    let offset = offset as u64;
    details.insert("file".to_string(), file.name.as_ref().into());
    details.insert("offset".to_string(), offset.into());
    if length == 0 {
        return reply_status(uc, call, status_block, 0, details);
    }
    if offset >= file.data.len() as u64 {
        return reply_status(uc, call, status_block, STATUS_END_OF_FILE, details);
    }
    let chunk = &file.data[offset as usize..(offset + length).min(file.data.len() as u64) as usize];
    if !writable_range(uc, buffer, chunk.len() as u64) {
        return reply_status(uc, call, status_block, STATUS_ACCESS_VIOLATION, details);
    }
    uc.mem_write(buffer, chunk)?;
    let tracer = uc.data();
    if buffer < tracer.process.image_end && tracer.process.image_start < buffer + chunk.len() as u64
    {
        record_image_write(uc, buffer, chunk.len() as u64, 0);
    }
    let read = chunk.len() as u64;
    set_position(uc, handle, offset + read);
    details.insert("bytes_read".to_string(), read.into());
    let status = io_status(uc, call, status_block, 0, read)?;
    return Reply::value(status, details);
}

fn basic_file_information() -> Vec<u8> {
    let mut info = vec![0u8; 40];
    info[32] = 1;
    return info;
}

fn standard_file_information(size: u64) -> Vec<u8> {
    let mut info = vec![0u8; 24];
    put(&mut info, 0, round_up(size, PAGE_SIZE), 8);
    put(&mut info, 8, size, 8);
    put(&mut info, 16, 1, 4);
    return info;
}

fn name_information(name: &str) -> Vec<u8> {
    let units = utf16_bytes(name);
    let mut info = vec![0u8; 4];
    put(&mut info, 0, units.len() as u64, 4);
    info.extend_from_slice(&units);
    return info;
}

fn file_information(file: &FileHandle, class: u64) -> Option<Vec<u8>> {
    let size = file.data.len() as u64;
    return match class {
        4 => Some(basic_file_information()),
        5 => Some(standard_file_information(size)),
        9 => Some(name_information(&file.name)),
        14 => Some(file.position.to_le_bytes().to_vec()),
        18 => {
            let mut info = basic_file_information();
            info.extend_from_slice(&standard_file_information(size));
            info.resize(76, 0);
            info.extend_from_slice(&file.access.to_le_bytes());
            info.extend_from_slice(&file.position.to_le_bytes());
            info.extend_from_slice(&file.mode.to_le_bytes());
            info.extend_from_slice(&[0; 4]);
            info.extend_from_slice(&name_information(&file.name));
            Some(info)
        }
        _ => None,
    };
}

pub fn nt_query_information_file(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let [handle, status_block, output, _] = *args;
    let class = call.stack_dword(uc, 4)?;
    let details = to_object(json!({ "handle": handle, "information_class": class }));
    let file = match file_record(uc, handle) {
        Ok(file) => file,
        Err(status) => return reply_status(uc, call, status_block, status, details),
    };
    let Some(info) = file_information(&file, class) else {
        return reply_status(uc, call, status_block, STATUS_INVALID_INFO_CLASS, details);
    };
    let length = args.dword(3);
    let minimum = match class {
        9 => 4,
        18 => 104,
        _ => info.len() as u64,
    };
    if length < minimum {
        return reply_status(uc, call, status_block, STATUS_INFO_LENGTH_MISMATCH, details);
    }
    let written = length.min(info.len() as u64);
    if !status_block_writable(uc, call, status_block) || !writable_range(uc, output, written) {
        return Reply::value(STATUS_ACCESS_VIOLATION, details);
    }
    uc.mem_write(output, &info[..written as usize])?;
    let status = if length >= info.len() as u64 {
        0
    } else {
        STATUS_BUFFER_OVERFLOW
    };
    let status = io_status(uc, call, status_block, status, written)?;
    return Reply::value(status, details);
}

pub fn nt_set_information_file(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let [handle, status_block, data, _] = *args;
    let class = call.stack_dword(uc, 4)?;
    let details = to_object(json!({ "handle": handle, "information_class": class }));
    if let Err(status) = file_record(uc, handle) {
        return reply_status(uc, call, status_block, status, details);
    }
    if class != 14 {
        return reply_status(uc, call, status_block, STATUS_INVALID_INFO_CLASS, details);
    }
    if args.dword(3) < 8 {
        return reply_status(uc, call, status_block, STATUS_INFO_LENGTH_MISMATCH, details);
    }
    if !status_block_writable(uc, call, status_block) {
        return Reply::value(STATUS_ACCESS_VIOLATION, details);
    }
    let Ok(offset) = read_u64(uc, data).map(|offset| offset as i64) else {
        return reply_status(uc, call, status_block, STATUS_ACCESS_VIOLATION, details);
    };
    if offset < 0 {
        return reply_status(uc, call, status_block, STATUS_INVALID_PARAMETER, details);
    }
    set_position(uc, handle, offset as u64);
    return reply_status(uc, call, status_block, 0, details);
}

pub fn nt_query_attributes_file(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let [attributes, output, ..] = *args;
    let Ok(name) = call.object_name(uc, attributes) else {
        return Reply::status(STATUS_ACCESS_VIOLATION);
    };
    let details = to_object(json!({ "requested_file": name }));
    if !uc.data().process.files.has_file(&name) {
        return Reply::value(STATUS_OBJECT_NAME_NOT_FOUND, details);
    }
    let info = basic_file_information();
    if !writable_range(uc, output, info.len() as u64) {
        return Reply::value(STATUS_ACCESS_VIOLATION, details);
    }
    uc.mem_write(output, &info)?;
    return Reply::value(0, details);
}
