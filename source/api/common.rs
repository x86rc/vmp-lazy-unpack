use serde_json::{json, Value};
use x86rc_emu::Permission;

use crate::api::{
    bit32, entry, file, finish_query, writable_range, write_region, ApiResult, Arguments, Call,
    Handler, Query, Reply, ReturnLength, Target,
};
use crate::binary;
use crate::error::{error, Result};
use crate::guest::{
    decode_utf16, decode_utf16_strict, read_ascii, read_ptr, read_u32, read_u64_if_set,
    read_unicode_bytes, read_unicode_string, read_utf16, unicode_string_header, utf16_bytes,
    write_ptr_if_set, write_u32_if_set, write_u64_if_set,
};
use crate::report::{hex, to_object, Object};
use crate::tracer::{heap_allocate, try_heap_allocate, Engine, Platform, Process};
use crate::windows::bit32::memory::VirtualMemory32;
use crate::windows::constants::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER, ERROR_MOD_NOT_FOUND,
    ERROR_NOACCESS, ERROR_NOT_ENOUGH_MEMORY, MEM_COMMIT, MEM_FREE, MEM_IMAGE, MEM_MAPPED,
    MEM_PRIVATE, PROCESS_ID, STATUS_ACCESS_DENIED, STATUS_ACCESS_VIOLATION, STATUS_BUFFER_TOO_SMALL,
    STATUS_DATATYPE_MISALIGNMENT, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_ADDRESS,
    STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED,
    STATUS_OBJECT_NAME_NOT_FOUND, STATUS_PORT_NOT_SET, THREAD_ID,
};
use crate::windows::files::Handle;
use crate::windows::{
    basename, normalize_module_name, round_down, round_up, system32_path, ExportKey, NTDLL,
    PAGE_SIZE, REGION_ALIGNMENT,
};

pub const FIRM_PROVIDER: u64 = 0x4649_524D;
const RSMB_PROVIDER: u64 = 0x5253_4D42;

const TICK_COUNT: u64 = 0x1234_5678;

fn smbios_table() -> Vec<u8> {
    let mut system = vec![1, 27, 0x00, 0x01, 1, 2, 3, 4];
    system.extend_from_slice(&[
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ]);
    system.extend_from_slice(&[6, 5, 6]);
    system.extend_from_slice(b"Generic\0Desktop\0");
    system.extend_from_slice(b"1.0\0");
    system.extend_from_slice(b"00000000\0Standard\0Desktop\0\0");
    system.extend_from_slice(&[127, 4, 0xFF, 0xFF, 0, 0]);
    let mut table = vec![0, 3, 2, 0];
    table.extend_from_slice(&(system.len() as u32).to_le_bytes());
    table.extend_from_slice(&system);
    return table;
}

pub fn firmware_table(provider: u64, action: u64, table: u64) -> Option<Vec<u8>> {
    return match (provider, action, table) {
        (RSMB_PROVIDER, 0, _) => Some(vec![0; 4]),
        (RSMB_PROVIDER, 1, 0) => Some(smbios_table()),
        _ => None,
    };
}

pub fn put(data: &mut [u8], offset: u64, value: u64, size: usize) {
    let offset = offset as usize;
    data[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
}

pub fn put_ptr(call: &Call, data: &mut [u8], offset: u64, value: u64) {
    put(data, offset, value, call.arch.ptr_len());
}

fn is_wow64(uc: &Engine) -> bool {
    return matches!(&uc.data().platform, Platform::Bit32(state) if state.wow64);
}

pub fn set_error(uc: &mut Engine, code: u64, result: u64) -> Result<Reply> {
    uc.data_mut().process.last_error = code;
    return Reply::status(result);
}

pub fn return_success(_uc: &mut Engine, _call: &Call, _: Arguments) -> Result<Reply> {
    return Reply::status(1);
}

pub fn return_zero(_uc: &mut Engine, _call: &Call, _: Arguments) -> Result<Reply> {
    return Reply::status(0);
}

pub fn get_version(uc: &mut Engine, _call: &Call, _: Arguments) -> Result<Reply> {
    let version = uc.data().catalog.windows;
    return Reply::status(
        u64::from(version.build) << 16 | u64::from(version.minor) << 8 | u64::from(version.major),
    );
}

fn version_info(uc: &mut Engine, address: u64, ansi: bool, rtl: bool) -> Result<Reply> {
    let version = uc.data().catalog.windows;
    let size = read_u32(uc, address)?;
    let (basic, extended) = if ansi { (148, 156) } else { (276, 284) };
    if size != basic && size != extended {
        return Reply::status(if rtl { STATUS_INVALID_PARAMETER } else { 0 });
    }
    let mut fields = vec![
        (0, 4, size),
        (4, 4, version.major.into()),
        (8, 4, version.minor.into()),
        (12, 4, version.build.into()),
        (16, 4, version.platform_id.into()),
    ];
    if size == extended {
        fields.extend([
            (basic, 2, version.service_pack_major.into()),
            (basic + 2, 2, version.service_pack_minor.into()),
            (basic + 4, 2, version.suite_mask.into()),
            (basic + 6, 1, version.product_type.into()),
        ]);
    }
    let mut info = vec![0u8; size as usize];
    for (offset, width, value) in fields {
        put(&mut info, offset, value, width);
    }
    uc.mem_write(address, &info)?;
    return Reply::status(if rtl { 0 } else { 1 });
}

fn module_handle(uc: &mut Engine, name: u64, wide: bool) -> Result<Reply> {
    let text = if wide {
        read_utf16(uc, name)?
    } else {
        read_ascii(uc, name)?
    };
    let requested = normalize_module_name(&text);
    let result = uc
        .data()
        .process
        .module_bases
        .get(&requested)
        .copied()
        .unwrap_or(0);
    return Reply::value(result, to_object(json!({ "requested_module": requested })));
}

pub fn get_module_filename_w(uc: &mut Engine, _call: &Call, args: Arguments) -> Result<Reply> {
    let [module, buffer, ..] = *args;
    let capacity = args.dword(2);
    if capacity == 0 {
        return Reply::status(0);
    }
    let Some(path) = uc.data().process.module_paths.get(&module).cloned() else {
        return set_error(uc, ERROR_MOD_NOT_FOUND, 0);
    };
    let mut encoded = utf16_bytes(&path);
    let length = encoded.len() as u64 / 2;
    encoded.truncate(2 * (capacity - 1) as usize);
    encoded.extend_from_slice(&[0, 0]);
    uc.mem_write(buffer, &encoded)?;
    if length >= capacity {
        uc.data_mut().process.last_error = ERROR_INSUFFICIENT_BUFFER;
    }
    return Reply::value(
        length.min(capacity),
        to_object(json!({ "module_path": path })),
    );
}

pub fn get_module_filename_a(uc: &mut Engine, _call: &Call, args: Arguments) -> Result<Reply> {
    let (module, buffer) = (args[0], args[1]);
    let capacity = args.dword(2);
    if capacity == 0 {
        return Reply::status(0);
    }
    let Some(path) = uc.data().process.module_paths.get(&module).cloned() else {
        return set_error(uc, ERROR_MOD_NOT_FOUND, 0);
    };
    let mut encoded = path.as_bytes().to_vec();
    let length = encoded.len() as u64;
    encoded.truncate((capacity - 1) as usize);
    encoded.push(0);
    uc.mem_write(buffer, &encoded)?;
    if length >= capacity {
        uc.data_mut().process.last_error = ERROR_INSUFFICIENT_BUFFER;
    }
    return Reply::value(
        length.min(capacity),
        to_object(json!({ "module_path": path })),
    );
}

pub fn get_proc_address(uc: &mut Engine, _call: &Call, args: Arguments) -> Result<Reply> {
    let [module, name, ..] = *args;
    let (key, requested) = if name <= 0xFFFF {
        (ExportKey::Ordinal(name), Value::from(name))
    } else {
        let name = read_ascii(uc, name)?.to_lowercase();
        (ExportKey::Name(name.clone()), Value::from(name))
    };
    let result = uc
        .data()
        .process
        .export_lookup
        .get(&(module, key))
        .copied()
        .unwrap_or(0);
    return Reply::value(result, to_object(json!({ "requested_export": requested })));
}

pub fn local_alloc(uc: &mut Engine, _call: &Call, args: Arguments) -> Result<Reply> {
    let (flags, size) = (args.dword(0), args[1]);
    let details = to_object(json!({ "allocation_size": size, "allocation_flags": flags }));
    if flags & !0xF70 != 0 {
        return Reply::unsupported(details);
    }
    let result = match try_heap_allocate(uc, size)? {
        Some(address) => {
            uc.data_mut().process.local_allocations.insert(address);
            address
        }
        None => {
            uc.data_mut().process.last_error = ERROR_NOT_ENOUGH_MEMORY;
            0
        }
    };
    return Reply::value(result, details);
}

pub fn local_free(uc: &mut Engine, _call: &Call, args: Arguments) -> Result<Reply> {
    let memory = args[0];
    let process = &mut uc.data_mut().process;
    if memory == 0 {
        return Reply::status(0);
    }
    if process.local_allocations.remove(&memory) {
        process.heap_allocations.remove(&memory);
        return Reply::status(0);
    }
    return set_error(uc, ERROR_INVALID_HANDLE, memory);
}

fn allocate(uc: &mut Engine, size: u64) -> Result<Reply> {
    let result = heap_allocate(uc, size)?;
    return Reply::value(result, to_object(json!({ "allocation_size": size })));
}

pub fn heap_size(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    return Reply::status(
        uc.data()
            .process
            .heap_allocations
            .get(&args[2])
            .copied()
            .unwrap_or(call.arch.mask),
    );
}

pub fn virtual_protect(uc: &mut Engine, _call: &Call, args: Arguments) -> Result<Reply> {
    write_u32_if_set(uc, args[3], 0x40)?;
    return Reply::status(1);
}

pub fn nt_protect_virtual_memory(uc: &mut Engine, call: &Call, _: Arguments) -> Result<Reply> {
    let written = call
        .stack_slot(uc, 4)
        .and_then(|old| write_u32_if_set(uc, old, 0x20));
    return Reply::status(if written.is_ok() {
        0
    } else {
        STATUS_ACCESS_VIOLATION
    });
}

fn set_process_affinity(process: &mut Process, mask: u64) -> bool {
    if mask == 0 || mask & !process.system_affinity_mask != 0 {
        return false;
    }
    process.process_affinity_mask = mask;
    process.thread_affinity_mask &= mask;
    if process.thread_affinity_mask == 0 {
        process.thread_affinity_mask = mask;
    }
    return true;
}

fn set_thread_affinity(process: &mut Process, mask: u64) -> bool {
    if mask == 0 || mask & !process.process_affinity_mask != 0 {
        return false;
    }
    process.thread_affinity_mask = mask;
    return true;
}

fn set_affinity_information(
    uc: &mut Engine,
    call: &Call,
    mut details: Object,
    [input, length]: [u64; 2],
    handle_error: Option<u64>,
    apply: fn(&mut Process, u64) -> bool,
) -> Result<Reply> {
    if length != call.arch.ptr {
        return Reply::value(STATUS_INFO_LENGTH_MISMATCH, details);
    }
    if let Some(status) = handle_error {
        return Reply::value(status, details);
    }
    let Ok(mask) = read_ptr(uc, call.arch, input) else {
        return Reply::value(STATUS_ACCESS_VIOLATION, details);
    };
    details.insert("affinity_mask".to_string(), hex(mask));
    let accepted = apply(&mut uc.data_mut().process, mask);
    let status = if accepted {
        0
    } else {
        STATUS_INVALID_PARAMETER
    };
    return Reply::value(status, details);
}

fn refuse(call: &Call, status: u64, details: Object) -> Result<Reply> {
    if call.arch.bits == 32 {
        return Reply::value(status, details);
    }
    return Reply::unsupported(details);
}

pub fn nt_set_information_process(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let [handle, _, input, _] = *args;
    let (class, length) = (args.dword(1), args.dword(3));
    let details = to_object(
        json!({ "handle": handle, "information_class": class, "input_address": input, "input_length": length }),
    );
    let handle_error = (handle != call.current_process()).then_some(STATUS_INVALID_HANDLE);
    if class == 21 {
        return set_affinity_information(
            uc,
            call,
            details,
            [input, length],
            handle_error,
            set_process_affinity,
        );
    }
    if class != 40 {
        return Reply::unsupported(details);
    }
    let size = 8 + call.arch.ptr;
    let failure = handle_error.or((length != size).then_some(STATUS_INFO_LENGTH_MISMATCH));
    if let Some(status) = failure {
        return refuse(call, status, details);
    }
    let Ok(value) = uc.mem_read_as_vec(input, size as usize) else {
        return refuse(call, STATUS_ACCESS_VIOLATION, details);
    };
    if value.iter().any(|byte| *byte != 0) {
        return Reply::unsupported(details);
    }
    return Reply::value(0, details);
}

fn process_information_blob(uc: &Engine, call: &Call, class: u64) -> Option<Vec<u8>> {
    let process = &uc.data().process;
    let ptr = call.arch.ptr;
    return match class {
        0 => {
            let mut info = vec![0u8; 6 * ptr as usize];
            put(&mut info, 0, 0x103, 4);
            put_ptr(call, &mut info, ptr, call.arch.peb_base);
            put_ptr(call, &mut info, 2 * ptr, process.process_affinity_mask);
            put(&mut info, 3 * ptr, 8, 4);
            put_ptr(call, &mut info, 4 * ptr, PROCESS_ID);
            Some(info)
        }
        12 => Some(vec![0; 4]),
        21 => Some(process.process_affinity_mask.to_le_bytes()[..ptr as usize].to_vec()),
        7 | 30 => Some(vec![0; ptr as usize]),
        31 => Some(vec![1, 0, 0, 0]),
        _ => None,
    };
}

fn query_wow64_debug_information(
    uc: &mut Engine,
    call: &Call,
    args: Arguments,
    mut details: Object,
) -> Result<Reply> {
    let [handle, _, output, _] = *args;
    let (class, length) = (args.dword(1), args.dword(3));
    let Ok(returned) = call.stack_slot(uc, 4) else {
        return Reply::value(STATUS_ACCESS_VIOLATION, details);
    };
    details.insert("return_length_address".to_string(), hex(returned));
    if returned != 0 && !writable_range(uc, returned, 4) {
        return Reply::value(STATUS_ACCESS_VIOLATION, details);
    }
    let result = if length != 4 {
        STATUS_INFO_LENGTH_MISMATCH
    } else if let Some(status) = call.handle_error(uc, handle, Target::Process) {
        status
    } else if !writable_range(uc, output, 4) {
        STATUS_ACCESS_VIOLATION
    } else if class == 30 {
        STATUS_PORT_NOT_SET
    } else {
        uc.mem_write(output, &[0; 4])?;
        0
    };
    let return_length = if result == 0 || result == STATUS_PORT_NOT_SET {
        4
    } else {
        0xFFFF_FFFC
    };
    write_u32_if_set(uc, returned, return_length)?;
    details.insert("return_length".to_string(), return_length.into());
    return Reply::value(result, details);
}

pub fn nt_query_information_process(
    uc: &mut Engine,
    call: &Call,
    args: Arguments,
) -> Result<Reply> {
    let [handle, _, output, _] = *args;
    let (class, length) = (args.dword(1), args.dword(3));
    let mut details = to_object(
        json!({ "handle": handle, "information_class": class, "output_address": hex(output), "output_length": length }),
    );
    if call.arch.ptr == 4 && is_wow64(uc) && matches!(class, 7 | 30) {
        return query_wow64_debug_information(uc, call, args, details);
    }
    let Some(info) = process_information_blob(uc, call, class) else {
        return Reply::unsupported(details);
    };
    if length != 0 && output & 3 != 0 {
        return Reply::value(STATUS_DATATYPE_MISALIGNMENT, details);
    }
    let Ok(returned) = call.stack_slot(uc, 4) else {
        return Reply::value(STATUS_ACCESS_VIOLATION, details);
    };
    details.insert("return_length_address".to_string(), hex(returned));
    let handle_error = if class == 12 {
        (handle != call.current_process()).then_some(STATUS_INVALID_HANDLE)
    } else {
        call.handle_error(uc, handle, Target::Process)
    };
    let query = Query {
        output,
        length,
        returned,
        exact: true,
        store: ReturnLength::Checked,
    };
    let result = finish_query(uc, &query, &info, handle_error)?;
    return Reply::value(
        if result == 0 && class == 30 {
            STATUS_PORT_NOT_SET
        } else {
            result
        },
        details,
    );
}

fn basic_information_bytes(
    call: &Call,
    [base, allocation, size]: [u64; 3],
    [allocation_protect, state, protect, kind]: [u32; 4],
) -> Vec<u8> {
    let ptr = call.arch.ptr;
    let mut info = vec![0u8; call.arch.nt.memory_basic_information_size as usize];
    put_ptr(call, &mut info, 0, base);
    put_ptr(call, &mut info, ptr, allocation);
    put(&mut info, 2 * ptr, allocation_protect.into(), 4);
    put_ptr(call, &mut info, 3 * ptr, size);
    put(&mut info, 4 * ptr, state.into(), 4);
    put(&mut info, 4 * ptr + 4, protect.into(), 4);
    put(&mut info, 4 * ptr + 8, kind.into(), 4);
    return info;
}

fn region_basic_information(uc: &Engine, call: &Call, page: u64) -> Result<Vec<u8>> {
    let tracer = uc.data();
    let regions = uc.mem_regions();
    let Some(region) = regions
        .iter()
        .find(|region| region.begin <= page && page <= region.end)
    else {
        let end = regions
            .iter()
            .map(|region| region.begin)
            .filter(|begin| *begin > page)
            .min()
            .unwrap_or(call.arch.user_top);
        return Ok(basic_information_bytes(call, [page, 0, end - page], [0, MEM_FREE, 0, 0]));
    };
    let mut allocation = region.begin;
    let mut protection = VirtualMemory32::protection_of(region.permission.bits());
    let mut kind = MEM_PRIVATE;
    if call.arch.emu_heap_base <= page && page < call.arch.emu_heap_base + call.arch.emu_heap_size {
        allocation = call.arch.emu_heap_base;
        protection = 4;
    } else if tracer.process.image_heap.0 <= page && page < tracer.process.image_heap.1 {
        allocation = tracer.process.image_heap.0;
        protection = 4;
    } else if tracer.in_module(page) {
        allocation = tracer.process.image_start;
        kind = MEM_IMAGE;
    } else if tracer
        .process
        .module_bases
        .values()
        .any(|base| *base == region.begin)
        || region.begin == call.arch.host_image_base
    {
        kind = MEM_IMAGE;
    } else if let Some(view) = tracer.process.files.view_at(region.begin) {
        kind = if view.image { MEM_IMAGE } else { MEM_MAPPED };
    }
    return Ok(basic_information_bytes(
        call,
        [page, allocation, region.end + 1 - page],
        [protection, MEM_COMMIT, protection, kind],
    ));
}

fn basic_information(uc: &Engine, call: &Call, address: u64) -> Result<Option<Vec<u8>>> {
    if address >= uc.data().arch.user_top {
        return Ok(None);
    }
    if let Platform::Bit32(state) = &uc.data().platform {
        if let Some(info) = bit32::memory::manager(state, address).query(address) {
            return Ok(Some(basic_information_bytes(
                call,
                [info.base_address, info.allocation_base, info.region_size],
                [info.allocation_protect, info.state, info.protect, info.kind],
            )));
        }
    }
    return region_basic_information(uc, call, round_down(address, PAGE_SIZE)).map(Some);
}

fn mapped_path(uc: &Engine, call: &Call, address: u64) -> Option<String> {
    let tracer = uc.data();
    let process = &tracer.process;
    if let Some(view) = process.files.view_containing(address) {
        return Some(
            process
                .module_paths
                .get(&view.base)
                .cloned()
                .unwrap_or_else(|| system32_path(&view.name)),
        );
    }
    if tracer.in_module(address) {
        return process.module_paths.get(&process.image_start).cloned();
    }
    let base = process
        .module_bases
        .values()
        .find(|base| **base <= address && address < **base + call.arch.emu_module_size)?;
    return process.module_paths.get(base).cloned();
}

fn query_mapped_filename(
    uc: &mut Engine,
    call: &Call,
    [address, output, length, returned]: [u64; 4],
) -> Result<u64> {
    if matches!(&uc.data().platform, Platform::Bit32(state)
        if bit32::memory::in_section(state, address))
    {
        return Ok(STATUS_INVALID_ADDRESS);
    }
    let Some(mut path) = mapped_path(uc, call, address) else {
        return Ok(STATUS_INVALID_ADDRESS);
    };
    if !path.starts_with('\\') {
        path = format!("\\??\\{}", path);
    }
    let encoded = utf16_bytes(&path);
    let header_size = 2 * call.arch.ptr;
    let required = header_size + encoded.len() as u64 + 2;
    if returned != 0 && !writable_range(uc, returned, call.arch.ptr) {
        return Ok(STATUS_ACCESS_VIOLATION);
    }
    write_ptr_if_set(uc, call.arch, returned, required)?;
    if length < required {
        return Ok(STATUS_BUFFER_TOO_SMALL);
    }
    if !writable_range(uc, output, required) {
        return Ok(STATUS_ACCESS_VIOLATION);
    }
    let mut data = unicode_string_header(call.arch, encoded.len() as u64, output + header_size);
    data.extend_from_slice(&encoded);
    data.extend_from_slice(&[0, 0]);
    uc.mem_write(output, &data)?;
    return Ok(0);
}

fn query_basic_information(
    uc: &mut Engine,
    call: &Call,
    [address, output, length, returned]: [u64; 4],
) -> Result<u64> {
    if length < call.arch.nt.memory_basic_information_size {
        return Ok(STATUS_INFO_LENGTH_MISMATCH);
    }
    let Some(info) = basic_information(uc, call, address)? else {
        return Ok(STATUS_INVALID_PARAMETER);
    };
    uc.mem_write(output, &info)?;
    write_ptr_if_set(uc, call.arch, returned, info.len() as u64)?;
    return Ok(0);
}

pub fn nt_query_virtual_memory(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let [process, address, _, output] = *args;
    let class = args.dword(2);
    let details = to_object(json!({ "memory_address": address, "information_class": class }));
    if class != 0 && !(class == 2 && call.arch.bits == 32) {
        return Reply::unsupported(details);
    }
    let length = call.stack_slot(uc, 4)?;
    let returned = call.stack_slot(uc, 5)?;
    if process != call.current_process() {
        return Reply::value(STATUS_INVALID_HANDLE, details);
    }
    let query = [address, output, length, returned];
    let result = if class == 0 {
        query_basic_information(uc, call, query)?
    } else {
        query_mapped_filename(uc, call, query)?
    };
    return Reply::value(result, details);
}

pub fn nt_set_information_thread(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let [handle, _, data, _] = *args;
    let (class, length) = (args.dword(1), args.dword(3));
    let details = to_object(
        json!({ "handle": handle, "information_class": class, "input_address": data, "input_length": length }),
    );
    let handle_error = call.handle_error(uc, handle, Target::Thread);
    if let Some(status) = handle_error.filter(|_| call.arch.bits == 32) {
        return Reply::value(status, details);
    }
    if class == 4 {
        return set_affinity_information(
            uc,
            call,
            details,
            [data, length],
            handle_error,
            set_thread_affinity,
        );
    }
    if class != 17 {
        return Reply::unsupported(details);
    }
    let failure = (length != 0)
        .then_some(STATUS_INFO_LENGTH_MISMATCH)
        .or(handle_error);
    if let Some(status) = failure {
        return Reply::value(status, details);
    }
    uc.data_mut().process.thread_hidden_from_debugger = true;
    return Reply::value(0, details);
}

pub fn nt_close(uc: &mut Engine, _call: &Call, args: Arguments) -> Result<Reply> {
    let known = uc
        .data_mut()
        .process
        .files
        .handles
        .remove(&args[0])
        .is_some();
    return Reply::value(
        if known { 0 } else { STATUS_INVALID_HANDLE },
        to_object(json!({ "handle": args[0], "known_handle": known })),
    );
}

pub fn close_handle(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let reply = nt_close(uc, call, args)?;
    let ApiResult::Return(result) = reply.result else {
        return Ok(reply);
    };
    if result != 0 {
        uc.data_mut().process.last_error = ERROR_INVALID_HANDLE;
    }
    return Reply::value(u64::from(result == 0), reply.details);
}

pub fn nt_create_debug_object(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let [output, _, attributes, _] = *args;
    let flags = args.dword(3);
    let mut details = to_object(
        json!({ "output_address": output, "desired_access": args.dword(1), "object_attributes": attributes, "flags": flags }),
    );
    if !writable_range(uc, output, call.arch.ptr) {
        return Reply::value(STATUS_ACCESS_VIOLATION, details);
    }
    if flags & !1 != 0 {
        return Reply::value(STATUS_INVALID_PARAMETER, details);
    }
    if attributes != 0 {
        let size = 6 * call.arch.ptr;
        if attributes & (call.arch.ptr - 1) != 0 {
            return Reply::value(STATUS_DATATYPE_MISALIGNMENT, details);
        }
        let Ok(block) = uc.mem_read_as_vec(attributes, size as usize) else {
            return Reply::value(STATUS_ACCESS_VIOLATION, details);
        };
        if u64::from(binary::read_u32(&block, 0)?) != size {
            return Reply::value(STATUS_INVALID_PARAMETER, details);
        }
        if block[call.arch.ptr_len()..].iter().any(|byte| *byte != 0) {
            return Reply::unsupported(details);
        }
    }
    let handle = uc
        .data_mut()
        .process
        .files
        .add_handle(Handle::DebugObject);
    write_ptr_if_set(uc, call.arch, output, handle)?;
    details.insert("handle".to_string(), handle.into());
    return Reply::value(0, details);
}

pub fn nt_query_object(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let [handle, _, output, _] = *args;
    let (class, length) = (args.dword(1), args.dword(3));
    let mut details = to_object(
        json!({ "handle": handle, "information_class": class, "output_address": output, "output_length": length }),
    );
    if class != 2 {
        return Reply::unsupported(details);
    }
    if length != 0 && output & (call.arch.ptr - 1) != 0 {
        return Reply::value(STATUS_DATATYPE_MISALIGNMENT, details);
    }
    let Ok(returned) = call.stack_slot(uc, 4) else {
        return Reply::value(STATUS_ACCESS_VIOLATION, details);
    };
    details.insert("return_length_address".to_string(), returned.into());
    if (length != 0 && !writable_range(uc, output, length))
        || (returned != 0 && !writable_range(uc, returned, 4))
    {
        return Reply::value(STATUS_ACCESS_VIOLATION, details);
    }
    let handles = &uc.data().process.files.handles;
    match handles.get(&handle) {
        None => return Reply::value(STATUS_INVALID_HANDLE, details),
        Some(Handle::DebugObject) => {}
        Some(_) => return Reply::unsupported(details),
    }
    let count = handles
        .values()
        .filter(|handle| matches!(handle, Handle::DebugObject))
        .count() as u64;
    let name = utf16_bytes("DebugObject\0");
    let header_size = call.arch.nt.object_type_information_size;
    let mut info = vec![0u8; (header_size + name.len() as u64) as usize];
    let name_length = name.len() as u64 - 2;
    let header = unicode_string_header(call.arch, name_length, output + header_size);
    info[..header.len()].copy_from_slice(&header);
    put(&mut info, 2 * call.arch.ptr, count, 4);
    put(&mut info, 2 * call.arch.ptr + 4, count, 4);
    info[header_size as usize..].copy_from_slice(&name);
    let query = Query {
        output,
        length,
        returned,
        exact: false,
        store: ReturnLength::Always,
    };
    let result = finish_query(uc, &query, &info, None)?;
    return Reply::value(result, details);
}

pub fn nt_raise_hard_error(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let [status, count, mask, parameters_address] = *args;
    let mut parameters = Vec::new();
    for index in 0..count.min(8) {
        if mask & (1 << index) != 0 {
            let descriptor = read_ptr(uc, call.arch, parameters_address + index * call.arch.ptr)?;
            parameters.push(Value::from(read_unicode_string(
                uc, call.arch, descriptor, 16384,
            )?));
        }
    }
    let details = to_object(
        json!({ "guest_hard_error": true, "status": status, "unicode_parameters": parameters }),
    );
    return Ok(Reply {
        result: ApiResult::HardError,
        details,
    });
}

pub fn nt_create_section(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let [output, _, object_attributes, maximum_size] = *args;
    let attributes = call.stack_dword(uc, 5)?;
    let file_handle = call.stack_slot(uc, 6)?;
    let mut details = to_object(json!({ "section_attributes": attributes }));
    let (mut protection, mut size) = (0, 0);
    if call.arch.bits == 32 {
        protection = call.stack_dword(uc, 4)?;
        details.extend(to_object(
            json!({ "file_handle": file_handle, "protection": protection, "maximum_size_address": hex(maximum_size) }),
        ));
        let Ok(requested) = read_u64_if_set(uc, maximum_size) else {
            return Reply::value(STATUS_ACCESS_VIOLATION, details);
        };
        size = requested;
        details.insert("maximum_size".to_string(), size.into());
        if !writable_range(uc, output, call.arch.ptr) {
            return Reply::value(STATUS_ACCESS_VIOLATION, details);
        }
    }
    let handle = if file_handle == 0 && call.arch.bits == 32 {
        let request = [object_attributes, protection, attributes, size];
        match bit32::section::create_pagefile_section(uc, call, request)? {
            Ok(handle) => handle,
            Err(result) => return Ok(Reply { result, details }),
        }
    } else {
        let section = uc
            .data_mut()
            .process
            .files
            .section(file_handle, attributes)?;
        let Some(handle) = section else {
            return Reply::value(STATUS_INVALID_HANDLE, details);
        };
        handle
    };
    write_ptr_if_set(uc, call.arch, output, handle)?;
    if call.arch.bits == 32 {
        details.insert("section_handle".to_string(), handle.into());
    }
    return Reply::value(0, details);
}

pub fn map_file_view(
    uc: &mut Engine,
    handle: u64,
    offset: u64,
    size: u64,
) -> Result<(u64, u64, Object)> {
    let (view, data) = uc
        .data_mut()
        .process
        .files
        .prepare_view(handle, offset, size)?;
    uc.mem_map(view.base, view.size, Permission::ALL)?;
    uc.mem_write(view.base, &data)?;
    let details = to_object(json!({ "size": view.size, "name": view.name, "image": view.image }));
    let (base, size) = (view.base, view.size);
    uc.data_mut().process.files.add_view(view);
    return Ok((base, size, details));
}

pub fn nt_map_view_of_section(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let [handle, _, base_pointer, _] = *args;
    if let Some(reply) = bit32::section::map_pagefile_view(uc, call, args)? {
        return Ok(reply);
    }
    if read_ptr(uc, call.arch, base_pointer)? != 0 {
        return Err(error(if call.arch.bits == 32 {
            "invalid address file view"
        } else {
            "fixed address file views not supported"
        }));
    }
    let offset_pointer = call.stack_slot(uc, 5)?;
    let size_pointer = call.stack_slot(uc, 6)?;
    let offset = read_u64_if_set(uc, offset_pointer)?;
    let size = if size_pointer != 0 {
        read_ptr(uc, call.arch, size_pointer)?
    } else {
        0
    };
    let (view, view_size, details) = map_file_view(uc, handle, offset, size)?;
    write_region(uc, call, (base_pointer, size_pointer), (view, view_size))?;
    return Reply::value(0, details);
}

pub fn nt_open_section(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let [output, _, attributes, _] = *args;
    let requested = call
        .object_name_pointer(uc, attributes)
        .and_then(|name| read_unicode_bytes(uc, call.arch, name, usize::MAX));
    let Ok(bytes) = requested else {
        return Reply::status(STATUS_ACCESS_VIOLATION);
    };
    let Some(requested) = decode_utf16_strict(&bytes) else {
        return Err(error("invalid utf 16 section name"));
    };
    let details = to_object(json!({ "requested_section": requested }));
    if requested.to_lowercase() != r"\knowndlls\ntdll.dll" {
        return Reply::value(STATUS_ACCESS_DENIED, details);
    }
    if !writable_range(uc, output, call.arch.ptr) {
        return Reply::value(STATUS_ACCESS_VIOLATION, details);
    }
    let Some(handle) = uc.data_mut().process.files.image_section(NTDLL)? else {
        return Reply::value(STATUS_OBJECT_NAME_NOT_FOUND, details);
    };
    write_ptr_if_set(uc, call.arch, output, handle)?;
    return Reply::value(0, details);
}

fn thread_information_blob(uc: &Engine, call: &Call, class: u64) -> Option<Vec<u8>> {
    let tracer = uc.data();
    let ptr = call.arch.ptr;
    return match class {
        0 => {
            let mut info = vec![0u8; (5 * ptr + 8) as usize];
            put(&mut info, 0, 0x103, 4);
            put_ptr(call, &mut info, ptr, call.arch.teb_base);
            put_ptr(call, &mut info, 2 * ptr, PROCESS_ID);
            put_ptr(call, &mut info, 3 * ptr, THREAD_ID);
            put_ptr(
                call,
                &mut info,
                4 * ptr,
                tracer.process.thread_affinity_mask,
            );
            put(&mut info, 5 * ptr, 8, 4);
            put(&mut info, 5 * ptr + 4, 8, 4);
            Some(info)
        }
        9 if call.arch.bits == 32 => {
            Some(tracer.discovery.entry_address.to_le_bytes()[..ptr as usize].to_vec())
        }
        16 if call.arch.bits == 32 => Some(vec![0; 4]),
        17 => Some(vec![u8::from(tracer.process.thread_hidden_from_debugger)]),
        _ => None,
    };
}

pub fn nt_query_information_thread(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let [handle, _, output, _] = *args;
    let (class, length) = (args.dword(1), args.dword(3));
    let mut details = to_object(
        json!({ "handle": handle, "information_class": class, "output_address": output, "output_length": length }),
    );
    let handle_error = call.handle_error(uc, handle, Target::Thread);
    if let Some(status) = handle_error.filter(|_| call.arch.bits == 32) {
        return Reply::value(status, details);
    }
    let Ok(returned) = call.stack_slot(uc, 4) else {
        return Reply::value(STATUS_ACCESS_VIOLATION, details);
    };
    details.insert("return_length_address".to_string(), returned.into());
    let Some(info) = thread_information_blob(uc, call, class) else {
        return Reply::unsupported(details);
    };
    let query = Query {
        output,
        length,
        returned,
        exact: true,
        store: if matches!(class, 9 | 16) {
            ReturnLength::Always
        } else {
            ReturnLength::Deferred
        },
    };
    let result = finish_query(uc, &query, &info, handle_error)?;
    return Reply::value(result, details);
}

fn system_basic_information(uc: &Engine, call: &Call) -> Vec<u8> {
    let mask = uc.data().process.system_affinity_mask;
    let ptr = call.arch.ptr;
    let pointers = 28u64.div_ceil(ptr) * ptr;
    let mut info = vec![0u8; ((pointers + 3 * ptr + 1).div_ceil(ptr) * ptr) as usize];
    for (index, value) in [0, 156250, PAGE_SIZE, 0x200000, 1, 0x200000, REGION_ALIGNMENT]
        .into_iter()
        .enumerate()
    {
        put(&mut info, index as u64 * 4, value, 4);
    }
    put_ptr(call, &mut info, pointers, REGION_ALIGNMENT);
    put_ptr(
        call,
        &mut info,
        pointers + ptr,
        call.arch.nt.maximum_user_address,
    );
    put_ptr(call, &mut info, pointers + 2 * ptr, mask);
    info[(pointers + 3 * ptr) as usize] = mask.count_ones() as u8;
    return info;
}

fn system_process_information(uc: &Engine, call: &Call, output: u64) -> Result<Vec<u8>> {
    let tracer = uc.data();
    let path = tracer
        .process
        .module_paths
        .get(&0)
        .cloned()
        .unwrap_or_default();
    let name = utf16_bytes(basename(&path));
    let layout = &call.arch.nt;
    let ptr = call.arch.ptr;
    let name_offset = layout.process_header_size + layout.thread_entry_size;
    let required = round_up(name_offset + name.len() as u64 + 2, 8);
    let mut info = vec![0u8; required as usize];
    put(&mut info, 4, 1, 4);
    let name_header = unicode_string_header(call.arch, name.len() as u64, output + name_offset);
    info[0x38..0x38 + name_header.len()].copy_from_slice(&name_header);
    let priority = layout.process_priority_offset;
    let process_id = round_up(priority + 4, ptr);
    put(&mut info, priority, 8, 4);
    put_ptr(call, &mut info, process_id, PROCESS_ID);
    put(
        &mut info,
        process_id + 2 * ptr,
        tracer.process.files.handles.len() as u64,
        4,
    );
    let virtual_size: u64 = uc
        .mem_regions()
        .iter()
        .map(|region| region.end + 1 - region.begin)
        .sum();
    put_ptr(
        call,
        &mut info,
        layout.process_virtual_size_offset,
        virtual_size,
    );
    put_ptr(
        call,
        &mut info,
        layout.process_virtual_size_offset + ptr,
        virtual_size,
    );
    let thread_start = layout.process_header_size + layout.thread_start_offset;
    put_ptr(
        call,
        &mut info,
        thread_start,
        tracer.discovery.entry_address,
    );
    put_ptr(call, &mut info, thread_start + ptr, PROCESS_ID);
    put_ptr(call, &mut info, thread_start + 2 * ptr, THREAD_ID);
    let thread_priority = thread_start + 3 * ptr;
    put(&mut info, thread_priority, 8, 4);
    put(&mut info, thread_priority + 4, 8, 4);
    put(&mut info, thread_priority + 12, 2, 4);
    info[name_offset as usize..name_offset as usize + name.len()].copy_from_slice(&name);
    return Ok(info);
}

fn query_firmware_information(
    uc: &mut Engine,
    output: u64,
    length: u64,
    returned: u64,
) -> Result<Reply> {
    let mut details = to_object(json!({ "information_class": 0x4C, "output_length": length }));
    if length < 16 {
        return Reply::value(STATUS_INFO_LENGTH_MISMATCH, details);
    }
    let Ok(header) = uc.mem_read_as_vec(output, 16) else {
        return Reply::value(STATUS_ACCESS_VIOLATION, details);
    };
    let field = |index: usize| binary::read_u32(&header, index * 4).map(u64::from);
    let (provider, action, table, capacity) = (field(0)?, field(1)?, field(2)?, field(3)?);
    details.insert("provider_signature".to_string(), hex(provider));
    details.insert("firmware_action".to_string(), action.into());
    details.insert("table_id".to_string(), hex(table));
    details.insert("table_buffer_length".to_string(), capacity.into());
    let (data, mut result, return_length) = match (provider, action) {
        (FIRM_PROVIDER, 0) => (Vec::new(), STATUS_NOT_IMPLEMENTED, 0),
        _ => {
            let Some(data) = firmware_table(provider, action, table) else {
                return Reply::unsupported(details);
            };
            let size = 16 + data.len() as u64;
            (data, 0, size)
        }
    };
    let required = data.len() as u64;
    if result == 0 && length < 16 + required {
        result = STATUS_BUFFER_TOO_SMALL;
    }
    let write_size = if result == 0 { 16 + required } else { 16 };
    if !writable_range(uc, output, write_size)
        || (returned != 0 && !writable_range(uc, returned, 4))
    {
        return Reply::value(STATUS_ACCESS_VIOLATION, details);
    }
    uc.mem_write(output + 12, &(required as u32).to_le_bytes())?;
    if result == 0 {
        uc.mem_write(output + 16, &data)?;
    }
    write_u32_if_set(uc, returned, return_length)?;
    return Reply::value(result, details);
}

pub fn nt_query_system_information(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let [_, output, _, returned] = *args;
    let (class, length) = (args.dword(0), args.dword(2));
    let mut details = to_object(json!({ "information_class": class, "output_length": length }));
    let info = match class {
        0x4C => return query_firmware_information(uc, output, length, returned),
        0 => system_basic_information(uc, call),
        5 if call.arch.bits == 32 => {
            let info = system_process_information(uc, call, output)?;
            details.insert("required_length".to_string(), (info.len() as u64).into());
            info
        }
        0x0B => vec![0; call.arch.ptr_len()],
        0x23 => vec![0, 1],
        _ => return Reply::unsupported(details),
    };
    let query = Query {
        output,
        length,
        returned,
        exact: class == 0,
        store: ReturnLength::Always,
    };
    let result = finish_query(uc, &query, &info, None)?;
    return Reply::value(result, details);
}

pub fn is_wow64_process(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let [process, output, ..] = *args;
    if process != call.current_process() {
        return set_error(uc, ERROR_INVALID_HANDLE, 0);
    }
    if !writable_range(uc, output, 4) {
        return set_error(uc, ERROR_NOACCESS, 0);
    }
    let wow64 = is_wow64(uc);
    write_u32_if_set(uc, output, u64::from(wow64))?;
    return Reply::status(1);
}

pub fn get_process_affinity_mask(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let [process, process_mask, system_mask, _] = *args;
    if process != call.current_process() {
        return set_error(uc, ERROR_INVALID_HANDLE, 0);
    }
    if process_mask == 0 || system_mask == 0 {
        return set_error(uc, ERROR_INVALID_PARAMETER, 0);
    }
    let process = &uc.data().process;
    let (process_value, system_value) =
        (process.process_affinity_mask, process.system_affinity_mask);
    write_ptr_if_set(uc, call.arch, process_mask, process_value)?;
    write_ptr_if_set(uc, call.arch, system_mask, system_value)?;
    return Reply::status(1);
}

pub fn set_process_affinity_mask(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    if args[0] != call.current_process() {
        return set_error(uc, ERROR_INVALID_HANDLE, 0);
    }
    if !set_process_affinity(&mut uc.data_mut().process, args[1]) {
        return set_error(uc, ERROR_INVALID_PARAMETER, 0);
    }
    return Reply::status(1);
}

pub fn set_thread_affinity_mask(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    if call.handle_error(uc, args[0], Target::Thread).is_some() {
        return set_error(uc, ERROR_INVALID_HANDLE, 0);
    }
    let process = &mut uc.data_mut().process;
    let previous = process.thread_affinity_mask;
    if !set_thread_affinity(process, args[1]) {
        return set_error(uc, ERROR_INVALID_PARAMETER, 0);
    }
    return Reply::status(previous);
}

pub fn query_performance_counter(uc: &mut Engine, _call: &Call, args: Arguments) -> Result<Reply> {
    let blocks = uc.data().trace.blocks;
    write_u64_if_set(uc, args[0], blocks)?;
    return Reply::status(1);
}

pub fn get_tick_count64(uc: &mut Engine, call: &Call, _: Arguments) -> Result<Reply> {
    if call.arch.ptr == 4 {
        uc.reg_write(call.arch.dx, TICK_COUNT >> 32)?;
    }
    return Reply::status(TICK_COUNT & call.arch.mask);
}

pub fn sleep(_uc: &mut Engine, _call: &Call, args: Arguments) -> Result<Reply> {
    let milliseconds = args.dword(0);
    let details = to_object(json!({ "milliseconds": milliseconds }));
    if milliseconds != 0 {
        return Reply::unsupported(details);
    }
    return Reply::value(0, details);
}

pub fn get_system_time_as_file_time(
    uc: &mut Engine,
    _call: &Call,
    args: Arguments,
) -> Result<Reply> {
    write_u64_if_set(uc, args[0], 0x01D9_0000_0000_0000)?;
    return Reply::status(0);
}

pub fn set_last_error(uc: &mut Engine, _call: &Call, args: Arguments) -> Result<Reply> {
    uc.data_mut().process.last_error = args.dword(0);
    return Reply::status(0);
}

pub fn tls_alloc(uc: &mut Engine, _call: &Call, _: Arguments) -> Result<Reply> {
    let process = &mut uc.data_mut().process;
    let index = process.next_tls_index;
    process.next_tls_index = index.wrapping_add(1);
    return Reply::status(u64::from(index));
}

pub fn tls_free(uc: &mut Engine, _call: &Call, args: Arguments) -> Result<Reply> {
    uc.data_mut().process.tls_values.remove(&(args.dword(0) as u32));
    return Reply::status(1);
}

pub fn tls_set_value(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let value = args[1] & call.arch.mask;
    uc.data_mut().process.tls_values.insert(args.dword(0) as u32, value);
    return Reply::status(1);
}

pub fn tls_get_value(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let value = uc
        .data()
        .process
        .tls_values
        .get(&(args.dword(0) as u32))
        .copied()
        .unwrap_or(0);
    return Reply::status(value & call.arch.mask);
}

pub fn initialize_slist_head(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let size = if call.arch.bits == 64 { 16 } else { 8 };
    if args[0] != 0 {
        let zeros = [0u8; 16];
        uc.mem_write(args[0], &zeros[..size])?;
    }
    return Reply::status(0);
}

fn command_line(uc: &mut Engine, wide: bool) -> Result<u64> {
    let (cached, path) = {
        let process = &uc.data().process;
        let cached = if wide {
            process.command_line_wide
        } else {
            process.command_line_ansi
        };
        let path = process
            .module_paths
            .get(&process.image_start)
            .cloned()
            .unwrap_or_default();
        (cached, path)
    };
    if let Some(address) = cached {
        return Ok(address);
    }
    let text = format!("\"{}\"", path);
    let mut data = if wide {
        utf16_bytes(&text)
    } else {
        text.into_bytes()
    };
    data.extend_from_slice(&[0, 0]);
    let address = heap_allocate(uc, data.len() as u64)?;
    uc.mem_write(address, &data)?;
    let process = &mut uc.data_mut().process;
    if wide {
        process.command_line_wide = Some(address);
    } else {
        process.command_line_ansi = Some(address);
    }
    return Ok(address);
}

fn environment_strings(uc: &mut Engine, wide: bool) -> Result<u64> {
    if let Some(address) = uc.data().process.environment_strings {
        return Ok(address);
    }
    let data: &[u8] = if wide { &[0, 0, 0, 0] } else { &[0, 0] };
    let address = heap_allocate(uc, 8)?;
    uc.mem_write(address, data)?;
    uc.data_mut().process.environment_strings = Some(address);
    return Ok(address);
}

fn read_c_string(uc: &Engine, address: u64) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    let mut cursor = address;
    while data.len() < 0x10000 {
        let byte = uc.mem_read_as_vec(cursor, 1)?[0];
        if byte == 0 {
            break;
        }
        data.push(byte);
        cursor += 1;
    }
    return Ok(data);
}

fn wide_to_ansi(text: &str) -> (Vec<u8>, bool) {
    let mut bytes = Vec::with_capacity(text.len());
    let mut replaced = false;
    for character in text.chars() {
        if character.is_ascii() {
            bytes.push(character as u8);
        } else {
            replaced = true;
            bytes.push(b'?');
        }
    }
    return (bytes, replaced);
}

const CP_UTF8: u64 = 65001;

pub fn wide_char_to_multi_byte(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let (code_page, source, input) = (args.dword(0), args[2], args.dword(3) as i32);
    let output = call.stack_slot(uc, 4)?;
    let capacity = call.stack_slot(uc, 5)? as i32;
    let used_default = call.stack_slot(uc, 7)?;
    let details = to_object(json!({
        "code_page": code_page,
        "input_length": input,
        "output_address": hex(output),
        "output_length": capacity,
    }));
    if source == 0 || input == 0 {
        uc.data_mut().process.last_error = ERROR_INVALID_PARAMETER;
        return Reply::value(0, details);
    }
    let text = if input < 0 {
        read_utf16(uc, source)?
    } else {
        decode_utf16(&uc.mem_read_as_vec(source, input as usize * 2)?)
    };
    let (mut data, replaced) = if code_page == CP_UTF8 {
        (text.as_bytes().to_vec(), false)
    } else {
        wide_to_ansi(&text)
    };
    let terminated = input < 0;
    let required = data.len() + usize::from(terminated);
    if capacity == 0 {
        write_u32_if_set(uc, used_default, u64::from(replaced))?;
        return Reply::value(required as u64, details);
    }
    if (capacity as usize) < required {
        uc.data_mut().process.last_error = ERROR_INSUFFICIENT_BUFFER;
        write_u32_if_set(uc, used_default, u64::from(replaced))?;
        return Reply::value(0, details);
    }
    if terminated {
        data.push(0);
    }
    uc.mem_write(output, &data)?;
    write_u32_if_set(uc, used_default, u64::from(replaced))?;
    return Reply::value(required as u64, details);
}

pub fn multi_byte_to_wide_char(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let (code_page, source, input) = (args.dword(0), args[2], args.dword(3) as i32);
    let output = call.stack_slot(uc, 4)?;
    let capacity = call.stack_slot(uc, 5)? as i32;
    let details = to_object(json!({
        "code_page": code_page,
        "input_length": input,
        "output_address": hex(output),
        "output_length": capacity,
    }));
    if source == 0 {
        uc.data_mut().process.last_error = ERROR_INVALID_PARAMETER;
        return Reply::value(0, details);
    }
    if input == 0 {
        return Reply::value(0, details);
    }
    let bytes = if input < 0 {
        read_c_string(uc, source)?
    } else {
        uc.mem_read_as_vec(source, input as usize)?
    };
    let text = if code_page == CP_UTF8 {
        String::from_utf8_lossy(&bytes).into_owned()
    } else {
        bytes.iter().map(|&byte| byte as char).collect()
    };
    let mut data = utf16_bytes(&text);
    let terminated = input < 0;
    let units = text.encode_utf16().count() + usize::from(terminated);
    if capacity == 0 {
        return Reply::value(units as u64, details);
    }
    if (capacity as usize) < units {
        uc.data_mut().process.last_error = ERROR_INSUFFICIENT_BUFFER;
        return Reply::value(0, details);
    }
    if terminated {
        data.extend_from_slice(&[0, 0]);
    }
    uc.mem_write(output, &data)?;
    return Reply::value(units as u64, details);
}

pub fn get_startup_info(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let address = args[0];
    let size = if call.arch.bits == 64 { 104 } else { 72 };
    let details = to_object(json!({ "address": hex(address), "size": size }));
    if address != 0 {
        let mut info = vec![0u8; size];
        info[..4].copy_from_slice(&(size as u32).to_le_bytes());
        uc.mem_write(address, &info)?;
    }
    return Reply::value(0, details);
}

pub fn is_valid_code_page(_uc: &mut Engine, _call: &Call, args: Arguments) -> Result<Reply> {
    let code_page = args.dword(0);
    let valid = matches!(code_page, 0 | 1 | 437 | 932 | 936 | 949 | 1200 | 1252 | 65001);
    return Reply::status(u64::from(valid));
}

pub fn get_cp_info(uc: &mut Engine, _call: &Call, args: Arguments) -> Result<Reply> {
    let code_page = args.dword(0);
    let output = args[1];
    let max_char_size: u32 = match code_page {
        932 | 936 | 949 | 1200 => 2,
        65001 => 4,
        _ => 1,
    };
    let mut info = vec![0u8; 20];
    info[..4].copy_from_slice(&max_char_size.to_le_bytes());
    info[4] = b'?';
    if output != 0 {
        uc.mem_write(output, &info)?;
    }
    return Reply::status(1);
}

fn ctype1_flags(character: char) -> u16 {
    let mut flags = 0x0200u16;
    if character.is_uppercase() {
        flags |= 0x0001;
    }
    if character.is_lowercase() {
        flags |= 0x0002;
    }
    if character.is_numeric() {
        flags |= 0x0004;
    }
    if character.is_whitespace() {
        flags |= 0x0008;
    }
    if character.is_ascii_punctuation() {
        flags |= 0x0010;
    }
    if character.is_control() {
        flags |= 0x0020;
    }
    if matches!(character, ' ' | '\t') {
        flags |= 0x0040;
    }
    if character.is_ascii_hexdigit() {
        flags |= 0x0080;
    }
    if character.is_alphabetic() {
        flags |= 0x0100;
    }
    return flags;
}

pub fn get_string_type_w(uc: &mut Engine, _call: &Call, args: Arguments) -> Result<Reply> {
    let info_type = args.dword(0);
    let (source, count, output) = (args[1], args.dword(2) as i32, args[3]);
    if info_type != 1 || source == 0 || output == 0 {
        return Reply::status(0);
    }
    let units: Vec<u16> = if count < 0 {
        read_utf16(uc, source)?.encode_utf16().collect()
    } else {
        uc.mem_read_as_vec(source, count as usize * 2)?
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect()
    };
    let mut types = Vec::with_capacity(units.len() * 2);
    for unit in units {
        let flags = char::from_u32(u32::from(unit)).map_or(0x0200, ctype1_flags);
        types.extend_from_slice(&flags.to_le_bytes());
    }
    uc.mem_write(output, &types)?;
    return Reply::status(1);
}

pub fn lcmap_string_w(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let (locale, flags, source, count) = (
        args.dword(0),
        args.dword(1),
        args[2],
        args.dword(3) as i32,
    );
    let output = call.stack_slot(uc, 4)?;
    let capacity = call.stack_slot(uc, 5)? as i32;
    let details = to_object(json!({
        "locale": locale,
        "map_flags": hex(flags),
        "input_length": count,
        "output_length": capacity,
    }));
    if flags & 0x400 != 0 {
        uc.data_mut().process.last_error = ERROR_INVALID_PARAMETER;
        return Reply::value(0, details);
    }
    if source == 0 || count == 0 {
        uc.data_mut().process.last_error = ERROR_INVALID_PARAMETER;
        return Reply::value(0, details);
    }
    let terminated = count < 0;
    let text = if terminated {
        read_utf16(uc, source)?
    } else {
        decode_utf16(&uc.mem_read_as_vec(source, count as usize * 2)?)
    };
    let mapped = if flags & 0x200 != 0 {
        text.to_uppercase()
    } else if flags & 0x100 != 0 {
        text.to_lowercase()
    } else {
        text
    };
    let mut data = utf16_bytes(&mapped);
    let units = data.len() / 2 + usize::from(terminated);
    if capacity == 0 {
        return Reply::value(units as u64, details);
    }
    if (capacity as usize) < units {
        uc.data_mut().process.last_error = ERROR_INSUFFICIENT_BUFFER;
        return Reply::value(0, details);
    }
    if terminated {
        data.extend_from_slice(&[0, 0]);
    }
    uc.mem_write(output, &data)?;
    return Reply::value(units as u64, details);
}

pub fn get_system_info(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let output = args[0];
    if output == 0 {
        return Reply::status(0);
    }
    let ptr = call.arch.ptr_len();
    let size = if call.arch.bits == 64 { 48 } else { 36 };
    let architecture: u32 = if call.arch.bits == 64 { 9 } else { 0 };
    let processor_type: u32 = if call.arch.bits == 64 { 0x8664 } else { 586 };
    let mut info = vec![0u8; size];
    info[..4].copy_from_slice(&architecture.to_le_bytes());
    info[4..8].copy_from_slice(&0x1000u32.to_le_bytes());
    let write_pointer = |info: &mut [u8], offset: usize, value: u64| {
        info[offset..offset + ptr].copy_from_slice(&value.to_le_bytes()[..ptr]);
    };
    write_pointer(&mut info, 8, 0x1_0000);
    write_pointer(&mut info, 8 + ptr, call.arch.nt.maximum_user_address);
    write_pointer(&mut info, 8 + 2 * ptr, 1);
    let offset = 8 + 3 * ptr;
    info[offset..offset + 4].copy_from_slice(&1u32.to_le_bytes());
    info[offset + 4..offset + 8].copy_from_slice(&processor_type.to_le_bytes());
    info[offset + 8..offset + 12].copy_from_slice(&0x1_0000u32.to_le_bytes());
    info[offset + 12..offset + 14].copy_from_slice(&6u16.to_le_bytes());
    info[offset + 14..offset + 16].copy_from_slice(&0x5E03u16.to_le_bytes());
    uc.mem_write(output, &info)?;
    return Reply::status(0);
}

pub fn handler(symbol: &str) -> Option<Handler> {
    return match symbol {
        "getversion" => entry(get_version, 0),
        "getversionexa" => entry(|uc, _, args| version_info(uc, args[0], true, false), 1),
        "getversionexw" => entry(|uc, _, args| version_info(uc, args[0], false, false), 1),
        "rtlgetversion" => entry(|uc, _, args| version_info(uc, args[0], false, true), 1),
        "getmodulehandlea" | "loadlibrarya" => {
            entry(|uc, _, args| module_handle(uc, args[0], false), 1)
        }
        "loadlibraryexa" => entry(|uc, _, args| module_handle(uc, args[0], false), 3),
        "getmodulehandlew" | "loadlibraryw" => {
            entry(|uc, _, args| module_handle(uc, args[0], true), 1)
        }
        "loadlibraryexw" => entry(|uc, _, args| module_handle(uc, args[0], true), 3),
        "getmodulefilenamew" => entry(get_module_filename_w, 3),
        "getmodulefilenamea" => entry(get_module_filename_a, 3),
        "getprocaddress" => entry(get_proc_address, 2),
        "getprocessheap" => entry(|_, call, _| Reply::status(call.arch.emu_heap_base), 0),
        "heapcreate" => entry(|_, call, _| Reply::status(call.arch.emu_heap_base), 3),
        "heapdestroy" => entry(return_success, 1),
        "heapsetinformation" | "heapqueryinformation" => entry(return_success, 4),
        "encodepointer" | "decodepointer" => entry(|_, _, args| Reply::status(args[0]), 1),
        "localalloc" => entry(local_alloc, 2),
        "localfree" => entry(local_free, 1),
        "heapalloc" => entry(|uc, _, args| allocate(uc, args[2]), 3),
        "heaprealloc" => entry(|uc, _, args| allocate(uc, args[3]), 4),
        "heapsize" => entry(heap_size, 3),
        "heapfree" | "virtualfree" => entry(return_success, 3),
        "closehandle" => entry(close_handle, 1),
        "virtualalloc" => entry(|uc, _, args| allocate(uc, args[1]), 4),
        "virtualprotect" => entry(virtual_protect, 4),
        "ntprotectvirtualmemory" => entry(nt_protect_virtual_memory, 5),
        "ntsetinformationprocess" => entry(nt_set_information_process, 4),
        "ntqueryinformationprocess" => entry(nt_query_information_process, 5),
        "ntqueryvirtualmemory" => entry(nt_query_virtual_memory, 6),
        "ntsetinformationthread" => entry(nt_set_information_thread, 4),
        "ntclose" => entry(nt_close, 1),
        "ntcreatedebugobject" => entry(nt_create_debug_object, 4),
        "ntqueryobject" => entry(nt_query_object, 5),
        "ntdelayexecution" | "ntunmapviewofsection" => entry(return_zero, 2),
        "ntopenfile" => entry(file::nt_open_file, 6),
        "ntraiseharderror" => entry(nt_raise_hard_error, 6),
        "ntcreatesection" => entry(nt_create_section, 7),
        "ntmapviewofsection" => entry(nt_map_view_of_section, 10),
        "ntopensection" => entry(nt_open_section, 3),
        "ntqueryinformationthread" => entry(nt_query_information_thread, 5),
        "ntquerysysteminformation" => entry(nt_query_system_information, 4),
        "getcurrentprocess" => entry(|_, call, _| Reply::status(call.current_process()), 0),
        "iswow64process" => entry(is_wow64_process, 2),
        "getprocessaffinitymask" => entry(get_process_affinity_mask, 3),
        "getcurrentthread" => entry(|_, call, _| Reply::status(call.current_thread()), 0),
        "setprocessaffinitymask" => entry(set_process_affinity_mask, 2),
        "setthreadaffinitymask" => entry(set_thread_affinity_mask, 2),
        "getcurrentprocessid" => entry(|_, _, _| Reply::status(PROCESS_ID), 0),
        "getcurrentthreadid" => entry(|_, _, _| Reply::status(THREAD_ID), 0),
        "freelibrary"
        | "disablethreadlibrarycalls"
        | "freeenvironmentstringsw"
        | "deletecriticalsection"
        | "entercriticalsection"
        | "leavecriticalsection"
        | "initializecriticalsection"
        | "releasesrwlockexclusive"
        | "acquiresrwlockexclusive" => entry(return_success, 1),
        "initializecriticalsectionandspincount" => entry(return_success, 2),
        "initializecriticalsectionex" => entry(return_success, 3),
        "queryperformancecounter" => entry(query_performance_counter, 1),
        "gettickcount64" | "gettickcount" => entry(get_tick_count64, 0),
        "sleep" => entry(sleep, 1),
        "getsystemtimeasfiletime" => entry(get_system_time_as_file_time, 1),
        "setlasterror" => entry(set_last_error, 1),
        "tlsalloc" | "flsalloc" => entry(tls_alloc, 1),
        "tlsfree" | "flsfree" => entry(tls_free, 1),
        "tlssetvalue" | "flssetvalue" => entry(tls_set_value, 2),
        "tlsgetvalue" | "flsgetvalue" => entry(tls_get_value, 1),
        "initializeslisthead" => entry(initialize_slist_head, 1),
        "getcommandlinea" => entry(|uc, _, _| Reply::status(command_line(uc, false)?), 0),
        "getcommandlinew" => entry(|uc, _, _| Reply::status(command_line(uc, true)?), 0),
        "getenvironmentstringsw" => entry(|uc, _, _| Reply::status(environment_strings(uc, true)?), 0),
        "getenvironmentstringsa" => entry(|uc, _, _| Reply::status(environment_strings(uc, false)?), 0),
        "widechartomultibyte" => entry(wide_char_to_multi_byte, 8),
        "multibytetowidechar" => entry(multi_byte_to_wide_char, 6),
        "getstartupinfoa" | "getstartupinfow" => entry(get_startup_info, 1),
        "getstdhandle" => entry(return_zero, 1),
        "getfiletype" => entry(return_zero, 1),
        "sethandlecount" => entry(|_, _, args| Reply::status(args.dword(0)), 1),
        "createtoolhelp32snapshot" => entry(|_, call, _| Reply::status(call.arch.mask), 2),
        "getsysteminfo" | "getnativesysteminfo" => entry(get_system_info, 1),
        "getacp" => entry(|_, _, _| Reply::status(1252), 0),
        "getoemcp" => entry(|_, _, _| Reply::status(437), 0),
        "isvalidcodepage" => entry(is_valid_code_page, 1),
        "getcpinfo" => entry(get_cp_info, 2),
        "getstringtypew" => entry(get_string_type_w, 4),
        "lcmapstringw" => entry(lcmap_string_w, 6),
        "setunhandledexceptionfilter" => entry(return_zero, 1),
        "getlasterror" => entry(|uc, _, _| Reply::status(uc.data().process.last_error), 0),
        "isdebuggerpresent" => entry(return_zero, 0),
        _ => None,
    };
}
