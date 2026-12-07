pub mod bit32;
pub mod common;
pub mod file;

use std::ops::Deref;

use x86rc_emu::{Error, Permission, Register};

use crate::arch::Arch;
use crate::error::Result;
use crate::guest::{read_ptr, read_unicode_string, write_ptr_if_set, write_u32_if_set};
use crate::report::Object;
use crate::tracer::{Engine, Platform};
use crate::windows::constants::{
    STATUS_ACCESS_VIOLATION, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_HANDLE,
    STATUS_OBJECT_TYPE_MISMATCH,
};
use crate::windows::files::Handle;

pub enum ApiResult {
    Return(u64),
    Unsupported,
    HardError,
}

impl ApiResult {
    pub fn value(&self) -> Option<u64> {
        return match self {
            ApiResult::Return(value) => Some(*value),
            _ => None,
        };
    }
}

pub struct Reply {
    pub result: ApiResult,
    pub details: Object,
}

impl Reply {
    pub fn value(value: u64, details: Object) -> Result<Reply> {
        return Ok(Reply {
            result: ApiResult::Return(value),
            details,
        });
    }

    pub fn status(value: u64) -> Result<Reply> {
        return Reply::value(value, Object::new());
    }

    pub fn unsupported(details: Object) -> Result<Reply> {
        return Ok(Reply {
            result: ApiResult::Unsupported,
            details,
        });
    }
}

#[derive(Clone, Copy)]
pub struct Arguments(pub [u64; 4]);

impl Arguments {
    pub fn dword(&self, index: usize) -> u64 {
        return self.0[index] & 0xFFFF_FFFF;
    }
}

impl Deref for Arguments {
    type Target = [u64; 4];

    fn deref(&self) -> &[u64; 4] {
        return &self.0;
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum Target {
    Process,
    Thread,
}

pub struct Call {
    pub arch: &'static Arch,
    pub argument_base: Option<u64>,
}

pub type HandlerFn = fn(&mut Engine, &Call, Arguments) -> Result<Reply>;

#[derive(Clone, Copy)]
pub struct Handler {
    pub function: HandlerFn,
    pub argument_count: u32,
}

pub fn entry(function: HandlerFn, argument_count: u32) -> Option<Handler> {
    return Some(Handler {
        function,
        argument_count,
    });
}

pub fn handler(platform: &Platform, symbol: &str) -> Option<Handler> {
    return match platform {
        Platform::Bit32(_) => bit32::handler(symbol),
        Platform::Bit64(_) => common::handler(symbol),
    };
}

pub fn import_stack_bytes(platform: &Platform, handler: Option<Handler>) -> u64 {
    let Platform::Bit32(_) = platform else {
        return 0;
    };
    return handler.map_or(0, |entry| 4 * u64::from(entry.argument_count));
}

pub fn emulate_import(
    uc: &mut Engine,
    handler: Option<Handler>,
    argument_register: Option<Register>,
    call: Call,
) -> Result<Reply> {
    let Some(entry) = handler else {
        return Reply::unsupported(Object::new());
    };
    let mut arguments = [0u64; 4];
    match argument_register {
        Some(first) if call.arch.bits == 64 && call.argument_base.is_none() => {
            for (argument, register) in arguments.iter_mut().zip([
                first,
                Register::Rdx,
                Register::R8,
                Register::R9,
            ]) {
                *argument = uc.reg_read(register)?;
            }
        }
        _ => {
            for (index, argument) in arguments
                .iter_mut()
                .enumerate()
                .take(entry.argument_count.min(4) as usize)
            {
                *argument = call.stack_slot(uc, index as u64)?;
            }
        }
    }
    return (entry.function)(uc, &call, Arguments(arguments));
}

impl Call {
    pub fn current_process(&self) -> u64 {
        return self.arch.mask;
    }

    pub fn current_thread(&self) -> u64 {
        return self.arch.mask - 1;
    }

    pub fn stack_slot(&self, uc: &Engine, index: u64) -> Result<u64, Error> {
        let address = match self.argument_base {
            Some(base) => base + index * self.arch.ptr,
            None => uc.reg_read(self.arch.sp)? + self.arch.ptr * (index + 1),
        };
        return read_ptr(uc, self.arch, address);
    }

    pub fn stack_dword(&self, uc: &Engine, index: u64) -> Result<u64, Error> {
        return Ok(self.stack_slot(uc, index)? & 0xFFFF_FFFF);
    }

    pub fn handle_error(&self, uc: &Engine, handle: u64, target: Target) -> Option<u64> {
        let (current, other) = match target {
            Target::Process => (self.current_process(), self.current_thread()),
            Target::Thread => (self.current_thread(), self.current_process()),
        };
        if handle == current {
            return None;
        }
        if target == Target::Thread && self.arch.bits == 64 {
            return Some(STATUS_INVALID_HANDLE);
        }
        if handle == other {
            return Some(STATUS_OBJECT_TYPE_MISMATCH);
        }
        return match uc.data().process.files.handles.get(&handle) {
            None => Some(STATUS_INVALID_HANDLE),
            Some(Handle::Thread) if target == Target::Thread => None,
            Some(_) => Some(STATUS_OBJECT_TYPE_MISMATCH),
        };
    }

    pub fn object_name_pointer(&self, uc: &Engine, attributes: u64) -> Result<u64, Error> {
        return read_ptr(uc, self.arch, attributes + 2 * self.arch.ptr);
    }

    pub fn object_name(&self, uc: &Engine, attributes: u64) -> Result<String, Error> {
        let descriptor = self.object_name_pointer(uc, attributes)?;
        return read_unicode_string(uc, self.arch, descriptor, usize::MAX);
    }
}

pub fn writable_range(uc: &Engine, address: u64, size: u64) -> bool {
    let mut regions = uc.mem_regions();
    regions.sort_unstable_by_key(|region| region.begin);
    let end = address.saturating_add(size);
    let mut cursor = address;
    for region in regions {
        if region.begin <= cursor && cursor <= region.end {
            if !region.permission.contains(Permission::WRITE) {
                return false;
            }
            cursor = end.min(region.end + 1);
            if cursor == end {
                return true;
            }
        }
    }
    return false;
}

pub fn write_region(
    uc: &mut Engine,
    call: &Call,
    pointers: (u64, u64),
    region: (u64, u64),
) -> Result<(), Error> {
    write_ptr_if_set(uc, call.arch, pointers.0, region.0)?;
    return write_ptr_if_set(uc, call.arch, pointers.1, region.1);
}

#[derive(Clone, Copy, PartialEq)]
pub enum ReturnLength {
    Checked,
    Deferred,
    Always,
}

pub struct Query {
    pub output: u64,
    pub length: u64,
    pub returned: u64,
    pub exact: bool,
    pub store: ReturnLength,
}

pub fn finish_query(
    uc: &mut Engine,
    query: &Query,
    info: &[u8],
    handle_error: Option<u64>,
) -> Result<u64> {
    let size = info.len() as u64;
    let unwritable = query.returned != 0 && !writable_range(uc, query.returned, 4);
    if unwritable && query.store != ReturnLength::Deferred {
        return Ok(STATUS_ACCESS_VIOLATION);
    }
    if query.store == ReturnLength::Always {
        write_u32_if_set(uc, query.returned, size)?;
    }
    let mismatch = if query.exact {
        query.length != size
    } else {
        query.length < size
    };
    if mismatch {
        return Ok(STATUS_INFO_LENGTH_MISMATCH);
    }
    if let Some(status) = handle_error {
        return Ok(status);
    }
    if unwritable || !writable_range(uc, query.output, size) {
        return Ok(STATUS_ACCESS_VIOLATION);
    }
    uc.mem_write(query.output, info)?;
    if query.store != ReturnLength::Always {
        write_u32_if_set(uc, query.returned, size)?;
    }
    return Ok(0);
}
