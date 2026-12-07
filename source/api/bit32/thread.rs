use serde_json::json;

use crate::api::{writable_range, Arguments, Call, Reply};
use crate::binary;
use crate::error::Result;
use crate::guest::write_ptr_if_set;
use crate::report::to_object;
use crate::tracer::Engine;
use crate::windows::constants::{
    PROCESS_ID, STATUS_ACCESS_VIOLATION, STATUS_INVALID_CID, STATUS_INVALID_PARAMETER,
    STATUS_INVALID_PARAMETER_MIX, THREAD_ID,
};
use crate::windows::files::Handle;

pub fn nt_open_thread(uc: &mut Engine, call: &Call, args: Arguments) -> Result<Reply> {
    let [output, _, attributes, client_id] = *args;
    let mut details = to_object(json!({ "desired_access": args.dword(1) }));
    if !writable_range(uc, output, call.arch.ptr) {
        return Reply::value(STATUS_ACCESS_VIOLATION, details);
    }
    let attribute_size = 6 * call.arch.ptr;
    let (Ok(attributes), Ok(client)) = (
        uc.mem_read_as_vec(attributes, attribute_size as usize),
        uc.mem_read_as_vec(client_id, 2 * call.arch.ptr_len()),
    ) else {
        return Reply::value(STATUS_ACCESS_VIOLATION, details);
    };
    let field = |data: &[u8], offset: u64| call.arch.read_ptr(data, offset as usize);
    let size = u64::from(binary::read_u32(&attributes, 0)?);
    let (object_name, process_id, thread_id) = (
        field(&attributes, 2 * call.arch.ptr)?,
        field(&client, 0)?,
        field(&client, call.arch.ptr)?,
    );
    if size != attribute_size {
        return Reply::value(STATUS_INVALID_PARAMETER, details);
    }
    if object_name != 0 {
        return Reply::value(STATUS_INVALID_PARAMETER_MIX, details);
    }
    details.insert("process_id".to_string(), process_id.into());
    details.insert("thread_id".to_string(), thread_id.into());
    if (process_id != 0 && process_id != PROCESS_ID) || thread_id != THREAD_ID {
        return Reply::value(STATUS_INVALID_CID, details);
    }
    let handle = uc.data_mut().process.files.add_handle(Handle::Thread);
    write_ptr_if_set(uc, call.arch, output, handle)?;
    details.insert("handle".to_string(), handle.into());
    return Reply::value(0, details);
}
