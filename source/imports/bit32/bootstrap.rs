use object::pe::IMAGE_DIRECTORY_ENTRY_IMPORT;

use crate::binary::{read_u32, write_u32};
use crate::error::{error, Result};
use crate::imports::rebuild::{
    extend_import_storage, prepare_import_storage, IMPORT_STORAGE_CHARACTERISTICS,
};
use crate::pe::{headers_mut, Pe, IMPORT_DESCRIPTOR_SIZE};

const POINTER_SIZE: u64 = 4;

pub fn preserve_import_lookups(dumped: Pe, original: &Pe) -> Result<Pe> {
    let descriptors: Vec<_> = original
        .imports()?
        .into_iter()
        .filter(|descriptor| descriptor.original_first_thunk == 0)
        .collect();
    if descriptors.is_empty() {
        return Ok(dumped);
    }
    if dumped.optional_header.image_base != original.optional_header.image_base {
        return Err(error("import image base differs"));
    }
    if dumped.directory(IMAGE_DIRECTORY_ENTRY_IMPORT)?.virtual_address
        != original.directory(IMAGE_DIRECTORY_ENTRY_IMPORT)?.virtual_address
    {
        return Err(error("import directory differs"));
    }
    let mut lookups: Vec<(u64, &[u8])> = Vec::new();
    for descriptor in descriptors {
        let offset = dumped.file_offset(descriptor.rva, IMPORT_DESCRIPTOR_SIZE)?;
        let name = read_u32(&dumped.data, offset + 12)?;
        let first_thunk = read_u32(&dumped.data, offset + 16)?;
        if (name, first_thunk) != (descriptor.name, descriptor.first_thunk) {
            return Err(error("import descriptor differs"));
        }
        if read_u32(&dumped.data, offset)? != 0 {
            continue;
        }
        let size = (descriptor.imports.len() + 1) * POINTER_SIZE as usize;
        let lookup = original.bytes_at(u64::from(descriptor.first_thunk), size)?;
        if read_u32(lookup, size - 4)? != 0 {
            return Err(error("original import lookup truncated"));
        }
        lookups.push((descriptor.rva, lookup));
    }
    if lookups.is_empty() {
        return Ok(dumped);
    }
    let (mut pe, storage) = prepare_import_storage(dumped)?;
    let mut output = pe.take_data();
    let mut content: Vec<u8> = Vec::new();
    for (rva, lookup) in lookups {
        let offset = pe.file_offset(rva, IMPORT_DESCRIPTOR_SIZE)?;
        write_u32(
            &mut output,
            offset,
            storage.payload_rva + content.len() as u64,
        )?;
        content.extend_from_slice(lookup);
    }
    extend_import_storage(
        &mut output,
        &pe,
        &storage,
        &content,
        IMPORT_STORAGE_CHARACTERISTICS,
    )?;
    headers_mut(&mut output)?.clear_checksum();
    return Pe::parse(output);
}
