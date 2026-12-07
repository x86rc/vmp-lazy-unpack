use object::pe::{
    IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT, IMAGE_DIRECTORY_ENTRY_DEBUG, IMAGE_DIRECTORY_ENTRY_IAT,
    IMAGE_DIRECTORY_ENTRY_SECURITY, IMAGE_NUMBEROF_DIRECTORY_ENTRIES, IMAGE_SCN_MEM_READ,
    IMAGE_SCN_MEM_WRITE,
};
use object::LittleEndian as LE;

use crate::arch::for_machine;
use crate::binary::{read_u16, read_u32};
use crate::error::{error, Result};
use crate::pe::{align_up, headers_mut, with_optional, word, Pe};

const MAX_HEADERS: usize = 1024 * 1024;
const SECTION_HEADER_SIZE: usize = 40;
const NT_HEADER_PREFIX_SIZE: usize = 24;
const MAX_SECTION_COUNT: usize = 96;
const MIN_FILE_ALIGNMENT: u64 = 512;
const MAX_FILE_ALIGNMENT: u64 = 65536;
const TRAILING_ZERO_PADDING: usize = 4;

pub fn dump_pe(
    mut read_memory: impl FnMut(u64, &mut [u8]) -> Result<()>,
    image_base: u64,
) -> Result<Pe> {
    let mut read = |rva: usize, buffer: &mut [u8]| -> Result<()> {
        let address = image_base
            .checked_add(rva as u64)
            .ok_or_else(|| error(format!("short memory read at image offset 0x{:X}", rva)))?;
        return read_memory(address, buffer);
    };

    let mut dos = [0u8; 64];
    read(0, &mut dos)?;
    if &dos[..2] != b"MZ" {
        return Err(error("missing executable header"));
    }
    let nt_offset = read_u32(&dos, 0x3C)? as usize;
    if !(64..=MAX_HEADERS - NT_HEADER_PREFIX_SIZE).contains(&nt_offset) {
        return Err(error("invalid binary header offset"));
    }
    let mut nt = [0u8; NT_HEADER_PREFIX_SIZE];
    read(nt_offset, &mut nt)?;
    if &nt[..4] != b"PE\0\0" {
        return Err(error("missing binary signature"));
    }
    let machine = read_u16(&nt, 4)?;
    let count = usize::from(read_u16(&nt, 6)?);
    let optional_size = usize::from(read_u16(&nt, 20)?);
    let table_end = nt_offset + NT_HEADER_PREFIX_SIZE + optional_size + count * SECTION_HEADER_SIZE;
    let arch = for_machine(machine).map_err(|_| error("invalid windows headers"))?;
    if optional_size != usize::from(arch.optional_size)
        || count == 0
        || count > MAX_SECTION_COUNT
        || table_end > MAX_HEADERS
    {
        return Err(error("invalid windows headers"));
    }
    let mut header_data = vec![0u8; table_end];
    read(0, &mut header_data)?;

    let pe = Pe::load(header_data)?;
    let header = pe.optional_header;
    if header.magic != arch.magic || pe.directories.len() != IMAGE_NUMBEROF_DIRECTORY_ENTRIES {
        return Err(error("expected 16 data directories"));
    }
    if header.image_base != image_base {
        return Err(error("rebased image not supported"));
    }
    let header_size = header.size_of_headers as usize;
    let image_size = u64::from(header.size_of_image);
    if header_size < table_end || header_size > MAX_HEADERS.min(header.size_of_image as usize) {
        return Err(error("invalid header size"));
    }
    let (file_alignment, section_alignment) = header.alignments()?;
    if !(MIN_FILE_ALIGNMENT..=MAX_FILE_ALIGNMENT).contains(&file_alignment)
        || section_alignment < file_alignment
    {
        return Err(error("binary alignment not supported"));
    }

    let mut previous_end = u64::from(header.size_of_headers);
    for section in &pe.sections {
        let size = u64::from(section.mapped_size());
        let start = u64::from(section.virtual_address);
        if start % section_alignment != 0 || start < previous_end || start + size > image_size {
            return Err(error("invalid section data"));
        }
        previous_end = start + align_up(size, section_alignment)?;
        if previous_end > image_size {
            return Err(error("aligned section exceeds image size"));
        }
    }

    let mut output = vec![0u8; header_size];
    read(0, &mut output)?;
    let reserved_header_size = header_size.max(table_end + 2 * SECTION_HEADER_SIZE);
    let raw_header_size = align_up(reserved_header_size as u64, file_alignment)? as usize;
    output.resize(raw_header_size, 0);
    let iat = pe.directory(IMAGE_DIRECTORY_ENTRY_IAT)?;
    let mut raw_layout = Vec::with_capacity(count);
    for section in &pe.sections {
        let size = section.mapped_size() as usize;
        let start = output.len();
        output.resize(start + size, 0);
        read(section.virtual_address as usize, &mut output[start..])?;
        let used = output[start..]
            .iter()
            .rposition(|byte| *byte != 0)
            .map_or(0, |last| last + 1);
        let kept = if used == 0 {
            0
        } else {
            size.min(used + TRAILING_ZERO_PADDING)
        };
        let raw_size = align_up(kept as u64, file_alignment)? as usize;
        output.truncate(start + kept);
        output.resize(start + raw_size, 0);
        let section_end = section.end_rva();
        let holds_iat = iat.virtual_address != 0
            && section.virtual_address <= iat.virtual_address
            && u64::from(iat.virtual_address) < section_end;
        let pointer = if raw_size == 0 { 0 } else { word(start)? };
        raw_layout.push((word(raw_size)?, pointer, holds_iat));
    }

    let mut headers = headers_mut(&mut output)?;
    for (section, (raw_size, pointer, holds_iat)) in headers.sections.iter_mut().zip(raw_layout) {
        section.size_of_raw_data.set(LE, raw_size);
        section.pointer_to_raw_data.set(LE, pointer);
        section.pointer_to_relocations.set(LE, 0);
        section.pointer_to_linenumbers.set(LE, 0);
        section.number_of_relocations.set(LE, 0);
        section.number_of_linenumbers.set(LE, 0);
        if holds_iat {
            let characteristics = section.characteristics.get(LE);
            section.characteristics.set(
                LE,
                characteristics | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            );
        }
    }
    headers.clear_checksum();
    with_optional!(headers.optional, |optional| {
        optional.size_of_headers.set(LE, word(raw_header_size)?);
        optional.size_of_image.set(LE, word(previous_end as usize)?);
    });
    for index in [
        IMAGE_DIRECTORY_ENTRY_SECURITY,
        IMAGE_DIRECTORY_ENTRY_DEBUG,
        IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT,
        IMAGE_DIRECTORY_ENTRY_IAT,
    ] {
        headers.directories[index].virtual_address.set(LE, 0);
        headers.directories[index].size.set(LE, 0);
    }
    headers.file.pointer_to_symbol_table.set(LE, 0);
    headers.file.number_of_symbols.set(LE, 0);
    return Pe::parse(output);
}
