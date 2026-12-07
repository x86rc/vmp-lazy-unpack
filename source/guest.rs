use x86rc_emu::{Engine, Error};

use crate::arch::Arch;
use crate::binary::ascii_lossy;
use crate::windows::PAGE_SIZE;

const STRING_LIMIT: usize = 512;

pub fn read_uint<D>(uc: &Engine<D>, address: u64, size: usize) -> Result<u64, Error> {
    let mut bytes = [0u8; 8];
    uc.mem_read(address, &mut bytes[..size])?;
    return Ok(u64::from_le_bytes(bytes));
}

pub fn write_uint<D>(
    uc: &mut Engine<D>,
    address: u64,
    value: u64,
    size: usize,
) -> Result<(), Error> {
    return uc.mem_write(address, &value.to_le_bytes()[..size]);
}

pub fn read_u32<D>(uc: &Engine<D>, address: u64) -> Result<u64, Error> {
    return read_uint(uc, address, 4);
}

pub fn read_u64<D>(uc: &Engine<D>, address: u64) -> Result<u64, Error> {
    return read_uint(uc, address, 8);
}

pub fn read_ptr<D>(uc: &Engine<D>, arch: &Arch, address: u64) -> Result<u64, Error> {
    return read_uint(uc, address, arch.ptr_len());
}

pub fn read_u64_if_set<D>(uc: &Engine<D>, address: u64) -> Result<u64, Error> {
    if address == 0 {
        return Ok(0);
    }
    return read_u64(uc, address);
}

pub fn write_u16<D>(uc: &mut Engine<D>, address: u64, value: u64) -> Result<(), Error> {
    return write_uint(uc, address, value, 2);
}

pub fn write_u32<D>(uc: &mut Engine<D>, address: u64, value: u64) -> Result<(), Error> {
    return write_uint(uc, address, value, 4);
}

pub fn write_u64<D>(uc: &mut Engine<D>, address: u64, value: u64) -> Result<(), Error> {
    return write_uint(uc, address, value, 8);
}

pub fn write_ptr<D>(
    uc: &mut Engine<D>,
    arch: &Arch,
    address: u64,
    value: u64,
) -> Result<(), Error> {
    return write_uint(uc, address, value, arch.ptr_len());
}

pub fn write_u32_if_set<D>(uc: &mut Engine<D>, address: u64, value: u64) -> Result<(), Error> {
    if address == 0 {
        return Ok(());
    }
    return write_u32(uc, address, value);
}

pub fn write_u64_if_set<D>(uc: &mut Engine<D>, address: u64, value: u64) -> Result<(), Error> {
    if address == 0 {
        return Ok(());
    }
    return write_u64(uc, address, value);
}

pub fn write_ptr_if_set<D>(
    uc: &mut Engine<D>,
    arch: &Arch,
    address: u64,
    value: u64,
) -> Result<(), Error> {
    if address == 0 {
        return Ok(());
    }
    return write_ptr(uc, arch, address, value);
}

pub fn utf16_bytes(text: &str) -> Vec<u8> {
    return text
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
}

fn utf16_units(bytes: &[u8]) -> Vec<u16> {
    return bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
}

pub fn decode_utf16(bytes: &[u8]) -> String {
    return String::from_utf16_lossy(&utf16_units(bytes));
}

pub fn decode_utf16_strict(bytes: &[u8]) -> Option<String> {
    if bytes.len() % 2 != 0 {
        return None;
    }
    return String::from_utf16(&utf16_units(bytes)).ok();
}

fn read_terminated<D>(uc: &Engine<D>, address: u64, width: usize) -> Result<Vec<u8>, Error> {
    let limit = STRING_LIMIT * width;
    let mut text = Vec::new();
    let mut cursor = address;
    while text.len() < limit {
        let to_page = (PAGE_SIZE - cursor % PAGE_SIZE) as usize;
        let size = (to_page / width * width).max(width).min(limit - text.len());
        let chunk = uc.mem_read_as_vec(cursor, size)?;
        let end = chunk
            .chunks_exact(width)
            .position(|unit| unit.iter().all(|byte| *byte == 0));
        if let Some(index) = end {
            text.extend_from_slice(&chunk[..index * width]);
            break;
        }
        text.extend_from_slice(&chunk);
        cursor += size as u64;
    }
    return Ok(text);
}

pub fn read_ascii<D>(uc: &Engine<D>, address: u64) -> Result<String, Error> {
    if address == 0 {
        return Ok(String::new());
    }
    return Ok(ascii_lossy(&read_terminated(uc, address, 1)?));
}

pub fn read_utf16<D>(uc: &Engine<D>, address: u64) -> Result<String, Error> {
    if address == 0 {
        return Ok(String::new());
    }
    return Ok(decode_utf16(&read_terminated(uc, address, 2)?));
}

pub fn read_unicode_bytes<D>(
    uc: &Engine<D>,
    arch: &Arch,
    descriptor: u64,
    limit: usize,
) -> Result<Vec<u8>, Error> {
    let length = (read_uint(uc, descriptor, 2)? as usize).min(limit);
    let buffer = read_ptr(uc, arch, descriptor + arch.ptr)?;
    return uc.mem_read_as_vec(buffer, length);
}

pub fn read_unicode_string<D>(
    uc: &Engine<D>,
    arch: &Arch,
    descriptor: u64,
    limit: usize,
) -> Result<String, Error> {
    let bytes = read_unicode_bytes(uc, arch, descriptor, limit)?;
    return Ok(decode_utf16(&bytes));
}

pub fn unicode_string_header(arch: &Arch, length: u64, buffer: u64) -> Vec<u8> {
    let ptr = arch.ptr_len();
    let mut header = vec![0u8; 2 * ptr];
    header[..2].copy_from_slice(&length.to_le_bytes()[..2]);
    header[2..4].copy_from_slice(&(length + 2).to_le_bytes()[..2]);
    header[ptr..].copy_from_slice(&buffer.to_le_bytes()[..ptr]);
    return header;
}

pub fn read_gprs<D>(uc: &Engine<D>, arch: &Arch) -> Result<Vec<u64>, Error> {
    return arch
        .gpr
        .iter()
        .map(|&(_, register)| uc.reg_read(register))
        .collect();
}
