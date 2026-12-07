use crate::error::{error, Error, Result};

fn out_of_bounds(offset: usize, size: usize) -> Error {
    return error(format!(
        "integer access exceeds buffer at offset {} with size {}",
        offset, size
    ));
}

fn read_array<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N]> {
    return data
        .get(offset..)
        .and_then(|rest| rest.first_chunk::<N>())
        .copied()
        .ok_or_else(|| out_of_bounds(offset, N));
}

fn write_array<const N: usize>(data: &mut [u8], offset: usize, bytes: [u8; N]) -> Result<()> {
    let target = data
        .get_mut(offset..)
        .and_then(|rest| rest.first_chunk_mut::<N>())
        .ok_or_else(|| out_of_bounds(offset, N))?;
    *target = bytes;
    return Ok(());
}

fn find(data: &[u8], pattern: &[u8], from: usize) -> Option<usize> {
    let mut offset = from;
    while offset < data.len() {
        let position = offset + data[offset..].iter().position(|byte| *byte == pattern[0])?;
        if data[position..].starts_with(pattern) {
            return Some(position);
        }
        offset = position + 1;
    }
    return None;
}

pub fn find_all(data: &[u8], pattern: &[u8]) -> Vec<usize> {
    let mut found = Vec::new();
    while let Some(position) = find(data, pattern, found.last().map_or(0, |last| last + 1)) {
        found.push(position);
    }
    return found;
}

pub fn clamped_slice(data: &[u8], start: u64, length: u64) -> &[u8] {
    let Ok(start) = usize::try_from(start) else {
        return &[];
    };
    let Some(tail) = data.get(start..) else {
        return &[];
    };
    return &tail[..usize::try_from(length).map_or(tail.len(), |length| length.min(tail.len()))];
}

pub fn ascii_lossy(bytes: &[u8]) -> String {
    return bytes
        .iter()
        .map(|byte| {
            if byte.is_ascii() {
                char::from(*byte)
            } else {
                '\u{FFFD}'
            }
        })
        .collect();
}

pub fn read_u16(data: &[u8], offset: usize) -> Result<u16> {
    return Ok(u16::from_le_bytes(read_array(data, offset)?));
}

pub fn read_u32(data: &[u8], offset: usize) -> Result<u32> {
    return Ok(u32::from_le_bytes(read_array(data, offset)?));
}

pub fn read_u64(data: &[u8], offset: usize) -> Result<u64> {
    return Ok(u64::from_le_bytes(read_array(data, offset)?));
}

pub fn read_i32(data: &[u8], offset: usize) -> Result<i32> {
    return Ok(i32::from_le_bytes(read_array(data, offset)?));
}

fn encode_u16(value: u64) -> Result<[u8; 2]> {
    return u16::try_from(value)
        .map(u16::to_le_bytes)
        .map_err(|_| error("int too big to convert"));
}

pub fn encode_u32(value: u64) -> Result<[u8; 4]> {
    return u32::try_from(value)
        .map(u32::to_le_bytes)
        .map_err(|_| error("int too big to convert"));
}

pub fn encode_u64(value: u64) -> [u8; 8] {
    return value.to_le_bytes();
}

pub fn write_u16(data: &mut [u8], offset: usize, value: u64) -> Result<()> {
    return write_array(data, offset, encode_u16(value)?);
}

pub fn write_u32(data: &mut [u8], offset: usize, value: u64) -> Result<()> {
    return write_array(data, offset, encode_u32(value)?);
}

pub fn write_u64(data: &mut [u8], offset: usize, value: u64) -> Result<()> {
    return write_array(data, offset, encode_u64(value));
}
