use std::collections::HashSet;

use object::pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION;
use object::LittleEndian as LE;

use crate::binary::{clamped_slice, read_u32, write_u32};
use crate::error::{error, Result};
use crate::pe::{headers_mut, word, DataDirectory, Pe};

const RECORD_SIZE: usize = 12;

type RuntimeFunction = (u32, u32, u32);

struct Validator<'a> {
    pe: &'a Pe,
    visited: HashSet<u64>,
}

struct Plan {
    ordered: Vec<RuntimeFunction>,
    dropped: usize,
    table_offset: usize,
}

fn store_u32(data: &mut [u8], offset: usize, value: u64) -> Result<bool> {
    let changed = u64::from(read_u32(data, offset)?) != value;
    write_u32(data, offset, value)?;
    return Ok(changed);
}

impl<'a> Validator<'a> {
    fn read(&mut self, rva: u64, size: u64) -> Result<&'a [u8]> {
        let pe: &'a Pe = self.pe;
        let offset = pe.file_offset(rva, size)?;
        return Ok(clamped_slice(&pe.data, offset as u64, size));
    }

    fn code_range_valid(&self, begin: u64, end: u64) -> bool {
        if begin >= end {
            return false;
        }
        let Some(section) = self.pe.section_by_rva(begin) else {
            return false;
        };
        return section.is_executable() && end <= section.end_rva();
    }

    fn row(&self, blob: &[u8], offset: usize) -> Option<RuntimeFunction> {
        let begin = read_u32(blob, offset).ok()?;
        let end = read_u32(blob, offset + 4).ok()?;
        let unwind = read_u32(blob, offset + 8).ok()?;
        if !self.code_range_valid(u64::from(begin), u64::from(end))
            || unwind == 0
            || unwind % 4 != 0
        {
            return None;
        }
        return Some((begin, end, unwind));
    }

    fn validate_chain(&mut self, root: u64) -> Option<HashSet<u64>> {
        let mut unwind = root;
        let mut path = HashSet::new();
        while !self.visited.contains(&unwind) {
            if !path.insert(unwind) {
                return None;
            }
            let [version_flags, _, count, frame] =
                <[u8; 4]>::try_from(self.read(unwind, 4).ok()?).ok()?;
            let version = version_flags & 7;
            let flags = version_flags >> 3;
            if !matches!(version, 1 | 2) || flags > 7 || (flags & 4 != 0 && flags & 3 != 0) {
                return None;
            }
            let frame_register = frame & 15;
            if !matches!(frame_register, 0 | 3 | 5 | 6 | 7 | 12 | 13 | 14 | 15)
                || (frame_register == 0 && frame >> 4 != 0)
            {
                return None;
            }
            let codes: &[u8] = if count == 0 {
                &[]
            } else {
                self.read(unwind + 4, ((u64::from(count) + 1) & !1) * 2)
                    .ok()?
            };
            let count = usize::from(count);
            let mut index = 0;
            let mut previous = 255u8;
            while index < count {
                let offset = codes[index * 2];
                let encoded = codes[index * 2 + 1];
                let operation = encoded & 15;
                let info = encoded >> 4;
                let slots = match operation {
                    0 | 2 | 3 | 6 | 10 => 1,
                    1 if info == 0 => 2,
                    1 => 3,
                    4 | 8 => 2,
                    5 | 9 => 3,
                    _ => return None,
                };
                if index + slots > count
                    || (operation == 1 && info > 1)
                    || (operation == 3 && frame_register == 0)
                    || (operation == 10 && info > 1)
                    || (operation == 6 && version != 2)
                {
                    return None;
                }
                if operation != 6 {
                    if offset > previous {
                        return None;
                    }
                    previous = offset;
                }
                index += slots;
            }
            let tail = unwind + 4 + codes.len() as u64;
            if flags & 4 != 0 {
                let chained = self.read(tail, RECORD_SIZE as u64).ok()?;
                unwind = u64::from(self.row(chained, 0)?.2);
                continue;
            }
            if flags & 3 != 0 {
                let handler = u64::from(read_u32(self.read(tail, 4).ok()?, 0).ok()?);
                if !self.code_range_valid(handler, handler + 1) {
                    return None;
                }
            }
            break;
        }
        return Some(path);
    }
}

fn analyze(pe: &Pe, directory: &DataDirectory) -> Result<Plan> {
    let mut validator = Validator {
        pe,
        visited: HashSet::new(),
    };
    let table_rva = u64::from(directory.virtual_address);
    let table = validator.read(table_rva, u64::from(directory.size))?;
    let mut ordered: Vec<RuntimeFunction> = Vec::new();
    for record in table.chunks_exact(RECORD_SIZE) {
        let Some(entry) = validator.row(record, 0) else {
            continue;
        };
        let Some(path) = validator.validate_chain(u64::from(entry.2)) else {
            continue;
        };
        ordered.push(entry);
        validator.visited.extend(path);
    }
    let dropped = table.len() / RECORD_SIZE - ordered.len();

    let was_sorted = ordered.is_sorted();
    ordered.sort_unstable();
    if !was_sorted && ordered.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return Err(error("cannot reorder overlapping runtime functions"));
    }

    let table_offset = pe.file_offset(table_rva, u64::from(directory.size))?;
    return Ok(Plan {
        ordered,
        dropped,
        table_offset,
    });
}

pub fn repair_exception_tables(pe: &mut Pe) -> Result<usize> {
    let directory = pe.directory(IMAGE_DIRECTORY_ENTRY_EXCEPTION)?;
    if directory.virtual_address == 0 && directory.size == 0 {
        return Ok(0);
    }
    if directory.virtual_address == 0
        || directory.size == 0
        || !(directory.size as usize).is_multiple_of(RECORD_SIZE)
        || directory.virtual_address % 4 != 0
    {
        return Err(error("invalid exception directory"));
    }

    let plan = analyze(pe, &directory)?;
    let packed_size = word(plan.ordered.len() * RECORD_SIZE)?;
    let mut changed = false;
    for (slot, value) in plan
        .ordered
        .iter()
        .flat_map(|entry| [entry.0, entry.1, entry.2])
        .enumerate()
    {
        changed |= store_u32(pe.data_mut(), plan.table_offset + slot * 4, u64::from(value))?;
    }
    let mut headers = headers_mut(pe.data_mut())?;
    let entry = &mut headers.directories[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    changed |= entry.size.get(LE) != packed_size;
    entry.size.set(LE, packed_size);
    if plan.ordered.is_empty() {
        changed |= entry.virtual_address.get(LE) != 0;
        entry.virtual_address.set(LE, 0);
    }
    if changed {
        headers.clear_checksum();
    }
    let cached = &mut pe.directories[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    cached.size = packed_size;
    if plan.ordered.is_empty() {
        cached.virtual_address = 0;
    }
    return Ok(plan.dropped);
}
