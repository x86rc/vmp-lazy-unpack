use std::collections::HashSet;

use object::pe::{
    IMAGE_DIRECTORY_ENTRY_EXCEPTION, IMAGE_DIRECTORY_ENTRY_SECURITY, IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_WRITE,
};
use object::LittleEndian as LE;

use crate::binary::{clamped_slice, read_u32, write_u32};
use crate::error::{error, Result};
use crate::pe::{headers_mut, word, DataDirectory, Pe, Section};

const RECORD_SIZE: usize = 12;
const WRITE_OR_EXECUTE: u32 = IMAGE_SCN_MEM_WRITE.0 | IMAGE_SCN_MEM_EXECUTE.0;

type RuntimeFunction = (u32, u32, u32);

struct Validator<'a> {
    pe: &'a Pe,
    protected: Vec<(u64, u64)>,
    visited: HashSet<u64>,
}

struct Plan {
    ordered: Vec<RuntimeFunction>,
    dropped: usize,
    table_offset: usize,
    pdata: Option<(usize, u32)>,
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
        self.protected.push((rva, rva + size));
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
                let section = self.pe.section_by_rva(tail)?;
                self.protected.push((tail, section.end_rva()));
            }
            break;
        }
        return Some(path);
    }

    fn pdata_offset(
        &self,
        section: &Section,
        ordered: &[RuntimeFunction],
    ) -> Result<Option<usize>> {
        let start = u64::from(section.virtual_address);
        let size = section.virtual_size as usize;
        let end = start + u64::from(section.virtual_size);
        let native_count = ordered
            .iter()
            .filter(|entry| u64::from(entry.1) <= start)
            .count();
        let overlaps_directory = |(index, directory): (usize, &DataDirectory)| {
            index != IMAGE_DIRECTORY_ENTRY_SECURITY
                && directory.size != 0
                && u64::from(directory.virtual_address) < end
                && start < u64::from(directory.virtual_address) + u64::from(directory.size)
        };
        if size == 0
            || !size.is_multiple_of(RECORD_SIZE)
            || native_count * RECORD_SIZE != size
            || section.characteristics & WRITE_OR_EXECUTE != 0
            || section.virtual_size > section.size_of_raw_data
            || self
                .protected
                .iter()
                .any(|(left, right)| start < *right && *left < end)
            || self
                .pe
                .directories
                .iter()
                .enumerate()
                .any(overlaps_directory)
        {
            return Ok(None);
        }
        let offset = self
            .pe
            .file_offset(start, u64::from(section.virtual_size))?;
        let old = clamped_slice(&self.pe.data, offset as u64, size as u64);
        let plausible = (0..size)
            .step_by(RECORD_SIZE)
            .any(|index| self.row(old, index).is_some());
        if plausible {
            return Ok(None);
        }
        if old.len() != size {
            return Err(error("pdata section exceeds file"));
        }
        return Ok(Some(offset));
    }
}

fn analyze(pe: &Pe, directory: &DataDirectory) -> Result<Plan> {
    let mut validator = Validator {
        pe,
        protected: Vec::new(),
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
    let mut pdata = None;
    let mut candidates = pe
        .sections
        .iter()
        .filter(|section| section.name_trimmed() == b".pdata");
    if let (Some(section), None) = (candidates.next(), candidates.next()) {
        if let Some(offset) = validator.pdata_offset(section, &ordered)? {
            pdata = Some((offset, section.virtual_address));
        }
    }
    return Ok(Plan {
        ordered,
        dropped,
        table_offset,
        pdata,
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
    if let Some((offset, start)) = plan.pdata {
        for (slot, value) in plan
            .ordered
            .iter()
            .filter(|entry| entry.1 <= start)
            .flat_map(|entry| [entry.0, entry.1, entry.2])
            .enumerate()
        {
            changed |= store_u32(pe.data_mut(), offset + slot * 4, u64::from(value))?;
        }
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
