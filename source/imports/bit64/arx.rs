use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use x86rc_emu::Engine;

use crate::arch::BIT64;
use crate::binary::{read_u32, read_u64};
use crate::error::{error, Result};
use crate::guest;
use crate::imports::{EncodedImport, EncodedMetadata, Targets};
use crate::pe::Pe;

const TARGET_BELOW: u64 = 0x7FFF_FFFF;
const TARGET_ABOVE: u64 = 0x8000_0000;
const TABLE_ROW_SIZE: usize = 12;

fn advance(a: u32, b: u32) -> [u32; 2] {
    let total = a.wrapping_add(b);
    let middle = total.wrapping_add(b.rotate_left(5) ^ total);
    let mixed = middle.wrapping_add(total.rotate_left(13) ^ middle);
    return [
        a.wrapping_add(mixed),
        b.wrapping_add(middle.rotate_left(17) ^ mixed),
    ];
}

fn decode_words<const COUNT: usize>(
    image: &[u8],
    mut offset: usize,
    state: [u32; 2],
) -> Result<([u32; COUNT], usize, [u32; 2])> {
    let [mut a, mut b] = state;
    let mut words = [0u32; COUNT];
    for word in &mut words {
        *word = read_u32(image, offset)? ^ a ^ b;
        offset += 4;
        [a, b] = advance(a, b);
    }
    return Ok((words, offset, [a, b]));
}

pub fn validate_metadata(pe: &Pe, record: &EncodedImport) -> Result<bool> {
    match record.metadata {
        EncodedMetadata::ArxTable { state } => {
            let offset = pe.file_offset(record.record_rva, 12)?;
            let (words, _, _) = decode_words::<3>(&pe.data, offset, state)?;
            return Ok(u64::from(words[1]) == record.slot_rva && words[2] as i32 == record.key);
        }
        EncodedMetadata::ArxWrite { state } => {
            let offset = pe.file_offset(record.record_rva, 4)?;
            let (words, _, _) = decode_words::<1>(&pe.data, offset, state)?;
            return Ok(words[0] as i32 == record.key);
        }
        EncodedMetadata::Xor { .. } => return Err(error("unknown arx import source")),
    }
}

struct Reference {
    slot: u64,
    key: i32,
    api: u64,
    offset: usize,
    metadata: EncodedMetadata,
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Observation {
    pub slot_rva: u64,
    pub encoded_value: u64,
    pub stack: Vec<u8>,
    pub registers: Vec<u64>,
}

pub struct ArxImportDecoder {
    image_base: u64,
    image_end: u64,
    target_range: Option<(u64, u64)>,
    pub observations: Vec<Arc<Observation>>,
    seen: HashSet<Arc<Observation>>,
}

pub fn capture_snapshot<D>(uc: &Engine<D>) -> Result<Option<(Vec<u8>, Vec<u64>)>> {
    let stack = uc.reg_read(BIT64.sp)?;
    let stack_end = BIT64.stack_base + BIT64.stack_size;
    if stack < BIT64.stack_base || stack >= stack_end {
        return Ok(None);
    }
    let stack_bytes = uc.mem_read_as_vec(stack, (stack_end - stack) as usize)?;
    return Ok(Some((stack_bytes, guest::read_gprs(uc, &BIT64)?)));
}

impl ArxImportDecoder {
    pub fn new(image_base: u64, image_end: u64, targets: &Targets) -> ArxImportDecoder {
        let target_range = match (targets.keys().next(), targets.keys().next_back()) {
            (Some(low), Some(high)) => Some((*low, *high)),
            _ => None,
        };
        return ArxImportDecoder {
            image_base,
            image_end,
            target_range,
            observations: Vec::new(),
            seen: HashSet::new(),
        };
    }

    pub fn in_range(&self, size: usize, value: u64) -> bool {
        return size == 8
            && self.target_range.is_some_and(|(low, high)| {
                value >= low.saturating_sub(TARGET_BELOW)
                    && value <= high.saturating_add(TARGET_ABOVE)
            });
    }

    pub fn accepts(&self, address: u64, size: usize, value: u64, targets: &Targets) -> bool {
        let in_image = self
            .image_end
            .checked_sub(8)
            .is_some_and(|last| address >= self.image_base && address <= last);
        return in_image && !targets.contains_key(&value) && self.in_range(size, value);
    }

    pub fn observe(&mut self, address: u64, value: u64, stack: Vec<u8>, registers: Vec<u64>) {
        let observation = Arc::new(Observation {
            slot_rva: address - self.image_base,
            encoded_value: value,
            stack,
            registers,
        });
        if !self.seen.insert(Arc::clone(&observation)) {
            return;
        }
        self.observations.push(observation);
    }

    fn record(
        &self,
        image: &[u8],
        targets: &Targets,
        reference: Reference,
    ) -> Result<EncodedImport> {
        let target = targets
            .get(&reference.api)
            .ok_or_else(|| error("import target is not synthetic"))?;
        return Ok(EncodedImport {
            module: target.key.0.clone(),
            symbol: target.key.1.clone(),
            slot_rva: reference.slot,
            emu_address: reference.api,
            encoded_value: read_u64(image, reference.slot as usize)?,
            key: reference.key,
            record_rva: reference.offset as u64,
            metadata: reference.metadata,
        });
    }

    fn row(
        &self,
        image: &[u8],
        offset: usize,
        state: [u32; 2],
        targets: &Targets,
    ) -> Result<Option<(EncodedImport, usize, [u32; 2])>> {
        if offset + TABLE_ROW_SIZE > image.len() {
            return Ok(None);
        }
        let ([name, slot, key], after, after_state) = decode_words::<3>(image, offset, state)?;
        let slot_limit = image.len().checked_sub(8);
        if name == 0
            || name as usize >= image.len()
            || slot == 0
            || !slot_limit.is_some_and(|limit| slot as usize <= limit)
        {
            return Ok(None);
        }
        let key = key as i32;
        let api = BIT64.add_key(read_u64(image, slot as usize)?, key);
        if !targets.contains_key(&api) {
            return Ok(None);
        }
        let record = self.record(
            image,
            targets,
            Reference {
                slot: u64::from(slot),
                key,
                api,
                offset,
                metadata: EncodedMetadata::ArxTable { state },
            },
        )?;
        return Ok(Some((record, after, after_state)));
    }

    fn candidates(
        &self,
        image: &[u8],
        observation: &Observation,
        targets: &Targets,
    ) -> Result<Vec<EncodedImport>> {
        let stack = &observation.stack;
        let registers = &observation.registers;
        let mut qwords: HashSet<u64> = HashSet::new();
        for index in 0..stack.len().saturating_sub(7) {
            qwords.insert(read_u64(stack, index)?);
        }
        qwords.extend(registers.iter().copied());
        let mut dwords: HashSet<u32> = HashSet::new();
        for index in 0..stack.len().saturating_sub(3) {
            dwords.insert(read_u32(stack, index)?);
        }
        dwords.extend(registers.iter().map(|value| *value as u32));
        let last_pointer = i128::from(self.image_base) + image.len() as i128 - 24;
        let pointers: Vec<usize> = qwords
            .iter()
            .filter(|&&value| value >= self.image_base && i128::from(value) <= last_pointer)
            .map(|&value| (value - self.image_base) as usize)
            .collect();
        let apis: Vec<u64> = qwords
            .iter()
            .copied()
            .filter(|value| targets.contains_key(value))
            .collect();
        let mut matches: Vec<EncodedImport> = Vec::new();
        for offset in pointers {
            let cipher = read_u32(image, offset + 8)?;
            for &api in &apis {
                let Ok(key) =
                    i32::try_from(i128::from(api) - i128::from(observation.encoded_value))
                else {
                    continue;
                };
                let mask = cipher ^ key as u32;
                for &a in &dwords {
                    let b = a ^ mask;
                    if !dwords.contains(&b) {
                        continue;
                    }
                    if self
                        .row(image, offset + 12, advance(a, b), targets)?
                        .is_none()
                    {
                        continue;
                    }
                    matches.push(self.record(
                        image,
                        targets,
                        Reference {
                            slot: observation.slot_rva,
                            key,
                            api,
                            offset: offset + 8,
                            metadata: EncodedMetadata::ArxWrite { state: [a, b] },
                        },
                    )?);
                    if matches.len() > 1 {
                        return Ok(Vec::new());
                    }
                }
            }
        }
        return Ok(matches);
    }

    fn linked(
        &self,
        image: &[u8],
        observation: &Observation,
        next: &Observation,
        targets: &Targets,
    ) -> Result<Option<EncodedImport>> {
        let words = |stack: &[u8]| -> HashSet<u32> {
            stack
                .chunks_exact(4)
                .map(|chunk| u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
                .collect()
        };
        let current = words(&observation.stack);
        let following = words(&next.stack);
        let mut keys: Vec<(u64, i32)> = Vec::new();
        for index in (0..observation.stack.len().saturating_sub(7)).step_by(8) {
            let api = read_u64(&observation.stack, index)?;
            let key = i32::try_from(i128::from(api) - i128::from(observation.encoded_value));
            if let (true, Ok(key)) = (targets.contains_key(&api), key) {
                if !keys.contains(&(api, key)) {
                    keys.push((api, key));
                }
            }
        }
        for &a in &current {
            for &b in &current {
                let mut state = [a, b];
                for _ in 0..TABLE_ROW_SIZE / 4 {
                    state = advance(state[0], state[1]);
                }
                if !following.contains(&state[0]) || !following.contains(&state[1]) {
                    continue;
                }
                for (offset, bytes) in image.windows(4).enumerate() {
                    let mask = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) ^ a ^ b;
                    let Some(&(api, key)) = keys.iter().find(|(_, key)| *key as u32 == mask) else {
                        continue;
                    };
                    if self
                        .row(image, offset + 4, advance(a, b), targets)?
                        .is_none()
                    {
                        continue;
                    }
                    let reference = Reference {
                        slot: observation.slot_rva,
                        key,
                        api,
                        offset,
                        metadata: EncodedMetadata::ArxWrite { state: [a, b] },
                    };
                    return self.record(image, targets, reference).map(Some);
                }
            }
        }
        Ok(None)
    }

    fn suffix(
        &self,
        image: &[u8],
        first: EncodedImport,
        targets: &Targets,
    ) -> Result<Vec<EncodedImport>> {
        let EncodedMetadata::ArxWrite { state: first_state } = first.metadata else {
            return Err(error("arx import record has no state"));
        };
        let mut offset = first.record_rva as usize + 4;
        let mut state = advance(first_state[0], first_state[1]);
        let mut records = vec![first];
        loop {
            if let Some((record, after, after_state)) = self.row(image, offset, state, targets)? {
                records.push(record);
                offset = after;
                state = after_state;
                continue;
            }
            if offset + 8 > image.len() {
                break;
            }
            let ([name, count], mut after, mut after_state) =
                decode_words::<2>(image, offset, state)?;
            let count = count as usize;
            if name == 0
                || name as usize >= image.len()
                || count == 0
                || count > (image.len() - offset - 8) / TABLE_ROW_SIZE
            {
                break;
            }
            let mut group: Vec<EncodedImport> = Vec::with_capacity(count);
            for _ in 0..count {
                let Some((record, next, next_state)) =
                    self.row(image, after, after_state, targets)?
                else {
                    break;
                };
                group.push(record);
                after = next;
                after_state = next_state;
            }
            if group.len() != count || group.iter().any(|record| record.module != group[0].module) {
                break;
            }
            records.extend(group);
            offset = after;
            state = after_state;
        }
        return Ok(records);
    }

    pub fn recover(&self, image: &[u8], targets: &Targets) -> Result<Vec<EncodedImport>> {
        let mut records: BTreeMap<u64, EncodedImport> = BTreeMap::new();
        for (index, observation) in self.observations.iter().enumerate() {
            let slot = observation.slot_rva;
            if records.contains_key(&slot) {
                continue;
            }
            if read_u64(image, slot as usize)? != observation.encoded_value {
                continue;
            }
            let mut first = self
                .candidates(image, observation, targets)?
                .into_iter()
                .next();
            if let (None, Some(next)) = (&first, self.observations.get(index + 1)) {
                first = self.linked(image, observation, next, targets)?;
            }
            let Some(first) = first else {
                continue;
            };
            for record in self.suffix(image, first, targets)? {
                match records.get(&record.slot_rva) {
                    Some(existing) => {
                        if existing.module != record.module
                            || existing.symbol != record.symbol
                            || existing.key != record.key
                            || existing.emu_address != record.emu_address
                        {
                            return Err(error("clashing arx imports at slot"));
                        }
                    }
                    None => {
                        records.insert(record.slot_rva, record);
                    }
                }
            }
        }
        return Ok(records.into_values().collect());
    }
}
