use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};

use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind};

use object::pe::{
    ImageImportDescriptor, SectionFlags, IMAGE_DIRECTORY_ENTRY_EXCEPTION,
    IMAGE_DIRECTORY_ENTRY_IAT, IMAGE_DIRECTORY_ENTRY_IMPORT, IMAGE_SCN_CNT_INITIALIZED_DATA,
    IMAGE_SCN_CNT_UNINITIALIZED_DATA, IMAGE_SCN_MEM_DISCARDABLE, IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
};
use object::LittleEndian as LE;

use crate::arch::Arch;
use crate::binary::clamped_slice;
use crate::error::{error, Result};
use crate::imports::bit64::arx;
use crate::imports::wrappers::{resolve_import_wrappers, retarget_wrapper_patch, WrapperRecord};
use crate::imports::xor;
use crate::imports::{
    add_address, import_slots, Backend, Destinations, EncodedImport, EncodedMetadata, Exceptions,
    ImportKey, ImportRecord, ImportReport, Patch, PatchKind, Reconstruction, Redirect, SlotMap,
    SlotPatch, Symbol, Targets, WrapperImport,
};
use crate::pe::unwind::repair_exception_tables;
use crate::pe::{
    align_up, headers_mut, pod_mut, with_optional, word, DataDirectory, Pe, IMPORT_DESCRIPTOR_SIZE,
};
use crate::windows::round_up;
use crate::x86::{decode_skipdata, operand_size, MAX_INSTRUCTION_LENGTH};

pub const IMPORT_STORAGE_CHARACTERISTICS: u32 =
    IMAGE_SCN_CNT_INITIALIZED_DATA.0 | IMAGE_SCN_MEM_READ.0 | IMAGE_SCN_MEM_WRITE.0;

const SECTION_DISCARDABLE_AND_UNINITIALIZED: u32 =
    IMAGE_SCN_MEM_DISCARDABLE.0 | IMAGE_SCN_CNT_UNINITIALIZED_DATA.0;

pub struct ImportStorage {
    pub section: usize,
    pub payload_rva: u64,
    pub payload_offset: u64,
    pub raw_pointer: u64,
}

struct Selected<'a> {
    record: Cow<'a, ImportRecord>,
    key: ImportKey,
}

struct EncodedEntry<'a> {
    record: &'a EncodedImport,
    key: ImportKey,
}

fn pad_to(output: &mut Vec<u8>, length: u64) -> Result<()> {
    let length = usize::try_from(length).map_err(|_| error("int too big to convert"))?;
    if length < output.len() {
        return Err(error("negative count"));
    }
    output.resize(length, 0);
    return Ok(());
}

fn pad_to_multiple(content: &mut Vec<u8>, alignment: usize) {
    content.resize(content.len().next_multiple_of(alignment), 0);
}

pub fn prepare_import_storage(mut pe: Pe) -> Result<(Pe, ImportStorage)> {
    let section = pe
        .sections
        .iter()
        .reduce(|best, section| {
            if section.virtual_address > best.virtual_address {
                return section;
            }
            return best;
        })
        .ok_or_else(|| error("no sections"))?;
    let index = section.index;
    let virtual_address = u64::from(section.virtual_address);
    let virtual_size = u64::from(section.virtual_size);
    let old_pointer = u64::from(section.pointer_to_raw_data);
    let raw_size = u64::from(section.size_of_raw_data);
    let mut pointer = old_pointer;
    if raw_size == 0 || pointer + raw_size != pe.data.len() as u64 {
        let length = pe.data.len() as u64;
        pointer = align_up(length, u64::from(pe.optional_header.file_alignment))?;
        pad_to(pe.data_mut(), pointer)?;
        if raw_size != 0 {
            let end = (old_pointer + raw_size).min(length);
            let start = old_pointer.min(end);
            pe.data_mut().extend_from_within(start as usize..end as usize);
        }
        headers_mut(pe.data_mut())?.sections[index]
            .pointer_to_raw_data
            .set(LE, word(pointer)?);
        pe.sections[index].pointer_to_raw_data = word(pointer)?;
    }
    let payload_offset = round_up(virtual_size.max(raw_size), 16);
    let storage = ImportStorage {
        section: index,
        payload_rva: virtual_address + payload_offset,
        payload_offset,
        raw_pointer: pointer,
    };
    return Ok((pe, storage));
}

pub fn extend_import_storage(
    output: &mut Vec<u8>,
    pe: &Pe,
    storage: &ImportStorage,
    content: &[u8],
    characteristics: u32,
) -> Result<()> {
    let section = &pe.sections[storage.section];
    let virtual_size = storage.payload_offset + content.len() as u64;
    let raw_size = align_up(virtual_size, u64::from(pe.optional_header.file_alignment))?;
    pad_to(output, storage.raw_pointer + storage.payload_offset)?;
    output.extend_from_slice(content);
    pad_to(output, storage.raw_pointer + raw_size)?;
    let headers = headers_mut(output)?;
    let header = &mut headers.sections[section.index];
    if matches!(section.name_trimmed(), b".reloc" | b".rsrc") {
        header.name = *b".idata\0\0";
    }
    header.virtual_size.set(LE, word(virtual_size)?);
    header.size_of_raw_data.set(LE, word(raw_size)?);
    let flags =
        (section.characteristics | characteristics) & !SECTION_DISCARDABLE_AND_UNINITIALIZED;
    header.characteristics.set(LE, SectionFlags(flags));
    let image_end = u64::from(section.virtual_address) + virtual_size.max(raw_size);
    let image_size = word(align_up(
        image_end,
        u64::from(pe.optional_header.section_alignment),
    )?)?;
    let initialized = (u64::from(pe.optional_header.size_of_initialized_data) + raw_size)
        .checked_sub(u64::from(section.size_of_raw_data))
        .ok_or_else(|| error("negative initialized data size"))?;
    let initialized = word(initialized)?;
    with_optional!(headers.optional, |optional| {
        optional.size_of_image.set(LE, image_size);
        optional.size_of_initialized_data.set(LE, initialized);
    });
    return Ok(());
}

fn set_directory(data: &mut [u8], index: usize, rva: u64, size: u64) -> Result<()> {
    let headers = headers_mut(data)?;
    let directory = headers
        .directories
        .get_mut(index)
        .ok_or_else(|| error(format!("data directory {} is missing", index)))?;
    directory.virtual_address.set(LE, word(rva)?);
    directory.size.set(LE, word(size)?);
    return Ok(());
}

fn apply_patches(data: &mut [u8], patches: &[Patch]) -> Result<()> {
    for patch in patches {
        let offset = patch.patch_file_offset;
        let end = offset + patch.old_bytes.len();
        let changed = || error(format!("input changed at patch file offset 0x{:X}", offset));
        if data.get(offset..end) != Some(patch.old_bytes.as_slice()) {
            return Err(changed());
        }
        if patch.new_bytes.len() != patch.old_bytes.len() {
            return Err(error("patch size differs from the replaced bytes"));
        }
        data[offset..end].copy_from_slice(&patch.new_bytes);
    }
    return Ok(());
}

fn extra_imports(
    pe: &Pe,
    arch: &Arch,
    keys: &[ImportKey],
    section_rva: u64,
) -> Result<(Vec<u8>, u64, Vec<(ImportKey, u64)>)> {
    let mut groups: BTreeMap<&str, Vec<&Symbol>> = BTreeMap::new();
    for (module, symbol) in keys {
        groups.entry(module.as_str()).or_default().push(symbol);
    }
    let mut names: HashMap<String, String> = HashMap::new();
    for descriptor in pe.imports()? {
        names
            .entry(descriptor.dll.to_lowercase())
            .or_insert(descriptor.dll);
    }
    let descriptor_size = (groups.len() as u64 + 1) * IMPORT_DESCRIPTOR_SIZE;
    let mut content = vec![0u8; descriptor_size as usize];
    let mut slots = Vec::with_capacity(keys.len());
    let pointer_size = arch.ptr_len();
    for (index, (module, symbols)) in groups.iter().enumerate() {
        let name_rva = section_rva + content.len() as u64;
        let name = match names.get(*module) {
            Some(name) => name.clone(),
            None => match module.strip_suffix(".dll") {
                Some(stem) => format!("{}.dll", stem.to_uppercase()),
                None => module.to_uppercase(),
            },
        };
        if !name.is_ascii() {
            return Err(error("non ascii import module name"));
        }
        content.extend_from_slice(name.as_bytes());
        content.push(0);
        let mut thunks = Vec::with_capacity(symbols.len());
        for symbol in symbols {
            match symbol {
                Symbol::Ordinal(ordinal) => thunks.push(arch.ordinal_flag | u64::from(*ordinal)),
                Symbol::Name(name) => {
                    if name.is_empty() || name.contains('\0') {
                        return Err(error("invalid import name"));
                    }
                    if !name.is_ascii() {
                        return Err(error("non ascii import name"));
                    }
                    pad_to_multiple(&mut content, 2);
                    thunks.push(section_rva + content.len() as u64);
                    content.extend_from_slice(&[0, 0]);
                    content.extend_from_slice(name.as_bytes());
                    content.push(0);
                }
            }
        }
        pad_to_multiple(&mut content, pointer_size);
        let lookup_rva = section_rva + content.len() as u64;
        let mut table = vec![0u8; (thunks.len() + 1) * pointer_size];
        for (index, thunk) in thunks.iter().enumerate() {
            arch.write_ptr(&mut table, index * pointer_size, *thunk)?;
        }
        content.extend_from_slice(&table);
        let iat_rva = section_rva + content.len() as u64;
        content.extend_from_slice(&table);
        for (slot_index, symbol) in symbols.iter().enumerate() {
            slots.push((
                (module.to_string(), (*symbol).clone()),
                pe.optional_header.image_base + iat_rva + slot_index as u64 * arch.ptr,
            ));
        }
        let descriptor = pod_mut::<ImageImportDescriptor>(
            &mut content,
            index * IMPORT_DESCRIPTOR_SIZE as usize,
        )?;
        descriptor.original_first_thunk.set(LE, word(lookup_rva)?);
        descriptor.name.set(LE, word(name_rva)?);
        descriptor.first_thunk.set(LE, word(iat_rva)?);
    }
    return Ok((content, descriptor_size, slots));
}

fn validate_metadata(pe: &Pe, record: &EncodedImport) -> Result<bool> {
    return match record.metadata {
        EncodedMetadata::Xor { .. } => xor::validate_metadata(pe, record),
        _ => arx::validate_metadata(pe, record),
    };
}

pub fn reconstruct_imports(
    backend: &Backend,
    dumped: Pe,
    report: &ImportReport,
    restored_ranges: &[(u64, u64)],
    api_targets: Option<&Targets>,
) -> Result<(Pe, Reconstruction)> {
    let arch = backend.arch;
    let (mut pe, storage) = prepare_import_storage(dumped)?;
    if pe.machine != arch.machine {
        return Err(error("import backend does not match the binary"));
    }
    let base = pe.optional_header.image_base;
    if report.image_base != base {
        return Err(error("import report image base mismatch"));
    }
    if restored_ranges.is_empty() {
        return Err(error("no restored import ranges"));
    }
    let image = pe.memory_image()?;
    let actual = import_slots(&pe)?;
    let mut bootstrap_targets: HashMap<ImportKey, Vec<u64>> = HashMap::new();
    for record in &report.bootstrap_iat {
        let key = record.key();
        if actual.get(record.slot_rva) != Some(&key) {
            return Err(error("bootstrap import differs from binary metadata"));
        }
        if let Some(emu_address) = record.emu_address {
            add_address(&mut bootstrap_targets, key, emu_address);
        }
    }
    let restored = |slot: u64| {
        restored_ranges
            .iter()
            .any(|&(start, end)| start <= slot && slot + arch.ptr <= end)
    };
    let mut selected: SlotMap<Selected<'_>> = SlotMap::new();
    for (recovered, records) in [
        (true, &report.recovered_iat),
        (false, &report.resolved_imports),
    ] {
        for record in records {
            if recovered && !restored(record.slot_rva) {
                continue;
            }
            let key = record.key();
            let emu_address = record.required_emu_address()?;
            if recovered
                && !bootstrap_targets
                    .get(&key)
                    .is_some_and(|targets| targets.contains(&emu_address))
            {
                return Err(error("bootstrap import mismatch"));
            }
            if pe.read_ptr(arch, record.slot_rva)? != emu_address {
                return Err(error("import pointer mismatch"));
            }
            if let Some(existing) = selected.get(record.slot_rva) {
                if existing.key != key {
                    return Err(error("clashing imports at slot"));
                }
            }
            selected.insert(
                record.slot_rva,
                Selected {
                    record: Cow::Borrowed(record),
                    key,
                },
            );
        }
    }
    let mut encoded: SlotMap<EncodedEntry<'_>> = SlotMap::new();
    for record in &report.encoded_imports {
        let slot = record.slot_rva;
        let stored = pe.read_ptr(arch, slot)?;
        let decoded = arch.add_key(stored, record.key);
        if stored != record.encoded_value || decoded != record.emu_address {
            return Err(error("encoded import mismatch"));
        }
        if !validate_metadata(&pe, record)? {
            return Err(error("encoded import metadata differs from dump"));
        }
        let key = record.symbol.key(&record.module);
        if record.key == 0 {
            if let Some(existing) = selected.get(slot) {
                if existing.key == key {
                    continue;
                }
            }
        }
        if let Some(existing) = encoded.get(slot) {
            if existing.record != record {
                return Err(error("clashing encoded import records"));
            }
        }
        encoded.insert(slot, EncodedEntry { record, key });
        selected.remove(slot);
    }
    let mut discovered: Vec<Patch> = Vec::new();
    let mut discovery_ran = false;
    if let Some(targets) = api_targets.filter(|targets| !targets.is_empty()) {
        if backend.scans_api_wrappers && report.encoded_imports.is_empty() {
            discovered =
                resolve_import_wrappers(&pe, &image, &[], None, restored_ranges, Some(targets))?;
            discovery_ran = true;
        }
    }
    let discovered_keys: Vec<ImportKey> = discovered
        .iter()
        .map(|patch| patch.symbol.key(&patch.module))
        .collect();
    if selected.is_empty() && encoded.is_empty() && discovered.is_empty() {
        return Err(error("no imports recovered"));
    }
    for (slot, key) in actual.iter() {
        if encoded.contains_key(slot) {
            return Err(error("encoded slot overlaps existing import"));
        }
        match selected.get(slot) {
            Some(existing) => {
                if existing.key != *key {
                    return Err(error("observed slot conflicts with existing import"));
                }
            }
            None => {
                let record = ImportRecord::from_key(key, slot, Some(pe.read_ptr(arch, slot)?));
                selected.insert(
                    slot,
                    Selected {
                        record: Cow::Owned(record),
                        key: key.clone(),
                    },
                );
            }
        }
    }
    let mut seen: HashSet<&ImportKey> = HashSet::new();
    let mut keys: Vec<ImportKey> = Vec::new();
    let mut wrapper_imports: Vec<WrapperImport> = Vec::new();
    for key in selected
        .iter()
        .map(|(_, entry)| &entry.key)
        .chain(encoded.iter().map(|(_, entry)| &entry.key))
    {
        if seen.insert(key) {
            keys.push(key.clone());
        }
    }
    for (patch, key) in discovered.iter().zip(&discovered_keys) {
        if !seen.insert(key) {
            continue;
        }
        keys.push(key.clone());
        if let PatchKind::ApiWrapper { emu_address } = patch.kind {
            wrapper_imports.push(WrapperImport {
                module: patch.module.clone(),
                symbol: patch.symbol.clone(),
                emu_address,
            });
        }
    }
    let section_rva = storage.payload_rva;
    let (mut content, descriptor_size, new_slots) = extra_imports(&pe, arch, &keys, section_rva)?;
    let destinations: Destinations = new_slots.iter().cloned().collect();
    let destination_of = |key: &ImportKey| -> Result<u64> {
        return destinations
            .get(key)
            .copied()
            .ok_or_else(|| error("import destination is missing"));
    };
    let mut thunks: HashMap<ImportKey, u64> = HashMap::new();
    for key in encoded
        .iter()
        .map(|(_, entry)| &entry.key)
        .chain(selected.iter().map(|(_, entry)| &entry.key))
    {
        if thunks.contains_key(key) {
            continue;
        }
        pad_to_multiple(&mut content, arch.ptr_len());
        let address = base + section_rva + content.len() as u64;
        let destination = destination_of(key)?;
        content.extend_from_slice(&(backend.encode_thunk)(address, destination)?);
        thunks.insert(key.clone(), address);
    }
    let mut redirects: HashMap<u64, Redirect<'_>> = HashMap::new();
    let direct_slots = encoded
        .iter()
        .filter(|(_, entry)| entry.record.key == 0)
        .map(|(slot, entry)| (slot, &entry.key));
    for (slot, key) in selected
        .iter()
        .map(|(slot, entry)| (slot, &entry.key))
        .chain(direct_slots)
    {
        let destination = destination_of(key)?;
        if base + slot != destination {
            redirects.insert(base + slot, Redirect { destination, key });
        }
    }
    let mut patches = if redirects.is_empty() {
        Vec::new()
    } else {
        scan_import_references(backend, &pe, &image, &redirects)?
    };
    if discovery_ran {
        for patch in &discovered {
            let relocated = retarget_wrapper_patch(patch, &destinations, arch)?
                .ok_or_else(|| error("wrapper iat target exceeds relative address range"))?;
            patches.push(relocated);
        }
    } else {
        let records: Vec<WrapperRecord> = encoded
            .iter()
            .map(|(_, entry)| WrapperRecord {
                module: entry.record.module.clone(),
                symbol: entry.record.symbol.clone(),
                slot_rva: entry.record.slot_rva,
                emu_address: entry.record.emu_address,
            })
            .collect();
        patches.extend(resolve_import_wrappers(
            &pe,
            &image,
            &records,
            Some(&destinations),
            restored_ranges,
            None,
        )?);
    }
    patches.sort_by_key(|patch| patch.instruction_va);
    let mut end = 0u64;
    for patch in &patches {
        if patch.instruction_va < end {
            return Err(error("overlapping candidate import instructions"));
        }
        end = patch.instruction_va + patch.instruction_size as u64;
    }
    let mut output = pe.take_data();
    apply_patches(&mut output, &patches)?;
    let instruction_patches: HashSet<usize> = patches
        .iter()
        .flat_map(|patch| patch.patch_file_offset..patch.patch_file_offset + patch.new_bytes.len())
        .collect();
    let mut occupied = HashSet::new();
    let mut write_slot = |slot: u64, key: &ImportKey, delta: i32, old_value: u64| -> Result<SlotPatch> {
        let offset = pe.file_offset(slot, arch.ptr)?;
        let covered = offset..offset + arch.ptr_len();
        if covered
            .clone()
            .any(|byte| occupied.contains(&byte) || instruction_patches.contains(&byte))
        {
            return Err(error("overlapping import slot patches"));
        }
        occupied.extend(covered);
        let thunk = *thunks
            .get(key)
            .ok_or_else(|| error("import thunk is missing"))?;
        let iat_va = destination_of(key)?;
        let value = arch.sub_key(thunk, delta);
        arch.write_ptr(&mut output, offset, value)?;
        return Ok(SlotPatch {
            slot_rva: slot,
            file_offset: offset,
            old_value,
            new_value: value,
            key: delta,
            thunk_va: thunk,
            iat_va,
        });
    };
    let mut encoded_patches: Vec<SlotPatch> = Vec::new();
    for (slot, entry) in encoded.iter() {
        let record = entry.record;
        encoded_patches.push(write_slot(slot, &entry.key, record.key, record.encoded_value)?);
    }
    let mut plain_patches: Vec<SlotPatch> = Vec::new();
    for (slot, entry) in selected.iter() {
        plain_patches.push(write_slot(
            slot,
            &entry.key,
            0,
            entry.record.required_emu_address()?,
        )?);
    }
    extend_import_storage(
        &mut output,
        &pe,
        &storage,
        &content,
        IMPORT_STORAGE_CHARACTERISTICS
            | if thunks.is_empty() {
                0
            } else {
                IMAGE_SCN_MEM_EXECUTE.0
            },
    )?;
    set_directory(
        &mut output,
        IMAGE_DIRECTORY_ENTRY_IMPORT,
        section_rva,
        descriptor_size,
    )?;
    set_directory(&mut output, IMAGE_DIRECTORY_ENTRY_IAT, 0, 0)?;
    let mut rebuilt = Pe::parse(output)?;
    let expected: HashMap<u64, &ImportKey> = new_slots
        .iter()
        .map(|(key, slot)| (slot - base, key))
        .collect();
    let verified_slots = import_slots(&rebuilt)?;
    let mismatched = verified_slots.len() != expected.len()
        || expected
            .iter()
            .any(|(slot, key)| verified_slots.get(*slot) != Some(*key));
    if mismatched {
        let missing = new_slots
            .iter()
            .filter(|(key, slot)| verified_slots.get(slot - base) != Some(key))
            .count();
        let unexpected = verified_slots
            .iter()
            .filter(|(slot, key)| expected.get(slot) != Some(key))
            .count();
        return Err(error(format!(
            "rebuilt import mismatch with {} missing or changed and {} unexpected",
            missing, unexpected
        )));
    }
    headers_mut(rebuilt.data_mut())?.clear_checksum();
    let exceptions = match repair_exception_tables(&mut rebuilt) {
        Ok(dropped) => Exceptions::Repaired { dropped },
        Err(_) => {
            set_directory(rebuilt.data_mut(), IMAGE_DIRECTORY_ENTRY_EXCEPTION, 0, 0)?;
            rebuilt.directories[IMAGE_DIRECTORY_ENTRY_EXCEPTION] = DataDirectory {
                virtual_address: 0,
                size: 0,
            };
            Exceptions::Cleared
        }
    };
    for patch in &patches {
        let offset = patch.patch_file_offset;
        if rebuilt.data.get(offset..offset + patch.new_bytes.len())
            != Some(patch.new_bytes.as_slice())
        {
            return Err(error("patch verification failed"));
        }
    }
    for patch in encoded_patches.iter().chain(&plain_patches) {
        let value = arch.read_ptr(&rebuilt.data, patch.file_offset)?;
        let offset = rebuilt.file_offset(patch.thunk_va - base, 6)?;
        let decoded = arch.add_key(value, patch.key);
        if decoded != patch.thunk_va
            || rebuilt.data.get(offset..offset + 2) != Some(&[0xFF, 0x25][..])
        {
            return Err(error("import slot thunk verification failed"));
        }
        if (backend.thunk_target)(&rebuilt.data, offset, patch.thunk_va)? != patch.iat_va {
            return Err(error("import slot thunk iat target mismatch"));
        }
    }
    let reconstruction = Reconstruction {
        exceptions,
        import_count: expected.len(),
        patches,
        plain_slot_patches: plain_patches,
        encoded_slot_patches: encoded_patches,
        wrapper_imports,
    };
    return Ok((rebuilt, reconstruction));
}

fn scan_import_references(
    backend: &Backend,
    pe: &Pe,
    image: &[u8],
    redirects: &HashMap<u64, Redirect<'_>>,
) -> Result<Vec<Patch>> {
    let bits = backend.arch.bits;
    let image_base = pe.optional_header.image_base;
    let mut patches: Vec<Patch> = Vec::new();
    let mut positions: HashMap<usize, usize> = HashMap::new();
    for section in pe.sections.iter().filter(|section| section.is_executable()) {
        let start_rva = u64::from(section.virtual_address);
        let data = clamped_slice(image, start_rva, u64::from(section.virtual_size));
        let mut boundaries = None;
        let mut boundary: Option<(u64, usize)> = None;
        let mut offset = 0usize;
        while offset + backend.minimum_instruction_length <= data.len() {
            if !(backend.is_candidate)(data, offset) {
                offset += 1;
                continue;
            }
            let instruction_rva = start_rva + offset as u64;
            let window = &data[offset..data.len().min(offset + MAX_INSTRUCTION_LENGTH)];
            let mut decoder = Decoder::with_ip(
                bits,
                window,
                image_base + instruction_rva,
                DecoderOptions::NONE,
            );
            let instruction = decoder.decode();
            let pointer_load = instruction.mnemonic() == Mnemonic::Mov
                && instruction.op_count() == 2
                && instruction.op0_kind() == OpKind::Register
                && operand_size(&instruction, 0) == backend.arch.ptr_len()
                && instruction.op1_kind() == OpKind::Memory
                && operand_size(&instruction, 1) == backend.arch.ptr_len();
            let mnemonic = match instruction.mnemonic() {
                _ if instruction.is_invalid() => None,
                Mnemonic::Mov if !pointer_load => None,
                mnemonic @ (Mnemonic::Call | Mnemonic::Jmp | Mnemonic::Push | Mnemonic::Mov) => {
                    Some(mnemonic)
                }
                _ => None,
            };
            let matched: Vec<u64> = (0..instruction.op_count())
                .filter(|&index| instruction.op_kind(index) == OpKind::Memory)
                .filter_map(|_| (backend.memory_target)(&instruction))
                .filter(|target| redirects.contains_key(target))
                .collect();
            let Some(mnemonic) = mnemonic.filter(|_| !matched.is_empty()) else {
                offset += 1;
                continue;
            };
            if pointer_load {
                if boundaries.is_none() {
                    boundaries = Some(decode_skipdata(bits, data, image_base + start_rva)?);
                }
                if let Some(iterator) = boundaries.as_mut() {
                    while boundary
                        .is_none_or(|(address, length)| address + length as u64 <= instruction.ip())
                    {
                        boundary = iterator
                            .next()
                            .map(|(address, length, _)| (address, length));
                        if boundary.is_none() {
                            break;
                        }
                    }
                }
                if boundary.map(|(address, _)| address) != Some(instruction.ip()) {
                    offset += 1;
                    continue;
                }
            }
            let constants = decoder.get_constant_offsets(&instruction);
            if matched.len() != 1 || constants.displacement_size() != 4 {
                return Err(error(format!(
                    "ambiguous import reference at 0x{:X}",
                    instruction.ip()
                )));
            }
            let redirect = &redirects[&matched[0]];
            let patch_rva = instruction_rva + constants.displacement_offset() as u64;
            let patch_file_offset = pe.file_offset(patch_rva, 4)?;
            let patch = Patch {
                instruction_va: instruction.ip(),
                instruction_size: instruction.len(),
                mnemonic,
                patch_file_offset,
                old_bytes: clamped_slice(image, patch_rva, 4).to_vec(),
                new_bytes: (backend.encode_reference)(&instruction, redirect.destination)?
                    .to_vec(),
                kind: PatchKind::Reference,
                module: redirect.key.0.clone(),
                symbol: redirect.key.1.clone(),
                loaded_register: None,
            };
            match positions.get(&patch_file_offset) {
                Some(&index) if patches[index] != patch => {
                    return Err(error(format!(
                        "clashing import patches at file offset 0x{:X}",
                        patch_file_offset
                    )));
                }
                Some(_) => {}
                None => {
                    positions.insert(patch_file_offset, patches.len());
                    patches.push(patch);
                }
            }
            offset += instruction.len();
        }
    }
    return Ok(patches);
}
