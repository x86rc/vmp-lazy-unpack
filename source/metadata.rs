use std::rc::Rc;

use object::pe::{
    ImageExportDirectory, IMAGE_DIRECTORY_ENTRY_EXPORT, IMAGE_SCN_CNT_INITIALIZED_DATA,
    IMAGE_SCN_MEM_READ,
};
use object::{pod, LittleEndian as LE, U16, U32};

use crate::catalog::WindowsVersion;
use crate::error::{error, Result};
use crate::imports::Patch;
use crate::pe::{headers_mut, word, Pe};
use crate::tracer::traps::guest_cpuid;
use crate::tracer::Engine;

const SECTION_NAME: [u8; 8] = *b".devirt\0";
const WINVER_EXPORT: &[u8] = b"meta_winver";
const CPUID_EXPORT: &[u8] = b"meta_cpuid";
const CHECKSUM_BYTES_EXPORT: &[u8] = b"meta_checksum_bytes";
const CPUID_RANGES: [u32; 3] = [0, 0x4000_0000, 0x8000_0000];

fn put(data: &mut Vec<u8>, values: &[u32]) {
    for value in values {
        data.extend_from_slice(&value.to_le_bytes());
    }
}

fn winver_data(version: &WindowsVersion) -> Vec<u8> {
    let mut data = Vec::new();
    put(
        &mut data,
        &[
            version.major,
            version.minor,
            version.build,
            version.platform_id,
            version.service_pack_major,
            version.service_pack_minor,
            version.product_type,
            version.suite_mask,
        ],
    );
    data
}

fn cpuid_data(uc: &Engine) -> Vec<u8> {
    let mut data = vec![0; 4];
    let mut count = 0u32;
    for first in CPUID_RANGES {
        let last = guest_cpuid(uc, first, 0)[0].max(first);
        for leaf in first..=last {
            let base = guest_cpuid(uc, leaf, 0);
            let subleaves = (1..)
                .map(|subleaf| (subleaf, guest_cpuid(uc, leaf, subleaf)))
                .take_while(|(_, values)| *values != base && *values != [0; 4]);
            for (subleaf, values) in std::iter::once((0, base)).chain(subleaves) {
                put(&mut data, &[leaf, subleaf]);
                put(&mut data, &values);
                count += 1;
            }
        }
    }
    data[..4].copy_from_slice(&count.to_le_bytes());
    data
}

fn checksum_bytes(pe: &Pe, patches: &[Patch]) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    put(&mut data, &[word(patches.len())?]);
    for patch in patches {
        let instruction = patch.instruction_va - pe.optional_header.image_base;
        let offset = pe.file_offset(instruction, patch.instruction_size as u64)?;
        let rva = instruction + (patch.patch_file_offset - offset) as u64;
        put(&mut data, &[word(rva)?, word(patch.old_bytes.len())?]);
        data.extend_from_slice(&patch.old_bytes);
    }
    Ok(data)
}

fn export_table(
    pe: &Pe,
    start: u64,
    module: &[u8],
    added: &[(&[u8], u64)],
) -> Result<(Vec<u8>, u64)> {
    let table = pe.export_table()?;
    let (module, base, mut functions) = match &table {
        Some(table) => {
            let directory = table.directory();
            let functions = table.addresses().iter().map(|rva| rva.get(LE)).collect();
            (
                table.name_from_pointer(directory.name.get(LE))?,
                directory.base.get(LE),
                functions,
            )
        }
        None => (module, 1, Vec::new()),
    };
    let named = table.as_ref().map_or(0, |table| table.name_iter().count());
    let function_count = (functions.len() + added.len()) as u64;
    let name_count = (named + added.len()) as u64;
    let functions_rva = start + size_of::<ImageExportDirectory>() as u64;
    let names_rva = functions_rva + 4 * function_count;
    let ordinals_rva = names_rva + 4 * name_count;
    let strings_rva = ordinals_rva + 2 * name_count;

    let mut strings = module.to_vec();
    strings.push(0);
    let mut names = Vec::with_capacity(name_count as usize);
    if let Some(table) = &table {
        for function in &mut functions {
            if let Some(target) = table.forward_string(*function)? {
                *function = word(strings_rva + strings.len() as u64)?;
                strings.extend_from_slice(target);
                strings.push(0);
            }
        }
        for (pointer, index) in table.name_iter() {
            names.push((table.name_from_pointer(pointer)?, usize::from(index.0)));
        }
    }
    for (position, (name, _)) in added.iter().enumerate() {
        names.push((*name, functions.len() + position));
    }
    names.sort_unstable();

    let mut name_rvas = Vec::with_capacity(names.len());
    let mut ordinals = Vec::with_capacity(names.len());
    for (name, index) in names {
        name_rvas.push(word(strings_rva + strings.len() as u64)?);
        ordinals.push(u16::try_from(index).map_err(|_| error("int too big to convert"))?);
        strings.extend_from_slice(name);
        strings.push(0);
    }
    let size = strings_rva - start + strings.len() as u64;
    let data_rva = start + size.next_multiple_of(4);
    for (_, offset) in added {
        functions.push(word(data_rva + offset)?);
    }

    let directory = ImageExportDirectory {
        characteristics: U32::new(LE, 0),
        time_date_stamp: U32::new(LE, 0),
        major_version: U16::new(LE, 0),
        minor_version: U16::new(LE, 0),
        name: U32::new(LE, word(strings_rva)?),
        base: U32::new(LE, base),
        number_of_functions: U32::new(LE, word(function_count)?),
        number_of_names: U32::new(LE, word(name_count)?),
        address_of_functions: U32::new(LE, word(functions_rva)?),
        address_of_names: U32::new(LE, word(names_rva)?),
        address_of_name_ordinals: U32::new(LE, word(ordinals_rva)?),
    };
    let mut content = pod::bytes_of(&directory).to_vec();
    put(&mut content, &functions);
    put(&mut content, &name_rvas);
    for ordinal in ordinals {
        content.extend_from_slice(&ordinal.to_le_bytes());
    }
    content.extend_from_slice(&strings);
    content.resize((data_rva - start) as usize, 0);
    Ok((content, size))
}

pub fn append(uc: &Engine, rebuilt: &Pe, patches: &[Patch], module: &str) -> Result<Pe> {
    let mut data = Vec::new();
    let mut added = Vec::new();
    for (name, part) in [
        (WINVER_EXPORT, winver_data(&uc.data().catalog.windows)),
        (CPUID_EXPORT, cpuid_data(uc)),
        (CHECKSUM_BYTES_EXPORT, checksum_bytes(rebuilt, patches)?),
    ] {
        data.resize(data.len().next_multiple_of(4), 0);
        added.push((name, data.len() as u64));
        data.extend_from_slice(&part);
    }
    let start = rebuilt.next_section_rva()?;
    let (mut content, size) = export_table(rebuilt, start, module.as_bytes(), &added)?;
    content.extend_from_slice(&data);

    let mut pe = Pe::load(Rc::clone(&rebuilt.data))?.append_section(
        SECTION_NAME,
        &content,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
    )?;
    let directory = &mut headers_mut(pe.data_mut())?.directories[IMAGE_DIRECTORY_ENTRY_EXPORT];
    directory.virtual_address.set(LE, word(start)?);
    directory.size.set(LE, word(size)?);
    Pe::parse(pe.take_data())
}
