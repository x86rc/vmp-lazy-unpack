use std::collections::BTreeMap;

use object::pe::{SectionFlags, IMAGE_SUBSYSTEM_WINDOWS_CUI};
use object::LittleEndian as LE;
use x86rc_emu::{Engine, Permission, Register};

use crate::arch::Arch;
use crate::catalog::WindowsVersion;
use crate::error::{error, Result};
use crate::guest::{unicode_string_header, utf16_bytes, write_ptr, write_u32, write_uint};
use crate::pe::{with_optional, OptionalHeaderMut};
use crate::report::ModuleImage;
use crate::windows::constants::{PROCESS_ID, THREAD_ID};
use crate::windows::{
    entry_point, map_bytes, map_emu_windows_modules, map_file_view, round_up, synthetic_headers,
    system32_path, Environment, ModuleFormat, SetupInput, HOST_PATH, KUSER_SHARED_DATA_BASE,
    PAGE_SIZE,
};

const HOST_SIZE: u64 = 0x2000;
const FLAGS_RESERVED: u64 = 0x202;
const LOADER_ENTRY_OFFSET: u64 = 0x100;
const LOADER_ENTRY_STRIDE: u64 = 0x100;
const LOADER_STRINGS: u64 = 0x8000;
const LOADER_FLAG_INITIALIZED: u64 = 1;
const LOADER_LISTS_OFFSET: u64 = 8;
const LOADER_BASE: u64 = 6;
const LOADER_ENTRY_POINT: u64 = 7;
const LOADER_SIZE: u64 = 8;
const LOADER_FULL_NAME: u64 = 9;
const LOADER_BASE_NAME: u64 = 11;
const STACK_RESERVE: u64 = 0x1008;
const TEB_STACK_BASE: u64 = 1;
const TEB_STACK_LIMIT: u64 = 2;
const TEB_SELF: u64 = 6;
const TEB_PROCESS_ID: u64 = 8;
const TEB_THREAD_ID: u64 = 9;
const TEB_PEB: u64 = 12;
const PEB_IMAGE_BASE: u64 = 2;
const PEB_LOADER: u64 = 3;
const PEB_HEAP: u64 = 6;

pub struct ProcessLayout {
    pub loader_length: u64,
    pub peb_version: u64,
}

fn slot(arch: &Arch, base: u64, index: u64) -> u64 {
    return base + index * arch.ptr;
}

fn put_ptr<D>(uc: &mut Engine<D>, arch: &Arch, address: u64, value: u64) -> Result<()> {
    if value & !arch.mask != 0 {
        return Err(error("int too big to convert"));
    }
    return Ok(write_ptr(uc, arch, address, value)?);
}

fn map_process_host<D>(uc: &mut Engine<D>, arch: &Arch) -> Result<ModuleImage> {
    let mut host = vec![0u8; HOST_SIZE as usize];
    let mut headers =
        synthetic_headers(&mut host, arch, 1, 0x22, (arch.host_image_base, HOST_SIZE))?;
    with_optional!(&mut headers.optional, |optional| {
        optional.address_of_entry_point.set(LE, 0x1000);
        optional.base_of_code.set(LE, 0x1000);
        optional.size_of_code.set(LE, 0x200);
        optional.section_alignment.set(LE, 0x1000);
        optional.file_alignment.set(LE, 0x200);
        optional.size_of_headers.set(LE, 0x200);
        optional.subsystem.set(LE, IMAGE_SUBSYSTEM_WINDOWS_CUI);
    });
    if let OptionalHeaderMut::Bit32(optional) = &mut headers.optional {
        optional.base_of_data.set(LE, 0x1000);
    }
    let text = &mut headers.sections[0];
    text.name = *b".text\0\0\0";
    text.virtual_size.set(LE, 1);
    text.virtual_address.set(LE, 0x1000);
    text.size_of_raw_data.set(LE, 0x200);
    text.pointer_to_raw_data.set(LE, 0x200);
    text.characteristics.set(LE, SectionFlags(0x6000_0020));
    host[0x1000] = 0xCC;
    map_bytes(uc, arch.host_image_base, &host)?;
    return Ok(ModuleImage {
        name: "host.exe".to_string(),
        base: arch.host_image_base,
        size: host.len() as u32,
        entry: arch.return_sentinel,
        path: HOST_PATH.to_string(),
    });
}

fn map_peb_loader_data<D>(
    uc: &mut Engine<D>,
    arch: &Arch,
    length: u64,
    module_bases: &BTreeMap<String, u64>,
    process_image: &ModuleImage,
) -> Result<()> {
    uc.mem_map(arch.peb_ldr_base, arch.peb_ldr_size, Permission::ALL)?;
    write_u32(uc, arch.peb_ldr_base, length)?;
    write_u32(uc, arch.peb_ldr_base + 4, LOADER_FLAG_INITIALIZED)?;

    let mut ordered: Vec<(&String, &u64)> = module_bases.iter().collect();
    ordered.sort_by_key(|&(_, base)| *base);
    let modules: Vec<ModuleImage> = std::iter::once(process_image.clone())
        .chain(ordered.into_iter().map(|(name, &base)| ModuleImage {
            name: name.clone(),
            base,
            size: arch.emu_module_size as u32,
            entry: 0,
            path: system32_path(name),
        }))
        .collect();

    let entries: Vec<u64> = (0..modules.len() as u64)
        .map(|index| arch.peb_ldr_base + LOADER_ENTRY_OFFSET + index * LOADER_ENTRY_STRIDE)
        .collect();
    for list in 0..3 {
        let link_offset = slot(arch, 0, 2 * list);
        let head = arch.peb_ldr_base + LOADER_LISTS_OFFSET + arch.ptr + link_offset;
        let mut nodes = vec![head];
        nodes.extend(entries.iter().map(|entry| entry + link_offset));
        for (index, &node) in nodes.iter().enumerate() {
            write_ptr(uc, arch, node, nodes[(index + 1) % nodes.len()])?;
            let previous = nodes[(index + nodes.len() - 1) % nodes.len()];
            write_ptr(uc, arch, node + arch.ptr, previous)?;
        }
    }

    let mut string_cursor = arch.peb_ldr_base + LOADER_STRINGS;
    for (&entry, module) in entries.iter().zip(&modules) {
        put_ptr(uc, arch, slot(arch, entry, LOADER_BASE), module.base)?;
        put_ptr(
            uc,
            arch,
            slot(arch, entry, LOADER_ENTRY_POINT),
            module.entry,
        )?;
        write_u32(uc, slot(arch, entry, LOADER_SIZE), u64::from(module.size))?;
        let strings = [
            (LOADER_FULL_NAME, &module.path),
            (LOADER_BASE_NAME, &module.name),
        ];
        for (descriptor_slot, text) in strings {
            let mut encoded = utf16_bytes(text);
            let length = encoded.len() as u64;
            encoded.extend_from_slice(&[0, 0]);
            let address = string_cursor;
            string_cursor += round_up(length + 2, arch.ptr);
            if string_cursor > arch.peb_ldr_base + arch.peb_ldr_size {
                return Err(error("loader strings exceed mapped memory"));
            }
            uc.mem_write(address, &encoded)?;
            let descriptor = slot(arch, entry, descriptor_slot);
            uc.mem_write(descriptor, &unicode_string_header(arch, length, address))?;
        }
    }
    return Ok(());
}

fn map_synthetic_process_state<D>(
    uc: &mut Engine<D>,
    arch: &Arch,
    layout: &ProcessLayout,
    module_bases: &BTreeMap<String, u64>,
    process_image: Option<ModuleImage>,
    version: &WindowsVersion,
    wow64: bool,
    prepare: impl FnOnce(&mut Engine<D>, u64) -> Result<()>,
) -> Result<(ModuleImage, u64)> {
    let (teb, peb) = (arch.teb_base, arch.peb_base);
    let build = u64::from(version.build);
    let (major, minor) = (u64::from(version.major), u64::from(version.minor));
    uc.mem_map(arch.stack_base, arch.stack_size, Permission::ALL)?;
    uc.mem_map(KUSER_SHARED_DATA_BASE, PAGE_SIZE, Permission::ALL)?;
    let hosted = process_image.is_none();
    let process_image = match process_image {
        Some(image) => image,
        None => map_process_host(uc, arch)?,
    };
    let host = process_image.base..process_image.base + u64::from(process_image.size);
    if !(hosted && host.contains(&arch.return_sentinel)) {
        uc.mem_map(arch.return_sentinel, PAGE_SIZE, Permission::ALL)?;
        uc.mem_write(arch.return_sentinel, &[0xCC])?;
    }
    uc.mem_map(arch.emu_heap_base, arch.emu_heap_size, Permission::ALL)?;
    uc.mem_map(teb, PAGE_SIZE, Permission::ALL)?;
    uc.mem_map(peb, PAGE_SIZE, Permission::ALL)?;
    let stack_pointer = arch.stack_base + arch.stack_size - STACK_RESERVE;
    prepare(uc, stack_pointer)?;

    let os = peb + layout.peb_version;
    let kuser = KUSER_SHARED_DATA_BASE;
    let native_arch = if arch.bits == 64 || wow64 { 9 } else { 0 };
    let fields = [
        (kuser + 0x260, build, 4),
        (kuser + 0x264, u64::from(version.product_type), 4),
        (kuser + 0x268, 1, 1),
        (kuser + 0x26A, native_arch, 2),
        (kuser + 0x26C, major, 4),
        (kuser + 0x270, minor, 4),
        (os, major, 4),
        (os + 4, minor, 4),
        (os + 8, build, 2),
        (os + 12, u64::from(version.platform_id), 4),
    ];
    for (address, value, size) in fields {
        write_uint(uc, address, value, size)?;
    }
    let pointers = [
        (
            slot(arch, teb, TEB_STACK_BASE),
            arch.stack_base + arch.stack_size,
        ),
        (slot(arch, teb, TEB_STACK_LIMIT), arch.stack_base),
        (slot(arch, teb, TEB_SELF), teb),
        (slot(arch, teb, TEB_PROCESS_ID), PROCESS_ID),
        (slot(arch, teb, TEB_THREAD_ID), THREAD_ID),
        (slot(arch, teb, TEB_PEB), peb),
        (slot(arch, peb, PEB_IMAGE_BASE), process_image.base),
        (slot(arch, peb, PEB_LOADER), arch.peb_ldr_base),
        (slot(arch, peb, PEB_HEAP), arch.emu_heap_base),
        (stack_pointer, arch.return_sentinel),
    ];
    for (address, value) in pointers {
        put_ptr(uc, arch, address, value)?;
    }
    map_peb_loader_data(uc, arch, layout.loader_length, module_bases, &process_image)?;
    return Ok((process_image, stack_pointer));
}

pub fn setup_process<D>(
    uc: &mut Engine<D>,
    input: &SetupInput,
    format: &dyn ModuleFormat,
    layout: &ProcessLayout,
    wow64: bool,
    prepare: impl FnOnce(&mut Engine<D>, u64) -> Result<()>,
    call_entry: impl FnOnce(&mut Engine<D>, u64, u64) -> Result<()>,
) -> Result<Environment> {
    let arch = format.arch();
    let image = input.pe.mapped_image();
    let image_start = input.pe.optional_header.image_base;
    let image_end = image_start + image.len() as u64;
    map_bytes(uc, image_start, &image)?;
    map_file_view(uc, input.catalog, arch, image_start, image_end)?;
    let modules = map_emu_windows_modules(uc, input.catalog, format, input.import_slots)?;
    let is_dll = input.pe.is_dll();
    let entry = entry_point(input.pe);
    let sample = (!is_dll).then(|| ModuleImage {
        name: input.name.to_string(),
        base: image_start,
        size: input.pe.optional_header.size_of_image,
        entry,
        path: input.path.to_string(),
    });
    let (process_image, stack_pointer) = map_synthetic_process_state(
        uc,
        arch,
        layout,
        &modules.module_bases,
        sample,
        &input.catalog.windows,
        wow64,
        prepare,
    )?;
    for (_, register) in arch.gpr {
        uc.reg_write(*register, 0)?;
    }
    uc.reg_write(arch.sp, stack_pointer)?;
    uc.reg_write(Register::Eflags, FLAGS_RESERVED)?;
    uc.reg_write(arch.ip, entry)?;
    if is_dll {
        call_entry(uc, stack_pointer, image_start)?;
    }
    return Ok(Environment {
        image_start,
        image_end,
        entry,
        is_dll,
        wow64,
        modules,
        process_image,
    });
}
