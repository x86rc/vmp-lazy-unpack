pub mod dump;
pub mod unwind;

use std::collections::HashSet;
use std::rc::Rc;

use object::pe::{
    ImageDataDirectory, ImageDosHeader, ImageFileHeader, ImageImportDescriptor, ImageNtHeaders32,
    ImageNtHeaders64, ImageOptionalHeader32, ImageOptionalHeader64, ImageSectionHeader,
    ImageTlsDirectory32, SectionFlags, IMAGE_DIRECTORY_ENTRY_IMPORT, IMAGE_DIRECTORY_ENTRY_TLS,
    IMAGE_FILE_DLL, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386,
    IMAGE_NT_OPTIONAL_HDR32_MAGIC, IMAGE_NT_OPTIONAL_HDR64_MAGIC, IMAGE_NUMBEROF_DIRECTORY_ENTRIES,
    IMAGE_SCN_MEM_EXECUTE,
};
use object::read::pe::{
    optional_header_magic, DataDirectories, ExportTable, ImageNtHeaders, ImageOptionalHeader,
    Import as Thunk, SectionTable,
};
use object::{pod, LittleEndian as LE, Pod};

use crate::arch::{for_machine, Arch};
use crate::binary::{ascii_lossy, clamped_slice};
use crate::error::{error, Result};
use crate::imports::Symbol;
use crate::windows::{round_up, PAGE_SIZE};

pub const IMPORT_DESCRIPTOR_SIZE: u64 = size_of::<ImageImportDescriptor>() as u64;

#[derive(Clone, Copy, Debug)]
pub struct OptionalHeader {
    pub magic: u16,
    pub image_base: u64,
    pub address_of_entry_point: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub size_of_initialized_data: u32,
    pub section_alignment: u32,
    pub file_alignment: u32,
}

impl OptionalHeader {
    pub fn alignments(&self) -> Result<(u64, u64)> {
        let file = u64::from(self.file_alignment);
        let section = u64::from(self.section_alignment);
        align_up(0, file)?;
        align_up(0, section)?;
        return Ok((file, section));
    }
}

#[derive(Clone, Copy, Debug)]
pub struct DataDirectory {
    pub virtual_address: u32,
    pub size: u32,
}

#[derive(Clone, Debug)]
pub struct Section {
    pub index: usize,
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub characteristics: u32,
}

impl Section {
    fn new(index: usize, header: &ImageSectionHeader) -> Section {
        return Section {
            index,
            name: header.name,
            virtual_size: header.virtual_size.get(LE),
            virtual_address: header.virtual_address.get(LE),
            size_of_raw_data: header.size_of_raw_data.get(LE),
            pointer_to_raw_data: header.pointer_to_raw_data.get(LE),
            characteristics: header.characteristics.get(LE).0,
        };
    }

    pub fn name_trimmed(&self) -> &[u8] {
        let end = self
            .name
            .iter()
            .rposition(|byte| *byte != 0)
            .map_or(0, |last| last + 1);
        return &self.name[..end];
    }

    pub fn name_text(&self) -> String {
        return ascii_lossy(self.name_trimmed());
    }

    pub fn mapped_size(&self) -> u32 {
        return self.virtual_size.max(self.size_of_raw_data);
    }

    pub fn end_rva(&self) -> u64 {
        return u64::from(self.virtual_address) + u64::from(self.mapped_size());
    }

    pub fn is_executable(&self) -> bool {
        return self.characteristics & IMAGE_SCN_MEM_EXECUTE.0 != 0;
    }
}

#[derive(Clone, Debug)]
pub struct Import {
    pub symbol: Symbol,
    pub rva: u64,
    pub address: u64,
}

#[derive(Clone, Debug)]
pub struct ImportDescriptor {
    pub rva: u64,
    pub dll: String,
    pub original_first_thunk: u32,
    pub name: u32,
    pub first_thunk: u32,
    pub imports: Vec<Import>,
}

#[derive(Clone, Debug)]
pub struct Export {
    pub ordinal: u64,
    pub address: u32,
    pub name: Option<String>,
    pub forwarded: bool,
}

pub struct Pe {
    pub data: Rc<Vec<u8>>,
    pub machine: u16,
    pub characteristics: u16,
    pub optional_header: OptionalHeader,
    pub directories: Vec<DataDirectory>,
    pub sections: Vec<Section>,
}

pub enum OptionalHeaderMut<'a> {
    Bit32(&'a mut ImageOptionalHeader32),
    Bit64(&'a mut ImageOptionalHeader64),
}

pub struct HeadersMut<'a> {
    pub file: &'a mut ImageFileHeader,
    pub optional: OptionalHeaderMut<'a>,
    pub directories: &'a mut [ImageDataDirectory],
    pub sections: &'a mut [ImageSectionHeader],
}

macro_rules! with_optional {
    ($optional:expr, |$header:ident| $body:expr) => {
        match $optional {
            $crate::pe::OptionalHeaderMut::Bit32($header) => $body,
            $crate::pe::OptionalHeaderMut::Bit64($header) => $body,
        }
    };
}
pub(crate) use with_optional;

impl HeadersMut<'_> {
    pub fn clear_checksum(&mut self) {
        with_optional!(&mut self.optional, |optional| optional.check_sum.set(LE, 0));
    }
}

pub fn align_up(value: u64, alignment: u64) -> Result<u64> {
    if alignment == 0 || alignment & (alignment - 1) != 0 {
        return Err(error("alignment must be a positive power of two"));
    }
    return value
        .checked_add(alignment - 1)
        .map(|sum| sum & !(alignment - 1))
        .ok_or_else(|| error("alignment overflow"));
}

pub fn word(value: impl TryInto<u32>) -> Result<u32> {
    return value
        .try_into()
        .map_err(|_| error("int too big to convert"));
}

pub fn pod_mut<T: Pod>(data: &mut [u8], offset: usize) -> Result<&mut T> {
    let bytes = data
        .get_mut(offset..)
        .ok_or_else(|| error("structure exceeds buffer bounds"))?;
    let (value, _) =
        pod::from_bytes_mut::<T>(bytes).map_err(|_| error("structure exceeds buffer bounds"))?;
    return Ok(value);
}

pub fn headers_mut(data: &mut [u8]) -> Result<HeadersMut<'_>> {
    let truncated = || error("invalid or truncated headers");
    let (dos, _) = pod::from_bytes::<ImageDosHeader>(data).map_err(|_| truncated())?;
    let nt_offset = dos.nt_headers_offset() as usize + 4;
    let rest = data.get_mut(nt_offset..).ok_or_else(truncated)?;
    let (file, rest) = pod::from_bytes_mut::<ImageFileHeader>(rest).map_err(|_| truncated())?;
    let optional_size = usize::from(file.size_of_optional_header.get(LE));
    let section_count = usize::from(file.number_of_sections.get(LE));
    let machine = file.machine.get(LE);
    let (optional, rest) = rest
        .split_at_mut_checked(optional_size)
        .ok_or_else(truncated)?;
    let (optional, directories) = match machine {
        IMAGE_FILE_MACHINE_I386 => {
            let (header, rest) =
                pod::from_bytes_mut::<ImageOptionalHeader32>(optional).map_err(|_| truncated())?;
            (OptionalHeaderMut::Bit32(header), rest)
        }
        IMAGE_FILE_MACHINE_AMD64 => {
            let (header, rest) =
                pod::from_bytes_mut::<ImageOptionalHeader64>(optional).map_err(|_| truncated())?;
            (OptionalHeaderMut::Bit64(header), rest)
        }
        _ => return Err(error(format!("unsupported machine 0x{:X}", machine.0))),
    };
    let directory_count = directories.len() / size_of::<ImageDataDirectory>();
    let (directories, _) =
        pod::slice_from_bytes_mut::<ImageDataDirectory>(directories, directory_count)
            .map_err(|_| truncated())?;
    let (sections, _) = pod::slice_from_bytes_mut::<ImageSectionHeader>(rest, section_count)
        .map_err(|_| truncated())?;
    return Ok(HeadersMut {
        file,
        optional,
        directories,
        sections,
    });
}

fn tables<H: ImageNtHeaders>(data: &[u8]) -> Result<(&H, DataDirectories<'_>, SectionTable<'_>)> {
    let mut offset = u64::from(ImageDosHeader::parse(data)?.nt_headers_offset());
    let (nt, directories) = H::parse(data, &mut offset)?;
    let sections = nt.sections(data, offset)?;
    return Ok((nt, directories, sections));
}

impl Pe {
    pub fn load(data: impl Into<Rc<Vec<u8>>>) -> Result<Pe> {
        let data = data.into();
        return match optional_header_magic(data.as_slice())? {
            IMAGE_NT_OPTIONAL_HDR32_MAGIC => Pe::load_with::<ImageNtHeaders32>(data),
            IMAGE_NT_OPTIONAL_HDR64_MAGIC => Pe::load_with::<ImageNtHeaders64>(data),
            magic => Err(error(format!("unsupported optional header magic 0x{:X}", magic))),
        };
    }

    pub fn parse(data: impl Into<Rc<Vec<u8>>>) -> Result<Pe> {
        let pe = Pe::load(data)?;
        pe.validate()?;
        return Ok(pe);
    }

    fn load_with<H: ImageNtHeaders>(data: Rc<Vec<u8>>) -> Result<Pe> {
        let (nt, directories, sections) = tables::<H>(&data)?;
        let file = nt.file_header();
        let header = nt.optional_header();
        let optional_header = OptionalHeader {
            magic: header.magic(),
            image_base: header.image_base(),
            address_of_entry_point: header.address_of_entry_point(),
            size_of_image: header.size_of_image(),
            size_of_headers: header.size_of_headers(),
            size_of_initialized_data: header.size_of_initialized_data(),
            section_alignment: header.section_alignment(),
            file_alignment: header.file_alignment(),
        };
        let machine = file.machine.get(LE).0;
        let characteristics = file.characteristics.get(LE).0;
        let directories = directories
            .iter()
            .map(|directory| DataDirectory {
                virtual_address: directory.virtual_address.get(LE),
                size: directory.size.get(LE),
            })
            .collect();
        let sections = sections
            .iter()
            .enumerate()
            .map(|(index, header)| Section::new(index, header))
            .collect();
        return Ok(Pe {
            data,
            machine,
            characteristics,
            optional_header,
            directories,
            sections,
        });
    }

    fn validate(&self) -> Result<()> {
        if !for_machine(self.machine).is_ok_and(|arch| arch.magic == self.optional_header.magic) {
            return Err(error("only supports windows pe"));
        }
        let size = u64::from(self.optional_header.size_of_image);
        if size == 0 {
            return Err(error("invalid image size"));
        }
        let headers = u64::from(self.optional_header.size_of_headers);
        if headers == 0 || headers > (self.data.len() as u64).min(size) {
            return Err(error("invalid or truncated headers"));
        }
        if self.directories.len() < IMAGE_NUMBEROF_DIRECTORY_ENTRIES {
            return Err(error("full data directory table required"));
        }
        if self.sections.is_empty() {
            return Err(error("missing or truncated section table"));
        }
        let table_end = self.section_table_offset()?
            + (self.sections.len() * size_of::<ImageSectionHeader>()) as u64;
        if table_end > headers {
            return Err(error("section table exceeds header size"));
        }
        self.optional_header.alignments()?;
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for section in &self.sections {
            let start = u64::from(section.virtual_address);
            let end = section.end_rva();
            if start < headers || end > size {
                return Err(error("section outside image or overlapping headers"));
            }
            if ranges
                .iter()
                .any(|(left, right)| start < *right && *left < end)
            {
                return Err(error("overlapping sections not supported"));
            }
            ranges.push((start, end));
            let pointer = u64::from(section.pointer_to_raw_data);
            if section.size_of_raw_data != 0
                && (pointer < headers
                    || pointer + u64::from(section.size_of_raw_data) > self.data.len() as u64)
            {
                return Err(error("invalid or truncated section data"));
            }
        }
        return Ok(());
    }

    fn section_table_offset(&self) -> Result<u64> {
        let mut offset = u64::from(ImageDosHeader::parse(self.data.as_slice())?.nt_headers_offset());
        if self.is_64() {
            ImageNtHeaders64::parse(self.data.as_slice(), &mut offset)?;
        } else {
            ImageNtHeaders32::parse(self.data.as_slice(), &mut offset)?;
        }
        return Ok(offset);
    }

    pub fn is_64(&self) -> bool {
        return self.optional_header.magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    }

    pub fn is_dll(&self) -> bool {
        return self.characteristics & IMAGE_FILE_DLL.0 != 0;
    }

    pub fn directory(&self, index: usize) -> Result<DataDirectory> {
        return self
            .directories
            .get(index)
            .copied()
            .ok_or_else(|| error(format!("data directory {} is missing", index)));
    }

    pub fn section_by_rva(&self, rva: u64) -> Option<&Section> {
        return self.sections.iter().find(|section| {
            let start = u64::from(section.virtual_address);
            start <= rva && rva < section.end_rva()
        });
    }

    pub fn section_data(&self, section: &Section) -> &[u8] {
        return clamped_slice(
            &self.data,
            u64::from(section.pointer_to_raw_data),
            u64::from(section.size_of_raw_data),
        );
    }

    pub fn next_section_rva(&self) -> Result<u64> {
        let end = self.sections.iter().map(Section::end_rva).max();
        align_up(
            end.unwrap_or_default(),
            u64::from(self.optional_header.section_alignment),
        )
    }

    pub fn append_section(
        mut self,
        name: [u8; 8],
        content: &[u8],
        characteristics: SectionFlags,
    ) -> Result<Pe> {
        let (file_alignment, section_alignment) = self.optional_header.alignments()?;
        let header_offset = self.section_table_offset()? as usize
            + self.sections.len() * size_of::<ImageSectionHeader>();
        let header_end = header_offset + size_of::<ImageSectionHeader>();
        if header_end > self.optional_header.size_of_headers as usize {
            return Err(error("no room for another section header"));
        }
        let count =
            u16::try_from(self.sections.len() + 1).map_err(|_| error("int too big to convert"))?;
        let virtual_address = self.next_section_rva()?;
        let virtual_size = content.len() as u64;
        let pointer = align_up(self.data.len() as u64, file_alignment)?;
        let raw_size = align_up(virtual_size, file_alignment)?;
        let image_size = align_up(virtual_address + virtual_size, section_alignment)?;
        let initialized = u64::from(self.optional_header.size_of_initialized_data) + raw_size;

        let mut data = self.take_data();
        data.resize(pointer as usize, 0);
        data.extend_from_slice(content);
        data.resize((pointer + raw_size) as usize, 0);
        data[header_offset..header_end].fill(0);
        let header = pod_mut::<ImageSectionHeader>(&mut data, header_offset)?;
        header.name = name;
        header.virtual_size.set(LE, word(virtual_size)?);
        header.virtual_address.set(LE, word(virtual_address)?);
        header.size_of_raw_data.set(LE, word(raw_size)?);
        header.pointer_to_raw_data.set(LE, word(pointer)?);
        header.characteristics.set(LE, characteristics);
        let headers = headers_mut(&mut data)?;
        headers.file.number_of_sections.set(LE, count);
        with_optional!(headers.optional, |optional| {
            optional.size_of_image.set(LE, word(image_size)?);
            optional
                .size_of_initialized_data
                .set(LE, word(initialized)?);
        });
        Pe::parse(data)
    }

    pub fn file_offset(&self, rva: u64, size: u64) -> Result<usize> {
        for section in &self.sections {
            let Some(delta) = rva.checked_sub(u64::from(section.virtual_address)) else {
                continue;
            };
            if delta + size <= u64::from(section.size_of_raw_data) {
                return Ok(section.pointer_to_raw_data as usize + delta as usize);
            }
        }
        return Err(error(format!(
            "image offset 0x{:X} has no section data",
            rva
        )));
    }

    pub fn bytes_at(&self, rva: u64, size: usize) -> Result<&[u8]> {
        let offset = self.file_offset(rva, size as u64)?;
        return self
            .data
            .get(offset..offset + size)
            .ok_or_else(|| error(format!("image offset 0x{:X} is truncated", rva)));
    }

    pub fn read_ptr(&self, arch: &Arch, rva: u64) -> Result<u64> {
        let offset = self.file_offset(rva, arch.ptr)?;
        return arch.read_ptr(&self.data, offset);
    }

    pub fn image_size(&self) -> u64 {
        return round_up(u64::from(self.optional_header.size_of_image), PAGE_SIZE);
    }

    pub fn memory_image(&self) -> Result<Vec<u8>> {
        let size = self.optional_header.size_of_image as usize;
        if self.optional_header.size_of_headers as usize > self.data.len().min(size) {
            return Err(error("invalid or truncated headers"));
        }
        for section in &self.sections {
            let length = self.section_data(section).len();
            if length != 0 && section.virtual_address as usize + length > size {
                return Err(error("section outside image or overlapping headers"));
            }
        }
        return Ok(self.image_of(size));
    }

    pub fn mapped_image(&self) -> Vec<u8> {
        return self.image_of(self.image_size() as usize);
    }

    fn image_of(&self, size: usize) -> Vec<u8> {
        let mut image = vec![0u8; size];
        let headers = (self.optional_header.size_of_headers as usize)
            .min(self.data.len())
            .min(size);
        image[..headers].copy_from_slice(&self.data[..headers]);
        for section in &self.sections {
            let data = self.section_data(section);
            let Some(target) = image.get_mut(section.virtual_address as usize..) else {
                continue;
            };
            let length = data.len().min(target.len());
            target[..length].copy_from_slice(&data[..length]);
        }
        return image;
    }

    pub fn data_mut(&mut self) -> &mut Vec<u8> {
        return Rc::make_mut(&mut self.data);
    }

    pub fn take_data(&mut self) -> Vec<u8> {
        return Rc::unwrap_or_clone(std::mem::take(&mut self.data));
    }

    pub fn imports(&self) -> Result<Vec<ImportDescriptor>> {
        if self.is_64() {
            return self.imports_with::<ImageNtHeaders64>();
        }
        return self.imports_with::<ImageNtHeaders32>();
    }

    fn imports_with<H: ImageNtHeaders>(&self) -> Result<Vec<ImportDescriptor>> {
        let (_, directories, sections) = tables::<H>(&self.data)?;
        let Some(table) = directories.import_table(self.data.as_slice(), &sections)? else {
            return Ok(Vec::new());
        };
        let pointer_size = size_of::<H::ImageThunkData>() as u64;
        let mut rva = u64::from(self.directory(IMAGE_DIRECTORY_ENTRY_IMPORT)?.virtual_address);
        let mut iterator = table.descriptors()?;
        let mut descriptors = Vec::new();
        while let Some(descriptor) = iterator.next()? {
            let descriptor_rva = rva;
            rva += IMPORT_DESCRIPTOR_SIZE;
            let original_first_thunk = descriptor.original_first_thunk.get(LE);
            let first_thunk = descriptor.first_thunk.get(LE);
            let name = descriptor.name.get(LE);
            let parsed = || -> Result<(String, Vec<Import>)> {
                let dll = ascii_lossy(table.name(name)?);
                let lookup = if original_first_thunk == 0 {
                    first_thunk
                } else {
                    original_first_thunk
                };
                let mut thunks = table.thunks(lookup)?;
                let mut imports = Vec::new();
                let mut slot = u64::from(first_thunk);
                while let Some(thunk) = thunks.next::<H>()? {
                    let symbol = match table.import::<H>(thunk)? {
                        Thunk::Ordinal(ordinal) => Symbol::Ordinal(ordinal),
                        Thunk::Name(_, name) => Symbol::Name(ascii_lossy(name)),
                    };
                    imports.push(Import {
                        symbol,
                        rva: slot,
                        address: self.optional_header.image_base.wrapping_add(slot),
                    });
                    slot += pointer_size;
                }
                return Ok((dll, imports));
            };
            let Ok((dll, imports)) = parsed() else {
                continue;
            };
            if dll.is_empty() || imports.is_empty() {
                continue;
            }
            descriptors.push(ImportDescriptor {
                rva: descriptor_rva,
                dll,
                original_first_thunk,
                name,
                first_thunk,
                imports,
            });
        }
        return Ok(descriptors);
    }

    pub fn export_table(&self) -> Result<Option<ExportTable<'_>>> {
        let (directories, sections) = if self.is_64() {
            let (_, directories, sections) = tables::<ImageNtHeaders64>(&self.data)?;
            (directories, sections)
        } else {
            let (_, directories, sections) = tables::<ImageNtHeaders32>(&self.data)?;
            (directories, sections)
        };
        return Ok(directories.export_table(self.data.as_slice(), &sections)?);
    }

    pub fn exports(&self) -> Result<Vec<Export>> {
        let Some(table) = self.export_table()? else {
            return Ok(Vec::new());
        };
        let base = u64::from(table.directory().base.get(LE));
        let mut named = HashSet::new();
        let mut exports = Vec::new();
        for (pointer, index) in table.name_iter() {
            let address = table.address_by_index(index)?;
            if address == 0 {
                continue;
            }
            named.insert(index.0);
            exports.push(Export {
                ordinal: base + u64::from(index.0),
                address,
                name: Some(ascii_lossy(table.name_from_pointer(pointer)?)),
                forwarded: table.is_forward(address),
            });
        }
        for (index, address) in table.addresses().iter().enumerate() {
            let address = address.get(LE);
            if address == 0 || named.contains(&(index as u16)) {
                continue;
            }
            exports.push(Export {
                ordinal: base + index as u64,
                address,
                name: None,
                forwarded: table.is_forward(address),
            });
        }
        return Ok(exports);
    }

    pub fn tls32(&self) -> Result<Option<ImageTlsDirectory32>> {
        let directory = self.directory(IMAGE_DIRECTORY_ENTRY_TLS)?;
        if directory.virtual_address == 0 {
            return Ok(None);
        }
        let bytes = self.bytes_at(
            u64::from(directory.virtual_address),
            size_of::<ImageTlsDirectory32>(),
        )?;
        let (tls, _) = pod::from_bytes::<ImageTlsDirectory32>(bytes)
            .map_err(|_| error("truncated tls directory"))?;
        return Ok(Some(*tls));
    }
}
