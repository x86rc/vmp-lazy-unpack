use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::env;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use iced_x86::Mnemonic;
use object::pe::{
    ImageDosHeader, ImageFileHeader, IMAGE_DOS_SIGNATURE, IMAGE_FILE_DLL, IMAGE_NT_SIGNATURE,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::arch::{for_machine, Arch};
use crate::binary::{read_u16, read_u32};
use crate::error::{error, Result};
use crate::pe::Pe;
use crate::windows::{system32_path, NTDLL};
use crate::x86::decode_all;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExportRecord {
    pub name: Option<String>,
    pub ordinal: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub syscall: Option<u64>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct WindowsVersion {
    pub major: u32,
    pub minor: u32,
    pub build: u32,
    pub platform_id: u32,
    pub service_pack_major: u32,
    pub service_pack_minor: u32,
    pub product_type: u32,
    pub suite_mask: u32,
}

struct LocalModule {
    path: PathBuf,
    exports: OnceCell<Vec<ExportRecord>>,
}

pub struct Catalog {
    pub directory: PathBuf,
    pub arch: &'static Arch,
    pub windows: WindowsVersion,
    pub modules: BTreeMap<String, Vec<ExportRecord>>,
    local_modules: BTreeMap<String, LocalModule>,
    pub api_sets: BTreeMap<String, String>,
    pub ntdll_bytes: Rc<Vec<u8>>,
    machine: u16,
    declared_wow64: Option<bool>,
}

#[derive(Deserialize)]
struct ModuleDocument {
    exports: Vec<ExportRecord>,
}

#[derive(Deserialize)]
struct Document {
    #[serde(default)]
    schema: u32,
    machine: Option<u16>,
    windows: Option<WindowsVersion>,
    modules: Option<BTreeMap<String, ModuleDocument>>,
    #[serde(default)]
    api_sets: BTreeMap<String, String>,
    wow64: Option<bool>,
}

struct SystemModules {
    modules: BTreeMap<String, Vec<ExportRecord>>,
    api_sets: BTreeMap<String, String>,
    ntdll_bytes: Option<Rc<Vec<u8>>>,
}

fn bit_label(arch: &Arch) -> &'static str {
    if arch.bits == 32 {
        return "32 bit";
    }
    return "64 bit";
}

fn catalog_json_name(arch: &Arch) -> &'static str {
    if arch.bits == 32 {
        return "catalog_32.json";
    }
    return "catalog.json";
}

fn ntdll_name(arch: &Arch) -> &'static str {
    if arch.bits == 32 {
        return "ntdll_32.dll";
    }
    return "ntdll.dll";
}

pub fn stub_syscall_number(code: &[u8], arch: &Arch) -> Result<Option<u64>> {
    if arch.bits == 64 {
        let has_syscall = code
            .get(8..)
            .is_some_and(|tail| tail.windows(2).any(|pair| pair == [0x0F, 0x05]));
        if code.starts_with(&[0x4C, 0x8B, 0xD1, 0xB8]) && has_syscall {
            return Ok(Some(u64::from(read_u32(code, 4)?)));
        }
        return Ok(None);
    }
    if code.first() != Some(&0xB8) {
        return Ok(None);
    }
    if code.get(5) == Some(&0xBA)
        && matches!(code.get(10..12), Some([0xFF, 0xD2]) | Some([0xFF, 0x12]))
    {
        return Ok(Some(u64::from(read_u32(code, 1)?)));
    }
    let mut offset = 0;
    for instruction in decode_all(arch.bits, code, 0) {
        if matches!(instruction.mnemonic(), Mnemonic::Ret | Mnemonic::Retf) {
            break;
        }
        let next = offset + instruction.len();
        if matches!(
            code.get(offset..next),
            Some([0xCD, 0x2E]) | Some([0x0F, 0x34]) | Some([0x64, 0xFF, 0x15, 0xC0, 0, 0, 0])
        ) {
            return Ok(Some(u64::from(read_u32(code, 1)?)));
        }
        offset = next;
    }
    return Ok(None);
}

pub fn is_syscall_name(name: &str) -> bool {
    return name.starts_with("Nt") || name.starts_with("Zw");
}

fn module_exports(pe: &Pe, arch: &Arch) -> Result<Vec<ExportRecord>> {
    if pe.machine != arch.machine || pe.optional_header.magic != arch.magic {
        return Err(error(format!(
            "expected windows {} binary",
            bit_label(arch)
        )));
    }
    let exports = pe.exports()?;
    let mut records = Vec::with_capacity(exports.len());
    for export in exports {
        let syscall = match &export.name {
            Some(name) if is_syscall_name(name) && !export.forwarded => {
                let code = pe.bytes_at(u64::from(export.address), 32)?;
                stub_syscall_number(code, arch)?
            }
            _ => None,
        };
        records.push(ExportRecord {
            name: export.name,
            ordinal: export.ordinal,
            syscall,
        });
    }
    return Ok(records);
}

fn api_set_field(data: &[u8], offset: usize) -> Result<usize> {
    return usize::try_from(read_u32(data, offset)?)
        .map_err(|_| error("api set field outside namespace"));
}

fn checked_range(data: &[u8], size: usize, offset: usize, length: usize) -> Result<&[u8]> {
    return offset
        .checked_add(length)
        .filter(|end| *end <= size)
        .and_then(|end| data.get(offset..end))
        .ok_or_else(|| error("api set field outside namespace"));
}

fn api_set_string(data: &[u8], size: usize, offset: usize, length: usize) -> Result<String> {
    if !length.is_multiple_of(2) {
        return Err(error("invalid api set string length"));
    }
    let units = checked_range(data, size, offset, length)?
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes);
    let text = char::decode_utf16(units)
        .collect::<std::result::Result<String, _>>()
        .map_err(|_| error("invalid utf 16 in api set string"))?;
    return Ok(text.to_lowercase());
}

pub fn parse_api_set(data: &[u8]) -> Result<BTreeMap<String, String>> {
    if data.len() < 28 {
        return Err(error("truncated api set namespace"));
    }
    let version = read_u32(data, 0)?;
    let size = api_set_field(data, 4)?;
    let count = api_set_field(data, 12)?;
    let entries = api_set_field(data, 16)?;
    if version != 6 || !(28..=data.len()).contains(&size) {
        return Err(error("unsupported or truncated api set namespace"));
    }
    let table = checked_range(data, size, entries, count.saturating_mul(24))?;
    let mut result = BTreeMap::new();
    for entry in table.chunks_exact(24) {
        let name = api_set_field(entry, 4)?;
        let length = api_set_field(entry, 8)?;
        let contract = format!("{}.dll", api_set_string(data, size, name, length)?);
        let values_offset = api_set_field(entry, 16)?;
        let value_count = api_set_field(entry, 20)?;
        let values = checked_range(data, size, values_offset, value_count.saturating_mul(20))?;
        let mut defaults = HashSet::new();
        for value in values.chunks_exact(20) {
            let alias_length = api_set_field(value, 8)?;
            let host = api_set_field(value, 12)?;
            let host_length = api_set_field(value, 16)?;
            if alias_length == 0 && host_length != 0 {
                defaults.insert(api_set_string(data, size, host, host_length)?);
            }
        }
        if defaults.len() > 1 {
            return Err(error(format!("multiple api set defaults for {}", contract)));
        }
        if let Some(default) = defaults.into_iter().next() {
            result.insert(contract, default);
        }
    }
    return Ok(result);
}

pub fn system_dll_dir(arch: &Arch) -> Result<PathBuf> {
    let root = PathBuf::from(env::var_os("SystemRoot").ok_or_else(|| error("systemroot not set"))?);
    if arch.bits == 32 {
        let wow64 = root.join("SysWOW64");
        if wow64.is_dir() {
            return Ok(wow64);
        }
    }
    return Ok(root.join("System32"));
}

#[cfg(windows)]
mod native {
    use std::mem;

    use crate::arch::Arch;
    use crate::error::{error, Result};

    use super::WindowsVersion;

    #[allow(dead_code)]
    #[repr(C)]
    struct OsVersionInfoEx {
        size: u32,
        major: u32,
        minor: u32,
        build: u32,
        platform_id: u32,
        csd_version: [u16; 128],
        service_pack_major: u16,
        service_pack_minor: u16,
        suite_mask: u16,
        product_type: u8,
        reserved: u8,
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn RtlGetVersion(info: *mut OsVersionInfoEx) -> i32;
    }

    pub fn windows_version(_arch: &Arch) -> Result<WindowsVersion> {
        let mut info: OsVersionInfoEx = unsafe { mem::zeroed() };
        info.size = mem::size_of::<OsVersionInfoEx>() as u32;
        let status = unsafe { RtlGetVersion(&mut info) };
        if status != 0 {
            return Err(error(format!("RtlGetVersion failed with status 0x{:X}", status)));
        }
        return Ok(WindowsVersion {
            major: info.major,
            minor: info.minor,
            build: info.build,
            platform_id: 2,
            service_pack_major: 0,
            service_pack_minor: 0,
            product_type: u32::from(info.product_type),
            suite_mask: u32::from(info.suite_mask),
        });
    }
}

#[cfg(not(windows))]
mod native {
    use crate::arch::Arch;
    use crate::error::{error, Result};

    use super::{catalog_json_name, ntdll_name, WindowsVersion};

    pub fn windows_version(arch: &Arch) -> Result<WindowsVersion> {
        return Err(error(format!(
            "capture requires windows copy {} and {} into the catalog folder",
            catalog_json_name(arch),
            ntdll_name(arch)
        )));
    }
}

fn system_api_sets(system_dir: &Path) -> Result<BTreeMap<String, String>> {
    let path = system_dir
        .with_file_name("System32")
        .join("apisetschema.dll");
    let Some(pe) = fs::read(path).ok().and_then(|data| Pe::load(data).ok()) else {
        return Ok(BTreeMap::new());
    };
    let Some(section) = pe
        .sections
        .iter()
        .find(|section| section.name_trimmed() == b".apiset")
    else {
        return Err(error("apisetschema has no apiset section"));
    };
    return Ok(parse_api_set(pe.section_data(section)).unwrap_or_default());
}

fn read_system_modules(system_dir: &Path, arch: &Arch) -> Result<SystemModules> {
    let mut system = SystemModules {
        modules: BTreeMap::new(),
        api_sets: system_api_sets(system_dir)?,
        ntdll_bytes: None,
    };
    let Ok(entries) = fs::read_dir(system_dir) else {
        return Ok(system);
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_lowercase) else {
            continue;
        };
        let Ok(data) = fs::read(entry.path()) else {
            continue;
        };
        let Ok(pe) = Pe::load(data) else {
            continue;
        };
        if !pe.is_dll() {
            continue;
        }
        let Ok(exports) = module_exports(&pe, arch) else {
            continue;
        };
        if name == NTDLL {
            system.ntdll_bytes = Some(pe.data);
        }
        system.modules.insert(name, exports);
    }
    return Ok(system);
}

fn capture(output: &Path, arch: &'static Arch) -> Result<()> {
    let windows = native::windows_version(arch)?;
    let system_dir = system_dll_dir(arch)?;
    let system = read_system_modules(&system_dir, arch)?;
    let Some(ntdll_bytes) = system.ntdll_bytes else {
        return Err(error(format!(
            "could not capture {} ntdll from {}",
            bit_label(arch),
            system_dir.display()
        )));
    };
    let has_syscalls = system
        .modules
        .get(NTDLL)
        .is_some_and(|exports| exports.iter().any(|record| record.syscall.is_some()));
    if !has_syscalls {
        return Err(error(format!(
            "no {} syscalls found in ntdll",
            bit_label(arch)
        )));
    }
    let declared_wow64 = (arch.bits == 32).then(|| {
        system_dir
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case("syswow64"))
    });
    let catalog = Catalog {
        directory: output.to_path_buf(),
        arch,
        windows,
        modules: system.modules,
        local_modules: BTreeMap::new(),
        api_sets: system.api_sets,
        ntdll_bytes,
        machine: arch.machine,
        declared_wow64,
    };
    return catalog.write();
}

fn is_dll_image(path: &Path) -> bool {
    let headers = || -> Result<(u16, u32, u16)> {
        let mut file = File::open(path)?;
        let mut dos = [0u8; size_of::<ImageDosHeader>()];
        file.read_exact(&mut dos)?;
        file.seek(SeekFrom::Start(u64::from(read_u32(&dos, dos.len() - 4)?)))?;
        let mut nt = [0u8; 4 + size_of::<ImageFileHeader>()];
        file.read_exact(&mut nt)?;
        Ok((
            read_u16(&dos, 0)?,
            read_u32(&nt, 0)?,
            read_u16(&nt, nt.len() - 2)?,
        ))
    };
    headers().is_ok_and(|(dos, nt, flags)| {
        dos == IMAGE_DOS_SIGNATURE && nt == IMAGE_NT_SIGNATURE && flags & IMAGE_FILE_DLL.0 != 0
    })
}

fn override_ntdll_syscalls(
    modules: &mut BTreeMap<String, Vec<ExportRecord>>,
    ntdll_bytes: &Rc<Vec<u8>>,
    arch: &Arch,
) -> Result<()> {
    if arch.bits != 32 {
        return Ok(());
    }
    let Some(exports) = modules
        .get_mut(NTDLL)
        .filter(|exports| !exports.is_empty())
    else {
        return Ok(());
    };
    let pe = Pe::load(Rc::clone(ntdll_bytes))?;
    let numbers: HashMap<u64, u64> = module_exports(&pe, arch)?
        .into_iter()
        .filter_map(|record| record.syscall.map(|syscall| (record.ordinal, syscall)))
        .collect();
    for record in exports.iter_mut() {
        if let Some(syscall) = numbers.get(&record.ordinal) {
            record.syscall = Some(*syscall);
        }
    }
    return Ok(());
}

impl Catalog {
    pub fn open(project_root: &Path, arch: &'static Arch) -> Result<Catalog> {
        let mut found = None;
        for root in [env::current_dir()?, project_root.to_path_buf()] {
            let directory = root.join("catalog");
            let has_json = directory.join(catalog_json_name(arch)).is_file();
            let has_ntdll = directory.join(ntdll_name(arch)).is_file();
            if has_json != has_ntdll {
                return Err(error(format!("incomplete catalog {}", directory.display())));
            }
            if has_json {
                found = Some(directory);
                break;
            }
        }
        let directory = match found {
            Some(directory) => directory,
            None => {
                let directory = project_root.join("catalog");
                capture(&directory, arch)?;
                directory
            }
        };
        let catalog = Catalog::load(&directory, arch)?;
        if catalog.machine != arch.machine {
            return Err(error(format!(
                "catalog at {} is not {}",
                directory.display(),
                bit_label(arch)
            )));
        }
        return Ok(catalog);
    }

    fn load(directory: &Path, arch: &'static Arch) -> Result<Catalog> {
        let document: Document =
            serde_json::from_slice(&fs::read(directory.join(catalog_json_name(arch)))?)?;
        if document.schema != 1 {
            return Err(error("unsupported catalog schema"));
        }
        let windows = document
            .windows
            .ok_or_else(|| error("catalog has no windows"))?;
        for (name, value) in [
            ("major", windows.major),
            ("minor", windows.minor),
            ("build", windows.build),
        ] {
            if value > 0xFFFF {
                return Err(error(format!("invalid windows {}", name)));
            }
        }
        let mut modules = document
            .modules
            .ok_or_else(|| error("catalog has no modules"))?
            .into_iter()
            .map(|(name, module)| (name, module.exports))
            .collect::<BTreeMap<_, _>>();
        let ntdll_bytes = Rc::new(fs::read(directory.join(ntdll_name(arch)))?);
        override_ntdll_syscalls(&mut modules, &ntdll_bytes, arch)?;
        let machine = match document
            .machine
            .filter(|machine| for_machine(*machine).is_ok())
        {
            Some(machine) => machine,
            None => {
                let pe = Pe::load(Rc::clone(&ntdll_bytes)).map_err(|_| {
                    error(format!(
                        "catalog {} at {} is not a valid PE",
                        ntdll_name(arch),
                        directory.display()
                    ))
                })?;
                pe.machine
            }
        };
        return Ok(Catalog {
            directory: directory.to_path_buf(),
            arch,
            windows,
            modules,
            local_modules: BTreeMap::new(),
            api_sets: document.api_sets,
            ntdll_bytes,
            machine,
            declared_wow64: document.wow64,
        });
    }

    pub fn add_local_modules(&mut self, input: &Path) {
        let Some(entries) = input.parent().and_then(|parent| fs::read_dir(parent).ok()) else {
            return;
        };
        for path in entries.flatten().map(|entry| entry.path()) {
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let name = name.to_lowercase();
            if name.is_ascii()
                && !self.modules.contains_key(&name)
                && !self.api_sets.contains_key(&name)
                && is_dll_image(&path)
            {
                let exports = OnceCell::new();
                self.local_modules
                    .entry(name)
                    .or_insert(LocalModule { path, exports });
            }
        }
    }

    pub fn module_names(&self) -> impl Iterator<Item = &str> {
        return self
            .modules
            .keys()
            .chain(self.local_modules.keys())
            .map(String::as_str);
    }

    pub fn is_local_module(&self, name: &str) -> bool {
        return self.local_modules.contains_key(name);
    }

    pub fn module_path(&self, name: &str) -> String {
        return match self.local_modules.get(name) {
            Some(module) => module.path.display().to_string(),
            None => system32_path(name),
        };
    }

    pub fn wow64(&self) -> Result<bool> {
        if self.arch.bits != 32 {
            return Ok(false);
        }
        let transition = self
            .exports(NTDLL)?
            .iter()
            .any(|record| record.name.as_deref() == Some("Wow64Transition"));
        return Ok(self.declared_wow64.unwrap_or(transition));
    }

    pub fn stub_indexes(
        &self,
        module_name: &str,
        used: &BTreeSet<u64>,
    ) -> Result<BTreeMap<u64, u64>> {
        if module_name != NTDLL {
            return Ok(used.iter().map(|&index| (index, index)).collect());
        }
        let addresses: HashMap<u64, u32> = Pe::load(Rc::clone(&self.ntdll_bytes))?
            .exports()?
            .into_iter()
            .filter_map(|export| Some((export.ordinal.checked_sub(1)?, export.address)))
            .collect();
        let by_index = used
            .iter()
            .map(|&index| {
                let address = addresses
                    .get(&index)
                    .ok_or_else(|| error(format!("ntdll export index {} missing", index)))?;
                return Ok((index, *address));
            })
            .collect::<Result<Vec<_>>>()?;
        let mut ranks: Vec<u32> = by_index.iter().map(|&(_, address)| address).collect();
        ranks.sort_unstable();
        ranks.dedup();
        return Ok(by_index
            .into_iter()
            .map(|(index, address)| (index, ranks.partition_point(|&rank| rank < address) as u64))
            .collect());
    }

    pub fn exports(&self, name: &str) -> Result<&[ExportRecord]> {
        let mut current = name;
        let mut visited = HashSet::new();
        while !self.modules.contains_key(current) {
            let Some(target) = self.api_sets.get(current) else {
                break;
            };
            if !visited.insert(current) {
                return Err(error("api set mapping cycle"));
            }
            current = target;
        }
        if let Some(exports) = self.modules.get(current) {
            return Ok(exports);
        }
        let module = self
            .local_modules
            .get(current)
            .ok_or_else(|| error(format!("module missing from catalog {}", current)))?;
        if let Some(exports) = module.exports.get() {
            return Ok(exports);
        }
        let exports = module_exports(&Pe::load(fs::read(&module.path)?)?, self.arch)?;
        return Ok(module.exports.get_or_init(|| exports));
    }

    pub fn syscall_catalog(&self) -> Result<HashMap<u64, Vec<String>>> {
        let exports = self.exports(NTDLL)?;
        let wow64 = self.wow64()?;
        let mut result: HashMap<u64, Vec<String>> = HashMap::new();
        for record in exports {
            let Some(syscall) = record.syscall else {
                continue;
            };
            let Some(name) = &record.name else {
                return Err(error("catalog syscall record has no name"));
            };
            result.entry(syscall).or_default().push(name.clone());
            if wow64 {
                result
                    .entry(syscall & 0xFFFF)
                    .or_default()
                    .push(name.clone());
            }
        }
        for names in result.values_mut() {
            names.sort();
            names.dedup();
        }
        return Ok(result);
    }

    fn write(&self) -> Result<()> {
        fs::create_dir_all(&self.directory)?;
        fs::write(
            self.directory.join(ntdll_name(self.arch)),
            self.ntdll_bytes.as_slice(),
        )?;
        let modules: BTreeMap<_, _> = self
            .modules
            .iter()
            .map(|(name, exports)| (name, json!({ "exports": exports })))
            .collect();
        let mut document = json!({ "schema": 1, "machine": self.machine, "windows": self.windows, "modules": modules, "api_sets": self.api_sets });
        if let Some(wow64) = self.declared_wow64 {
            document["wow64"] = wow64.into();
        }
        let mut writer = BufWriter::new(File::create(
            self.directory.join(catalog_json_name(self.arch)),
        )?);
        serde_json::to_writer_pretty(&mut writer, &document)?;
        writer.flush()?;
        return Ok(());
    }
}
