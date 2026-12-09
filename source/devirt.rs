use std::fs;
use std::path::Path;

use serde::Serialize;
use serde_json::Value;

use crate::catalog::WindowsVersion;
use crate::error::Result;
use crate::pe::Pe;
use crate::report::bytes_value;
use crate::tracer::traps::guest_cpuid;
use crate::tracer::Engine;

const CPUID_RANGES: [u32; 3] = [0, 0x4000_0000, 0x8000_0000];

#[derive(Serialize)]
struct Cpuid {
    leaf: u32,
    subleaf: u32,
    eax: u32,
    ebx: u32,
    ecx: u32,
    edx: u32,
}

#[derive(Serialize)]
struct Change {
    rva: u64,
    original: Value,
}

#[derive(Serialize)]
struct Devirt {
    windows: WindowsVersion,
    cpuid: Vec<Cpuid>,
    changes: Vec<Change>,
}

fn cpuid_leaves(uc: &Engine) -> Vec<Cpuid> {
    let mut leaves = Vec::new();
    for first in CPUID_RANGES {
        let last = guest_cpuid(uc, first, 0)[0].max(first);
        for leaf in first..=last {
            let base = guest_cpuid(uc, leaf, 0);
            let subleaves = (1..)
                .map(|subleaf| (subleaf, guest_cpuid(uc, leaf, subleaf)))
                .take_while(|(_, values)| *values != base && *values != [0; 4]);
            for (subleaf, [eax, ebx, ecx, edx]) in std::iter::once((0, base)).chain(subleaves) {
                leaves.push(Cpuid {
                    leaf,
                    subleaf,
                    eax,
                    ebx,
                    ecx,
                    edx,
                });
            }
        }
    }
    leaves
}

fn changes(dumped: &Pe, rebuilt: &Pe) -> Vec<Change> {
    let mut changes = Vec::new();
    for section in &dumped.sections {
        let before = dumped.section_data(section);
        let rva = u64::from(section.virtual_address);
        let Ok(after) = rebuilt.bytes_at(rva, before.len()) else {
            continue;
        };
        let mut offset = 0;
        while offset < before.len() {
            let length = before[offset..]
                .iter()
                .zip(&after[offset..])
                .take_while(|(old, new)| old != new)
                .count();
            if length != 0 {
                changes.push(Change {
                    rva: rva + offset as u64,
                    original: bytes_value(&before[offset..offset + length]),
                });
            }
            offset += length.max(1);
        }
    }
    changes
}

pub fn export(uc: &Engine, output: &Path, dumped: &Pe, rebuilt: &Pe) -> Result<()> {
    let devirt = Devirt {
        windows: uc.data().catalog.windows,
        cpuid: cpuid_leaves(uc),
        changes: changes(dumped, rebuilt),
    };
    let mut path = output.as_os_str().to_owned();
    path.push(".devirt.json");
    fs::write(path, serde_json::to_string_pretty(&devirt)?)?;
    Ok(())
}
