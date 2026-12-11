use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

use x86rc_emu::{Engine, Register};

use crate::arch::{Arch, BIT64};
use crate::binary::write_u32;
use crate::catalog::Catalog;
use crate::error::{error, Result};
use crate::guest::write_u16;
use crate::pe::Pe;
use crate::windows::process::{setup_process, ProcessLayout};
use crate::windows::{
    identity_stub_indexes, new_engine, Environment, ModuleFormat, SetupInput,
    KUSER_SHARED_DATA_BASE, NTDLL,
};

const SYSCALL_STUB_PREFIX: [u8; 4] = [0x4C, 0x8B, 0xD1, 0xB8];
const SYSCALL_STUB_SUFFIX: [u8; 3] = [0x0F, 0x05, 0xC3];

static LAYOUT: ProcessLayout = ProcessLayout {
    loader_length: 0x58,
    peb_version: 0x118,
};

pub struct Bit64Modules;

impl ModuleFormat for Bit64Modules {
    fn arch(&self) -> &'static Arch {
        return &BIT64;
    }

    fn write_syscall_stub(&self, stub: &mut [u8], number: u64) -> Result<()> {
        stub[..4].copy_from_slice(&SYSCALL_STUB_PREFIX);
        write_u32(stub, 4, number)?;
        stub[8..11].copy_from_slice(&SYSCALL_STUB_SUFFIX);
        return Ok(());
    }

    fn stub_indexes(
        &self,
        catalog: &Catalog,
        module_name: &str,
        used: &BTreeSet<u64>,
    ) -> Result<BTreeMap<u64, u64>> {
        if module_name != NTDLL {
            return Ok(identity_stub_indexes(used));
        }
        let addresses: HashMap<u64, u32> = Pe::load(Rc::clone(&catalog.ntdll_bytes))?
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
}

pub fn create_engine<D>(data: D) -> Engine<D> {
    return new_engine(&BIT64, data);
}

pub fn setup<D>(uc: &mut Engine<D>, input: &SetupInput) -> Result<Environment> {
    return setup_process(
        uc,
        input,
        &Bit64Modules,
        &LAYOUT,
        false,
        |uc, _| {
            uc.reg_write(Register::GsBase, BIT64.teb_base)?;
            write_u16(uc, KUSER_SHARED_DATA_BASE + 0x26A, 9)?;
            return Ok(());
        },
        |uc, _, image_start| {
            uc.reg_write(Register::Rcx, image_start)?;
            uc.reg_write(Register::Rdx, 1)?;
            return Ok(());
        },
    );
}
