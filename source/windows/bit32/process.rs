use object::LittleEndian as LE;
use x86rc_emu::Engine;

use crate::arch::{BIT32, BIT64};
use crate::catalog::Catalog;
use crate::error::{error, Result};
use crate::guest::write_u32;
use crate::pe::{align_up, Pe};
use crate::windows::bit32::wow64::{prepare_user_mode, Bit32Modules};
use crate::windows::process::{setup_process, ProcessLayout};
use crate::windows::{new_engine, Environment, SetupInput};

static LAYOUT: ProcessLayout = ProcessLayout {
    loader_length: 0x28,
    peb_version: 0xA4,
};

const TLS_VECTOR_OFFSET: u64 = 0x2C;
const TLS_DEFAULT_ALIGNMENT: u64 = 16;
const TLS_ALIGNMENT_SHIFT: u32 = 20;
const TLS_INVALID_ALIGNMENT: u32 = 15;

pub fn create_engine<D>(catalog: &Catalog, data: D) -> Result<Engine<D>> {
    return Ok(new_engine(
        if catalog.wow64()? { &BIT64 } else { &BIT32 },
        data,
    ));
}

pub fn setup<D>(
    uc: &mut Engine<D>,
    input: &SetupInput,
    argument_count: &dyn Fn(&str) -> Option<u32>,
) -> Result<Environment> {
    let wow64 = input.catalog.wow64()?;
    let modules = Bit32Modules {
        wow64,
        argument_count,
    };
    return setup_process(
        uc,
        input,
        &modules,
        &LAYOUT,
        wow64,
        |uc, stack_pointer| prepare_user_mode(uc, stack_pointer, wow64),
        |uc, stack_pointer, image_start| {
            let arguments = [BIT32.return_sentinel, image_start, 1, 0];
            for (index, value) in arguments.into_iter().enumerate() {
                write_u32(uc, stack_pointer + 4 * index as u64, value)?;
            }
            return Ok(());
        },
    );
}

pub fn initialize_tls<D>(
    uc: &mut Engine<D>,
    pe: &Pe,
    mut heap_allocate: impl FnMut(&mut Engine<D>, u64) -> Result<u64>,
) -> Result<()> {
    let Some(tls) = pe.tls32()? else {
        return Ok(());
    };
    let start = u64::from(tls.start_address_of_raw_data.get(LE));
    let size = u64::from(tls.end_address_of_raw_data.get(LE))
        .checked_sub(start)
        .ok_or_else(|| error("invalid tls size"))?;
    let alignment_code = (tls.characteristics.get(LE) >> TLS_ALIGNMENT_SHIFT) & 0xF;
    if alignment_code == TLS_INVALID_ALIGNMENT {
        return Err(error("invalid tls alignment"));
    }
    let alignment = if alignment_code == 0 {
        TLS_DEFAULT_ALIGNMENT
    } else {
        1u64 << (alignment_code - 1)
    };
    let request = size + u64::from(tls.size_of_zero_fill.get(LE)) + alignment - 1;
    let data = align_up(heap_allocate(uc, request)?, alignment)?;
    if size != 0 {
        let bytes = uc.mem_read_as_vec(start, size as usize)?;
        uc.mem_write(data, &bytes)?;
    }
    let vector = heap_allocate(uc, 4)?;
    write_u32(uc, vector, data)?;
    write_u32(uc, u64::from(tls.address_of_index.get(LE)), 0)?;
    write_u32(uc, BIT32.teb_base + TLS_VECTOR_OFFSET, vector)?;
    return Ok(());
}
