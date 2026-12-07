use x86rc_emu::{Mode, Register};

use crate::binary::{read_u32, read_u64, write_u32, write_u64};
use crate::error::{error, Result};
use crate::pe::Pe;

pub static XMM: [Register; 16] = [
    Register::Xmm0,
    Register::Xmm1,
    Register::Xmm2,
    Register::Xmm3,
    Register::Xmm4,
    Register::Xmm5,
    Register::Xmm6,
    Register::Xmm7,
    Register::Xmm8,
    Register::Xmm9,
    Register::Xmm10,
    Register::Xmm11,
    Register::Xmm12,
    Register::Xmm13,
    Register::Xmm14,
    Register::Xmm15,
];

pub static GPR64: [Register; 16] = [
    Register::Rax,
    Register::Rcx,
    Register::Rdx,
    Register::Rbx,
    Register::Rsp,
    Register::Rbp,
    Register::Rsi,
    Register::Rdi,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
    Register::R12,
    Register::R13,
    Register::R14,
    Register::R15,
];

pub static GPR32: [Register; 16] = [
    Register::Eax,
    Register::Ecx,
    Register::Edx,
    Register::Ebx,
    Register::Esp,
    Register::Ebp,
    Register::Esi,
    Register::Edi,
    Register::R8d,
    Register::R9d,
    Register::R10d,
    Register::R11d,
    Register::R12d,
    Register::R13d,
    Register::R14d,
    Register::R15d,
];

pub struct Arch {
    pub bits: u32,
    pub machine: u16,
    pub magic: u16,
    pub optional_size: u16,
    pub mode: Mode,
    pub ptr: u64,
    pub mask: u64,
    pub ordinal_flag: u64,
    pub user_top: u64,
    pub ax: Register,
    pub cx: Register,
    pub dx: Register,
    pub sp: Register,
    pub si: Register,
    pub di: Register,
    pub ip: Register,
    pub gpr: &'static [(&'static str, Register)],
    pub stack_base: u64,
    pub stack_size: u64,
    pub return_sentinel: u64,
    pub emu_module_base: u64,
    pub emu_module_stride: u64,
    pub emu_module_size: u64,
    pub emu_file_view_base: u64,
    pub peb_ldr_base: u64,
    pub peb_ldr_size: u64,
    pub teb_base: u64,
    pub peb_base: u64,
    pub host_image_base: u64,
    pub emu_heap_base: u64,
    pub emu_heap_size: u64,
    pub file_view_base: u64,
    pub step_area: u64,
    pub step_size: u64,
    pub nt: NtLayout,
}

pub struct NtLayout {
    pub maximum_user_address: u64,
    pub memory_basic_information_size: u64,
    pub object_type_information_size: u64,
    pub process_header_size: u64,
    pub thread_entry_size: u64,
    pub process_priority_offset: u64,
    pub process_virtual_size_offset: u64,
    pub thread_start_offset: u64,
}

pub static BIT64: Arch = Arch {
    bits: 64,
    machine: 0x8664,
    magic: 0x20B,
    optional_size: 240,
    mode: Mode::Bits64,
    ptr: 8,
    mask: u64::MAX,
    ordinal_flag: 1 << 63,
    user_top: 1 << 47,
    ax: Register::Rax,
    cx: Register::Rcx,
    dx: Register::Rdx,
    sp: Register::Rsp,
    si: Register::Rsi,
    di: Register::Rdi,
    ip: Register::Rip,
    gpr: &[
        ("rax", Register::Rax),
        ("rbx", Register::Rbx),
        ("rcx", Register::Rcx),
        ("rdx", Register::Rdx),
        ("rsi", Register::Rsi),
        ("rdi", Register::Rdi),
        ("rbp", Register::Rbp),
        ("rsp", Register::Rsp),
        ("r8", Register::R8),
        ("r9", Register::R9),
        ("r10", Register::R10),
        ("r11", Register::R11),
        ("r12", Register::R12),
        ("r13", Register::R13),
        ("r14", Register::R14),
        ("r15", Register::R15),
        ("rip", Register::Rip),
    ],
    stack_base: 0x6000_0000,
    stack_size: 0x20_0000,
    return_sentinel: 0x0000_7FF9_0000_1000,
    emu_module_base: 0x0000_7FFA_0000_0000,
    emu_module_stride: 0x20_0000,
    emu_module_size: 0x8_0000,
    emu_file_view_base: 0x0000_0300_0000_0000,
    peb_ldr_base: 0x7FF7_2000_0000,
    peb_ldr_size: 0x1_0000,
    teb_base: 0x7FF7_0000_0000,
    peb_base: 0x7FF7_1000_0000,
    host_image_base: 0x0000_7FF9_0000_0000,
    emu_heap_base: 0x0000_0200_0000_0000,
    emu_heap_size: 0x100_0000,
    file_view_base: 0x310_0000_0000,
    step_area: 0x330_0000_0000,
    step_size: 0x1_0000,
    nt: NtLayout {
        maximum_user_address: 0x7FFF_FFFE_FFFF,
        memory_basic_information_size: 48,
        object_type_information_size: 104,
        process_header_size: 0x100,
        thread_entry_size: 0x50,
        process_priority_offset: 0x48,
        process_virtual_size_offset: 0x70,
        thread_start_offset: 0x20,
    },
};

pub static BIT32: Arch = Arch {
    bits: 32,
    machine: 0x14C,
    magic: 0x10B,
    optional_size: 224,
    mode: Mode::Bits32,
    ptr: 4,
    mask: 0xFFFF_FFFF,
    ordinal_flag: 1 << 31,
    user_top: 0x8000_0000,
    ax: Register::Eax,
    cx: Register::Ecx,
    dx: Register::Edx,
    sp: Register::Esp,
    si: Register::Esi,
    di: Register::Edi,
    ip: Register::Eip,
    gpr: &[
        ("eax", Register::Eax),
        ("ebx", Register::Ebx),
        ("ecx", Register::Ecx),
        ("edx", Register::Edx),
        ("esi", Register::Esi),
        ("edi", Register::Edi),
        ("ebp", Register::Ebp),
        ("esp", Register::Esp),
        ("eip", Register::Eip),
    ],
    stack_base: 0x6000_0000,
    stack_size: 0x20_0000,
    return_sentinel: 0x7FFF_1000,
    emu_module_base: 0x7000_0000,
    emu_module_stride: 0x20_0000,
    emu_module_size: 0x8_0000,
    emu_file_view_base: 0x0200_0000,
    peb_ldr_base: 0x7FFC_0000,
    peb_ldr_size: 0x1_0000,
    teb_base: 0x7FFD_E000,
    peb_base: 0x7FFD_F000,
    host_image_base: 0x0100_0000,
    emu_heap_base: 0x5000_0000,
    emu_heap_size: 0x100_0000,
    file_view_base: 0x5200_0000,
    step_area: 0x4F00_0000,
    step_size: 0x1_0000,
    nt: NtLayout {
        maximum_user_address: 0x7FFE_FFFF,
        memory_basic_information_size: 28,
        object_type_information_size: 96,
        process_header_size: 0xB8,
        thread_entry_size: 0x40,
        process_priority_offset: 0x40,
        process_virtual_size_offset: 0x58,
        thread_start_offset: 0x1C,
    },
};

pub fn for_machine(machine: u16) -> Result<&'static Arch> {
    for arch in [&BIT64, &BIT32] {
        if arch.machine == machine {
            return Ok(arch);
        }
    }
    return Err(error(format!("unsupported machine 0x{:X}", machine)));
}

pub fn for_pe(pe: &Pe) -> Result<&'static Arch> {
    return for_machine(pe.machine);
}

impl Arch {
    pub fn ptr_len(&self) -> usize {
        return self.ptr as usize;
    }

    pub fn read_ptr(&self, data: &[u8], offset: usize) -> Result<u64> {
        if self.bits == 32 {
            return Ok(u64::from(read_u32(data, offset)?));
        }
        return read_u64(data, offset);
    }

    pub fn write_ptr(&self, data: &mut [u8], offset: usize, value: u64) -> Result<()> {
        if self.bits == 32 {
            return write_u32(data, offset, value);
        }
        return write_u64(data, offset, value);
    }

    pub fn add_key(&self, value: u64, key: i32) -> u64 {
        return value.wrapping_add(i64::from(key) as u64) & self.mask;
    }

    pub fn sub_key(&self, value: u64, key: i32) -> u64 {
        return value.wrapping_sub(i64::from(key) as u64) & self.mask;
    }

    pub fn movable(&self) -> impl Iterator<Item = (usize, Register)> + '_ {
        return self
            .gpr
            .iter()
            .enumerate()
            .map(|(index, (_, register))| (index, *register))
            .filter(|(_, register)| ![self.sp, self.ip].contains(register));
    }
}
