pub mod memory;
pub mod section;
pub mod system;
pub mod thread;

use crate::api::{common, entry, file, Handler};

pub fn handler(symbol: &str) -> Option<Handler> {
    return match symbol {
        "ntopenthread" => entry(thread::nt_open_thread, 4),
        "ntcreatefile" => entry(file::nt_create_file, 11),
        "ntreadfile" => entry(file::nt_read_file, 9),
        "ntqueryinformationfile" => entry(file::nt_query_information_file, 5),
        "ntsetinformationfile" => entry(file::nt_set_information_file, 5),
        "ntqueryattributesfile" => entry(file::nt_query_attributes_file, 2),
        "ntallocatevirtualmemory" => entry(memory::nt_allocate_virtual_memory, 6),
        "ntfreevirtualmemory" => entry(memory::nt_free_virtual_memory, 4),
        "ntprotectvirtualmemory" => entry(memory::nt_protect_virtual_memory, 5),
        "virtualalloc" => entry(memory::virtual_alloc, 4),
        "virtualfree" => entry(memory::virtual_free, 3),
        "virtualprotect" => entry(memory::virtual_protect, 4),
        "ntunmapviewofsection" => entry(section::nt_unmap_view_of_section, 2),
        "enumsystemfirmwaretables" => entry(system::enum_system_firmware_tables, 3),
        "getsystemfirmwaretable" => entry(system::get_system_firmware_table, 4),
        _ => common::handler(symbol),
    };
}
