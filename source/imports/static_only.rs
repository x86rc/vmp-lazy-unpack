use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::Serialize;

use crate::arch::Arch;
use crate::catalog::Catalog;
use crate::error::{error, Result};
use crate::imports::xor::{recover_keys, XorImportDecoder};
use crate::imports::{
    backend_for, import_slots, reconstruct_imports, EncodedImport, EncodedImports, EncodedMetadata,
    Entries, ImportRecord, ImportReport, Reconstruction, Symbol,
};
use crate::pe::Pe;
use crate::report::Hex;

#[derive(Serialize)]
struct EncodedSlot {
    emu_address: Hex,
    record_rva: Hex,
    table_rva: Hex,
    encoding: &'static str,
}

#[derive(Serialize)]
struct SlotEntry {
    slot_rva: Hex,
    file_offset: Hex,
    old_value: Hex,
    new_value: Hex,
    key: i32,
    thunk_va: Hex,
    slot_va: Hex,
    #[serde(flatten)]
    encoded: Option<EncodedSlot>,
}

#[derive(Serialize)]
struct StaticImport {
    symbol: Symbol,
    iat_rva: Hex,
    iat_va: Hex,
    slots: Vec<SlotEntry>,
}

#[derive(Serialize)]
struct TableEntry {
    end_rva: Hex,
    string_key: u32,
}

#[derive(Serialize)]
pub struct StaticModule {
    tables: Entries<TableEntry>,
    imports: Vec<StaticImport>,
}

pub fn find_static_imports(
    pe: &Pe,
    catalog: &Catalog,
    arch: &'static Arch,
) -> Result<EncodedImports> {
    let mut modules: BTreeSet<&str> = catalog.module_names().collect();
    for name in catalog.api_sets.keys() {
        if catalog.exports(name).is_ok() {
            modules.insert(name);
        }
    }
    let module_bases: BTreeMap<String, u64> = modules
        .into_iter()
        .enumerate()
        .map(|(index, name)| {
            (
                name.to_string(),
                arch.emu_module_base + index as u64 * arch.emu_module_stride,
            )
        })
        .collect();
    let slots = import_slots(pe)?;
    let bootstrap_modules: BTreeSet<&str> = slots.iter().map(|(_, key)| key.0.as_str()).collect();
    let keys = recover_keys(&pe.data);
    let decoder = XorImportDecoder {
        image_base: pe.optional_header.image_base,
        module_bases: &module_bases,
        export_lookup: None,
        catalog,
        string_keys: &keys,
        bootstrap_modules: &bootstrap_modules,
        arch,
        require_initialized: false,
    };
    return decoder.recover(&pe.memory_image()?);
}

pub fn recover_static_imports(
    mut pe: Pe,
    arch: &'static Arch,
    recovered: &EncodedImports,
) -> Result<(Pe, Reconstruction)> {
    let base = pe.optional_header.image_base;
    let bootstrap_iat: Vec<ImportRecord> = import_slots(&pe)?
        .iter()
        .map(|(slot, key)| ImportRecord::from_key(key, slot, None))
        .collect();
    let ranges: Vec<(u64, u64)> = pe
        .sections
        .iter()
        .map(|section| (u64::from(section.virtual_address), section.end_rva()))
        .collect();
    let mut encoded_imports: Vec<EncodedImport> = Vec::with_capacity(recovered.imports.len());
    let mut occupied_end = 0u64;
    for record in &recovered.imports {
        let slot = record.slot_rva;
        let slot_end = slot + arch.ptr;
        let in_metadata = recovered
            .tables
            .iter()
            .any(|table| table.rva < slot_end && slot < table.end_rva);
        if in_metadata || slot < occupied_end {
            return Err(error("import slots overlap each other or table metadata"));
        }
        occupied_end = slot_end;
        let offset = pe.file_offset(slot, arch.ptr)?;
        let value = arch.sub_key(record.emu_address, record.key);
        arch.write_ptr(pe.data_mut(), offset, value)?;
        let mut patched = record.clone();
        patched.encoded_value = value;
        encoded_imports.push(patched);
    }
    let evidence = ImportReport {
        image_base: base,
        bootstrap_iat,
        resolved_imports: Vec::new(),
        recovered_iat: Vec::new(),
        encoded_imports,
    };
    let (rebuilt, reconstruction) =
        reconstruct_imports(backend_for(arch), pe, &evidence, &ranges, None)?;
    return Ok((rebuilt, reconstruction));
}

pub fn static_import_metadata(
    pe: &Pe,
    recovered: &EncodedImports,
    reconstruction: &Reconstruction,
) -> Result<Entries<StaticModule>> {
    let base = pe.optional_header.image_base;
    let records: HashMap<u64, &EncodedImport> = recovered
        .imports
        .iter()
        .map(|record| (record.slot_rva, record))
        .collect();
    let mut slots: HashMap<u64, Vec<(u64, SlotEntry)>> = HashMap::new();
    for patch in reconstruction
        .plain_slot_patches
        .iter()
        .chain(&reconstruction.encoded_slot_patches)
    {
        let record = records.get(&patch.slot_rva);
        let encoded = match record {
            Some(record) => {
                let EncodedMetadata::Xor { table_rva } = record.metadata else {
                    return Err(error("static import metadata is not xor encoded"));
                };
                Some(EncodedSlot {
                    emu_address: Hex(record.emu_address),
                    record_rva: Hex(record.record_rva),
                    table_rva: Hex(table_rva),
                    encoding: "subtract_signed_i32",
                })
            }
            None => None,
        };
        let slot = SlotEntry {
            slot_rva: Hex(patch.slot_rva),
            file_offset: Hex(patch.file_offset as u64),
            old_value: Hex(record.map_or(patch.old_value, |record| record.encoded_value)),
            new_value: Hex(patch.new_value),
            key: patch.key,
            thunk_va: Hex(patch.thunk_va),
            slot_va: Hex(base + patch.slot_rva),
            encoded,
        };
        slots
            .entry(patch.iat_va)
            .or_default()
            .push((patch.slot_rva, slot));
    }
    let mut sorted_slots: Vec<_> = import_slots(pe)?
        .iter()
        .map(|(rva, key)| (rva, key.clone()))
        .collect();
    sorted_slots.sort_by_key(|(rva, _)| *rva);
    let mut modules: Vec<(String, StaticModule)> = Vec::new();
    let mut positions: HashMap<String, usize> = HashMap::new();
    for (rva, (module, symbol)) in sorted_slots {
        let position = *positions.entry(module.clone()).or_insert_with(|| {
            let empty = StaticModule {
                tables: Entries(Vec::new()),
                imports: Vec::new(),
            };
            modules.push((module, empty));
            return modules.len() - 1;
        });
        let mut matched = slots.remove(&(base + rva)).unwrap_or_default();
        matched.sort_by_key(|(slot_rva, _)| *slot_rva);
        modules[position].1.imports.push(StaticImport {
            symbol,
            iat_rva: Hex(rva),
            iat_va: Hex(base + rva),
            slots: matched.into_iter().map(|(_, slot)| slot).collect(),
        });
    }
    for table in &recovered.tables {
        let position = *positions
            .get(&table.module)
            .ok_or_else(|| error(format!("unknown module {}", table.module)))?;
        modules[position].1.tables.0.push((
            Hex(table.rva).to_string(),
            TableEntry {
                end_rva: Hex(table.end_rva),
                string_key: table.string_key,
            },
        ));
    }
    return Ok(Entries(modules));
}
