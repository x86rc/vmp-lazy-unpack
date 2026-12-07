use std::collections::BTreeMap;
use std::ops::Range;

use x86rc_emu::{Engine, Error, Permission};

use crate::arch::BIT32;
use crate::windows::constants::{
    MEM_COMMIT, MEM_DECOMMIT, MEM_MAPPED, MEM_PRIVATE, MEM_RELEASE, MEM_RESERVE, MEM_TOP_DOWN,
    STATUS_CONFLICTING_ADDRESSES, STATUS_INVALID_PAGE_PROTECTION, STATUS_INVALID_PARAMETER,
    STATUS_MEMORY_NOT_ALLOCATED, STATUS_NOT_COMMITTED, STATUS_NO_MEMORY,
};
use crate::windows::{round_down, round_up, PAGE_SIZE, REGION_ALIGNMENT};

const PROTECTIONS: [u32; 8] = [0x01, 0x02, 0x04, 0x04, 0x10, 0x20, 0x40, 0x40];
const ALLOCATION_TYPES: u32 = MEM_COMMIT | MEM_RESERVE | MEM_TOP_DOWN;
const PROTECTION_MASK: u32 = 0x6FF;
const PAGE_GUARD: u32 = 0x100;
const SECTION_FLAGS: u32 = 0x600;
const LOW_ADDRESS_BITS: u64 = 31;

#[derive(Debug)]
pub enum MemoryError {
    Status(u64),
    Emulator(Error),
}

impl From<u64> for MemoryError {
    fn from(status: u64) -> MemoryError {
        return MemoryError::Status(status);
    }
}

impl From<Error> for MemoryError {
    fn from(error: Error) -> MemoryError {
        return MemoryError::Emulator(error);
    }
}

pub struct Allocation {
    pub size: u64,
    pub protection: u32,
    pub pages: Vec<u32>,
    pub kind: u32,
    pub section_protection: Option<u32>,
}

pub struct RegionInfo {
    pub base_address: u64,
    pub allocation_base: u64,
    pub allocation_protect: u32,
    pub region_size: u64,
    pub state: u32,
    pub protect: u32,
    pub kind: u32,
}

#[derive(Default)]
pub struct VirtualMemory32 {
    allocations: BTreeMap<u64, Allocation>,
}

impl VirtualMemory32 {
    pub fn permissions(protection: u32) -> Result<Permission, u64> {
        if protection & !PROTECTION_MASK != 0 || protection & PAGE_GUARD != 0 {
            return Err(STATUS_INVALID_PAGE_PROTECTION);
        }
        return PROTECTIONS
            .iter()
            .rposition(|&value| value == protection & 0xFF)
            .map(|permissions| Permission::from_bits(permissions as u32))
            .ok_or(STATUS_INVALID_PAGE_PROTECTION);
    }

    pub fn protection_of(permissions: u32) -> u32 {
        return PROTECTIONS[permissions as usize & 7];
    }

    pub fn allocation(&self, address: u64) -> Option<(u64, &Allocation)> {
        let (&base, item) = self.allocations.range(..=address).next_back()?;
        return (address < base + item.size).then_some((base, item));
    }

    fn locate(
        &mut self,
        address: u64,
        missing: u64,
    ) -> Result<(u64, &mut Allocation), MemoryError> {
        let (&base, item) = self
            .allocations
            .range_mut(..=address)
            .next_back()
            .filter(|(base, item)| address < **base + item.size)
            .ok_or(MemoryError::Status(missing))?;
        return Ok((base, item));
    }

    fn span(
        base: u64,
        item: &Allocation,
        address: u64,
        size: u64,
    ) -> Result<(u64, Range<usize>), MemoryError> {
        let start = round_down(address, PAGE_SIZE);
        let end = if size != 0 {
            round_up(address.saturating_add(size), PAGE_SIZE)
        } else {
            base + item.size
        };
        if end > base + item.size {
            return Err(MemoryError::Status(STATUS_CONFLICTING_ADDRESSES));
        }
        let pages = ((start - base) / PAGE_SIZE) as usize..((end - base) / PAGE_SIZE) as usize;
        return Ok((start, pages));
    }

    pub fn add_view(&mut self, base: u64, size: u64, protection: u32, section_protection: u32) {
        self.allocations.insert(
            base,
            Allocation {
                size,
                protection,
                pages: vec![protection; (size / PAGE_SIZE) as usize],
                kind: MEM_MAPPED,
                section_protection: Some(section_protection),
            },
        );
    }

    pub fn remove_view(&mut self, base: u64) -> Option<Allocation> {
        return self.allocations.remove(&base);
    }

    pub fn address_limit(zero_bits: u64) -> u64 {
        return BIT32.user_top.min(1u64 << (32 - zero_bits));
    }

    pub fn overlaps_mapping<D>(uc: &Engine<D>, base: u64, size: u64) -> bool {
        return uc
            .mem_regions()
            .iter()
            .any(|region| base <= region.end && region.begin < base + size);
    }

    pub fn free_address<D>(
        uc: &Engine<D>,
        size: u64,
        limit: u64,
        top_down: bool,
    ) -> Result<u64, MemoryError> {
        let mut regions = uc.mem_regions();
        regions.sort();
        let boundaries = regions
            .iter()
            .map(|region| (region.begin.min(limit), region.end + 1))
            .chain([(limit, 0)]);
        let mut cursor = REGION_ALIGNMENT;
        let mut found = None;
        for (boundary, next) in boundaries {
            let base = if top_down {
                boundary
                    .checked_sub(size)
                    .map(|top| round_down(top, REGION_ALIGNMENT))
            } else {
                Some(round_up(cursor, REGION_ALIGNMENT))
            };
            let fitting = base.filter(|&base| {
                cursor < boundary && cursor <= base && base.saturating_add(size) <= boundary
            });
            found = if top_down {
                fitting.or(found)
            } else {
                found.or(fitting)
            };
            cursor = cursor.max(next);
        }
        return found.ok_or(MemoryError::Status(STATUS_NO_MEMORY));
    }

    pub fn allocate<D>(
        &mut self,
        uc: &mut Engine<D>,
        address: u64,
        size: u64,
        zero_bits: u64,
        flags: u32,
        protection: u32,
    ) -> Result<(u64, u64), MemoryError> {
        let permissions = VirtualMemory32::permissions(protection)?;
        if size == 0
            || flags & !ALLOCATION_TYPES != 0
            || flags & (MEM_COMMIT | MEM_RESERVE) == 0
            || zero_bits > LOW_ADDRESS_BITS
        {
            return Err(MemoryError::Status(STATUS_INVALID_PARAMETER));
        }
        let limit = VirtualMemory32::address_limit(zero_bits);
        if address != 0 && flags & MEM_RESERVE == 0 {
            let (base, item) = self.locate(address, STATUS_CONFLICTING_ADDRESSES)?;
            let (start, pages) = VirtualMemory32::span(base, item, address, size)?;
            for index in pages.clone() {
                if item.pages[index] == 0 {
                    uc.mem_protect(base + index as u64 * PAGE_SIZE, PAGE_SIZE, permissions)?;
                    item.pages[index] = protection;
                }
            }
            return Ok((start, pages.len() as u64 * PAGE_SIZE));
        }
        let size = round_up(
            size.saturating_add(address & (REGION_ALIGNMENT - 1)),
            PAGE_SIZE,
        );
        let base = if address != 0 {
            let base = round_down(address, REGION_ALIGNMENT);
            if base < REGION_ALIGNMENT || base.saturating_add(size) > limit {
                return Err(MemoryError::Status(STATUS_NO_MEMORY));
            }
            if VirtualMemory32::overlaps_mapping(uc, base, size) {
                return Err(MemoryError::Status(STATUS_CONFLICTING_ADDRESSES));
            }
            base
        } else {
            VirtualMemory32::free_address(uc, size, limit, flags & MEM_TOP_DOWN != 0)?
        };
        let (initial_permissions, initial_protection) = if flags & MEM_COMMIT != 0 {
            (permissions, protection)
        } else {
            (Permission::NONE, 0)
        };
        uc.mem_map(base, size, initial_permissions)?;
        self.allocations.insert(
            base,
            Allocation {
                size,
                protection,
                pages: vec![initial_protection; (size / PAGE_SIZE) as usize],
                kind: MEM_PRIVATE,
                section_protection: None,
            },
        );
        return Ok((base, size));
    }

    pub fn free<D>(
        &mut self,
        uc: &mut Engine<D>,
        address: u64,
        size: u64,
        flags: u32,
    ) -> Result<(u64, u64), MemoryError> {
        let (base, item) = self.locate(address, STATUS_MEMORY_NOT_ALLOCATED)?;
        if flags == MEM_RELEASE {
            if size != 0 || address != base {
                return Err(MemoryError::Status(STATUS_INVALID_PARAMETER));
            }
            let allocation_size = item.size;
            uc.mem_unmap(base, allocation_size)?;
            self.allocations.remove(&base);
            return Ok((base, allocation_size));
        }
        if flags != MEM_DECOMMIT || (size == 0 && address != base) {
            return Err(MemoryError::Status(STATUS_INVALID_PARAMETER));
        }
        let (start, pages) = VirtualMemory32::span(base, item, address, size)?;
        let length = pages.len() as u64 * PAGE_SIZE;
        uc.mem_protect(start, length, Permission::NONE)?;
        let zeroes = [0u8; PAGE_SIZE as usize];
        for index in pages {
            uc.mem_write(base + index as u64 * PAGE_SIZE, &zeroes)?;
            item.pages[index] = 0;
        }
        return Ok((start, length));
    }

    pub fn protect<D>(
        &mut self,
        uc: &mut Engine<D>,
        address: u64,
        size: u64,
        protection: u32,
    ) -> Result<(u64, u64, u32), MemoryError> {
        let permissions = VirtualMemory32::permissions(protection)?;
        let (base, item) = self.locate(address, STATUS_INVALID_PARAMETER)?;
        if size == 0 {
            return Err(MemoryError::Status(STATUS_INVALID_PARAMETER));
        }
        let mut protection = protection;
        if let Some(section_protection) = item.section_protection {
            let allowed = VirtualMemory32::permissions(section_protection)?;
            if !allowed.contains(permissions) {
                return Err(MemoryError::Status(STATUS_INVALID_PAGE_PROTECTION));
            }
            protection |= item.protection & SECTION_FLAGS;
        }
        let (start, pages) = VirtualMemory32::span(base, item, address, size)?;
        if item.pages[pages.clone()].contains(&0) {
            return Err(MemoryError::Status(STATUS_NOT_COMMITTED));
        }
        let old = item.pages[pages.start];
        let length = pages.len() as u64 * PAGE_SIZE;
        uc.mem_protect(start, length, permissions)?;
        item.pages[pages].fill(protection);
        return Ok((start, length, old));
    }

    pub fn query(&self, address: u64) -> Option<RegionInfo> {
        let (base, item) = self.allocation(address)?;
        let start = round_down(address, PAGE_SIZE);
        let first = ((start - base) / PAGE_SIZE) as usize;
        let protection = item.pages[first];
        let run = item.pages[first..]
            .iter()
            .take_while(|&&page| page == protection)
            .count();
        return Some(RegionInfo {
            base_address: start,
            allocation_base: base,
            allocation_protect: item.protection,
            region_size: run as u64 * PAGE_SIZE,
            state: if protection != 0 {
                MEM_COMMIT
            } else {
                MEM_RESERVE
            },
            protect: protection,
            kind: item.kind,
        });
    }
}
