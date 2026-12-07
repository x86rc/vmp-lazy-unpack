use std::collections::{BTreeSet, HashSet};

use iced_x86::{FlowControl, Instruction, Mnemonic, OpKind, Register, RflagsBits};
use x86rc_emu::Engine;

use crate::accelerate::crc_legacy::{crc_skippable, skip_crc, CrcAcceleration};
use crate::accelerate::view::{self, Section};
use crate::arch::Arch;
use crate::error::Result;
use crate::guest;
use crate::pe::Pe;
use crate::x86;

const WINDOW: u64 = 0x100;

#[derive(Clone, Copy, PartialEq)]
enum Slot {
    Register(usize),
    Stack(u64),
}

#[derive(Clone, Copy, PartialEq)]
struct Roles {
    source: Slot,
    count: Slot,
    crc: usize,
    table: usize,
    state_xor: u32,
}

struct Snapshot {
    registers: Vec<u64>,
    stack: u64,
    window: Vec<u8>,
}

#[derive(Default)]
pub struct Probe {
    previous: Option<Snapshot>,
    roles: Option<Roles>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
struct Body {
    byte_load: bool,
    table_load: bool,
    shift: bool,
    counted: bool,
}

impl Body {
    fn with(mut self, instruction: &Instruction) -> Option<Body> {
        if !writes_only_stack(instruction) {
            return None;
        }
        let loads = instruction.op1_kind() == OpKind::Memory;
        let size = instruction.memory_size().size();
        self.byte_load |= instruction.mnemonic() == Mnemonic::Movzx && loads && size == 1;
        self.table_load |= instruction.mnemonic() == Mnemonic::Mov
            && loads
            && size == 4
            && instruction.memory_index_scale() == 4
            && instruction.memory_index() != Register::None;
        self.shift |= instruction.mnemonic() == Mnemonic::Shr
            && instruction.op0_kind() == OpKind::Register
            && instruction.op1_kind() == OpKind::Immediate8
            && instruction.immediate8() == 8;
        if instruction.rflags_modified() & RflagsBits::ZF != 0 {
            self.counted = instruction.mnemonic() == Mnemonic::Dec;
        }
        Some(self)
    }

    fn is_crc(&self) -> bool {
        self.byte_load && self.table_load && self.shift && self.counted
    }
}

fn search(
    section: &Section,
    bits: u32,
    start: u64,
    found: &mut dyn FnMut(Body, &Instruction) -> bool,
) -> bool {
    let mut visited = HashSet::new();
    let mut pending = vec![(start, Body::default())];
    while let Some((mut ip, mut body)) = pending.pop() {
        while visited.insert((ip, body)) {
            let Some(located) = section.decode(bits, ip) else {
                break;
            };
            let instruction = located.instruction;
            let target = instruction.near_branch_target();
            match instruction.flow_control() {
                FlowControl::Next => {
                    let Some(next) = body.with(&instruction) else {
                        break;
                    };
                    body = next;
                }
                FlowControl::UnconditionalBranch | FlowControl::Call
                    if x86::is_branch(&instruction, 0) =>
                {
                    ip = target;
                    continue;
                }
                FlowControl::ConditionalBranch => {
                    if found(body, &instruction) {
                        return true;
                    }
                    if target != start {
                        pending.push((target, body));
                    }
                }
                _ => break,
            }
            ip = instruction.next_ip();
        }
    }
    false
}

pub fn discover_crc_probe_heads(pe: &Pe, bits: u32) -> BTreeSet<u64> {
    let mut heads = BTreeSet::new();
    let mut tested = HashSet::new();
    for section in &view::executable_sections(pe) {
        let shifts = section
            .data
            .windows(3)
            .enumerate()
            .filter(|(_, bytes)| matches!(bytes, [0xC1, 0xE8..=0xEF, 8]));
        for (offset, _) in shifts {
            let mut candidates = Vec::new();
            search(
                section,
                bits,
                section.base + offset as u64,
                &mut |_, branch| {
                    if branch.mnemonic() == Mnemonic::Jne {
                        candidates.push(branch.near_branch_target());
                    }
                    false
                },
            );
            for head in candidates {
                if tested.insert(head) && is_crc_loop(section, head, bits) {
                    heads.insert(head);
                }
            }
        }
    }
    return heads;
}

fn is_crc_loop(section: &Section, head: u64, bits: u32) -> bool {
    search(section, bits, head, &mut |body, branch| {
        branch.mnemonic() == Mnemonic::Jne && branch.near_branch_target() == head && body.is_crc()
    })
}

fn writes_only_stack(instruction: &Instruction) -> bool {
    let memory =
        (0..instruction.op_count()).position(|index| instruction.op_kind(index) == OpKind::Memory);
    return match memory {
        None => true,
        Some(0) => {
            instruction.segment_prefix() == Register::None
                && matches!(instruction.memory_base(), Register::RSP | Register::ESP)
        }
        Some(_) => matches!(
            instruction.mnemonic(),
            Mnemonic::Mov
                | Mnemonic::Movzx
                | Mnemonic::Movsx
                | Mnemonic::Movsxd
                | Mnemonic::Lea
                | Mnemonic::Xor
                | Mnemonic::Add
                | Mnemonic::Sub
                | Mnemonic::And
                | Mnemonic::Or
                | Mnemonic::Cmp
                | Mnemonic::Test
        ),
    };
}

fn snapshot<D>(uc: &Engine<D>, arch: &Arch) -> Result<Snapshot> {
    let registers = guest::read_gprs(uc, arch)?;
    let stack = uc.reg_read(arch.sp)?;
    let window = uc.mem_read_as_vec(stack, WINDOW as usize)?;
    return Ok(Snapshot {
        registers,
        stack,
        window,
    });
}

fn slot_value(arch: &Arch, snapshot: &Snapshot, slot: Slot) -> u64 {
    return match slot {
        Slot::Register(index) => snapshot.registers[index] & arch.mask,
        Slot::Stack(offset) => arch
            .read_ptr(&snapshot.window, offset as usize)
            .unwrap_or(0),
    };
}

fn write_slot<D>(
    uc: &mut Engine<D>,
    arch: &Arch,
    snapshot: &Snapshot,
    slot: Slot,
    value: u64,
) -> Result<()> {
    match slot {
        Slot::Register(index) => uc.reg_write(arch.gpr[index].1, value)?,
        Slot::Stack(offset) => guest::write_ptr(uc, arch, snapshot.stack + offset, value)?,
    }
    return Ok(());
}

fn analyze<D>(
    uc: &Engine<D>,
    arch: &Arch,
    previous: &Snapshot,
    current: &Snapshot,
) -> Option<Roles> {
    if previous.stack != current.stack {
        return None;
    }
    let movable: Vec<usize> = arch.movable().map(|(index, _)| index).collect();
    let mut slots: Vec<Slot> = movable.iter().copied().map(Slot::Register).collect();
    slots.extend((0..WINDOW).step_by(arch.ptr_len()).map(Slot::Stack));
    let (mut source, mut count) = (None, None);
    for slot in slots {
        let delta = slot_value(arch, current, slot).wrapping_sub(slot_value(arch, previous, slot))
            & arch.mask;
        let role = match delta {
            0 => continue,
            1 => &mut source,
            _ if delta == arch.mask => &mut count,
            _ if matches!(slot, Slot::Stack(_)) => return None,
            _ => continue,
        };
        if role.replace(slot).is_some() {
            return None;
        }
    }
    let (source, count) = (source?, count?);
    let mut byte = [0u8];
    uc.mem_read(slot_value(arch, previous, source), &mut byte)
        .ok()?;
    let byte = u32::from(byte[0]);
    let changed: Vec<usize> = movable
        .iter()
        .copied()
        .filter(|index| {
            previous.registers[*index] != current.registers[*index]
                && ![source, count].contains(&Slot::Register(*index))
        })
        .collect();
    for &crc in &changed {
        let Ok(updated) = u32::try_from(current.registers[crc]) else {
            continue;
        };
        let old = previous.registers[crc] as u32;
        let index = (old ^ byte) & 255;
        for &table in movable
            .iter()
            .filter(|index| previous.registers[**index] == current.registers[**index])
        {
            let Ok(value) = guest::read_u32(
                uc,
                previous.registers[table].wrapping_add(u64::from(index) * 4),
            )
            .map(|value| value as u32) else {
                continue;
            };
            let temporary = |other: &usize| {
                *other == crc
                    || [u64::from(value), u64::from(byte), u64::from(index)]
                        .contains(&current.registers[*other])
            };
            if changed.iter().all(temporary) {
                return Some(Roles {
                    source,
                    count,
                    crc,
                    table,
                    state_xor: updated ^ (old >> 8) ^ value,
                });
            }
        }
    }
    return None;
}

pub fn visit_crc_probe<D>(
    uc: &mut Engine<D>,
    arch: &Arch,
    probe: &mut Probe,
    image_start: u64,
    image_end: u64,
    file_ranges: &[(u64, u64)],
) -> Result<Option<CrcAcceleration>> {
    let current = snapshot(uc, arch)?;
    let roles = probe
        .previous
        .as_ref()
        .and_then(|previous| analyze(uc, arch, previous, &current));
    let confirmed = roles.is_some() && roles == probe.roles;
    probe.roles = roles;
    let Some(roles) = roles.filter(|_| confirmed) else {
        probe.previous = Some(current);
        return Ok(None);
    };
    let count = slot_value(arch, &current, roles.count);
    let source = slot_value(arch, &current, roles.source);
    let table = current.registers[roles.table];
    if !crc_skippable(source, count, table, image_start, image_end, file_ranges) {
        probe.previous = Some(current);
        return Ok(None);
    }
    let acceleration = skip_crc(
        uc,
        table,
        source,
        count,
        current.registers[roles.crc] as u32,
        roles.state_xor,
        |uc, crc, source| {
            uc.reg_write(arch.gpr[roles.crc].1, u64::from(crc))?;
            write_slot(uc, arch, &current, roles.source, source)?;
            write_slot(uc, arch, &current, roles.count, 1)?;
            return Ok(());
        },
    )?;
    *probe = Probe::default();
    return Ok(Some(acceleration));
}
