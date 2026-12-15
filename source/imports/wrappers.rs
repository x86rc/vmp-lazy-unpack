use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::{Duration, Instant};

use iced_x86::{Instruction, Mnemonic, Register};
use x86rc_emu::{Access, Context, Engine, MemoryHook, Permission};

use crate::arch::{for_pe, Arch, BIT32, XMM};
use crate::binary::clamped_slice;
use crate::error::{error, Result};
use crate::guest;
use crate::imports::{Destinations, Patch, PatchKind, Symbol, Targets};
use crate::pe::{Pe, Section};
use crate::windows::{new_engine, round_down, PAGE_SIZE};
use crate::x86::{self, BranchKind};

mod bit32;
mod bit64;

const STACK: u64 = 0x6000_0000;
const STACK_SIZE: u64 = 0x2_0000;
const STACK_POINTER: u64 = STACK + 0x1_8000;
const CALLER_SIZE: usize = 256;
const INSTRUCTION_LIMIT: usize = 4000;
const TIME_LIMIT: Duration = Duration::from_millis(100);
const LONGEST_SITE: u64 = 7;
const DECODE_WINDOW: u64 = 4096;
const DECODE_OVERLAP: u64 = 14;
const FLAGS: [u64; 3] = [0x202, 0x247, 0xA92];

struct Profile {
    scratch: &'static [x86rc_emu::Register],
    encoding_order: &'static [x86rc_emu::Register],
    xmm_count: usize,
    accumulator_load_length: Option<u64>,
    retarget: fn(&Patch, u64) -> Result<Option<Vec<u8>>>,
}

#[derive(Clone, Debug)]
pub struct WrapperRecord {
    pub module: String,
    pub symbol: Symbol,
    pub slot_rva: u64,
    pub emu_address: u64,
}

fn indirect_opcode(mnemonic: Mnemonic) -> [u8; 2] {
    return if mnemonic == Mnemonic::Call {
        [0xFF, 0x15]
    } else {
        [0xFF, 0x25]
    };
}

struct State {
    arch: &'static Arch,
    base: u64,
    code_ranges: Vec<(u64, u64)>,
    slots: Vec<u64>,
    apis: HashMap<u64, Vec<usize>>,
    verdicts: HashMap<u64, bool>,
    mapped_size: u64,
    api: Option<u64>,
    resume: (u64, u64),
    resumed: Option<u64>,
    deadline: Instant,
    trace: Vec<u64>,
    reads: Vec<(u64, usize)>,
    used: HashSet<u64>,
}

#[derive(Clone, Copy, PartialEq)]
enum StubKind {
    Call,
    Jump,
    Load { register: u8 },
}

#[derive(PartialEq)]
struct Accepted {
    length: usize,
    record: usize,
    trace: Vec<u64>,
    reads: Vec<(u64, usize)>,
    stub: StubKind,
}

struct WrapperOracle {
    uc: Engine<State>,
    context: Context,
    profile: &'static Profile,
    arch: &'static Arch,
    registers: Vec<x86rc_emu::Register>,
    records: Vec<WrapperRecord>,
    require_slot: bool,
    pattern: Vec<u8>,
}

struct Scan<'a> {
    pe: &'a Pe,
    image: &'a [u8],
    arch: &'static Arch,
    base: u64,
    oracle: WrapperOracle,
    destinations: Option<&'a Destinations>,
    api_mode: bool,
    patches: Vec<Patch>,
}

fn profile_of(arch: &Arch) -> &'static Profile {
    if arch.machine == BIT32.machine {
        return &bit32::PROFILE;
    }
    return &bit64::PROFILE;
}

fn virtual_range(base: u64, section: &Section) -> (u64, u64) {
    let start = base + u64::from(section.virtual_address);
    return (start, start + u64::from(section.virtual_size));
}

fn prefixed(instruction: &Instruction) -> bool {
    let mnemonic = instruction.mnemonic();
    return instruction.has_lock_prefix()
        || (instruction.has_repne_prefix()
            && (matches!(mnemonic, Mnemonic::Call | Mnemonic::Ret) || x86::is_jump(mnemonic)))
        || (instruction.has_repe_prefix() && mnemonic == Mnemonic::Ret)
        || (matches!(mnemonic, Mnemonic::Call | Mnemonic::Jmp)
            && (instruction.segment_prefix() == Register::DS || x86::is_far_branch(instruction)));
}

const SUPPORTED: [Mnemonic; 98] = [
    Mnemonic::Mov,
    Mnemonic::Movzx,
    Mnemonic::Movsx,
    Mnemonic::Movsxd,
    Mnemonic::Lea,
    Mnemonic::Xchg,
    Mnemonic::Push,
    Mnemonic::Pop,
    Mnemonic::Pushfq,
    Mnemonic::Popfq,
    Mnemonic::Pushfd,
    Mnemonic::Popfd,
    Mnemonic::Call,
    Mnemonic::Jmp,
    Mnemonic::Ret,
    Mnemonic::Nop,
    Mnemonic::Add,
    Mnemonic::Sub,
    Mnemonic::Adc,
    Mnemonic::Sbb,
    Mnemonic::Xor,
    Mnemonic::And,
    Mnemonic::Or,
    Mnemonic::Not,
    Mnemonic::Neg,
    Mnemonic::Inc,
    Mnemonic::Dec,
    Mnemonic::Shl,
    Mnemonic::Shr,
    Mnemonic::Sar,
    Mnemonic::Rol,
    Mnemonic::Ror,
    Mnemonic::Rcl,
    Mnemonic::Rcr,
    Mnemonic::Shld,
    Mnemonic::Shrd,
    Mnemonic::Bswap,
    Mnemonic::Imul,
    Mnemonic::Mul,
    Mnemonic::Test,
    Mnemonic::Cmp,
    Mnemonic::Bt,
    Mnemonic::Btc,
    Mnemonic::Btr,
    Mnemonic::Bts,
    Mnemonic::Clc,
    Mnemonic::Stc,
    Mnemonic::Cmc,
    Mnemonic::Sete,
    Mnemonic::Setne,
    Mnemonic::Seta,
    Mnemonic::Setae,
    Mnemonic::Setb,
    Mnemonic::Setbe,
    Mnemonic::Setg,
    Mnemonic::Setge,
    Mnemonic::Setl,
    Mnemonic::Setle,
    Mnemonic::Seto,
    Mnemonic::Setno,
    Mnemonic::Sets,
    Mnemonic::Setns,
    Mnemonic::Setp,
    Mnemonic::Setnp,
    Mnemonic::Cmove,
    Mnemonic::Cmovne,
    Mnemonic::Cmova,
    Mnemonic::Cmovae,
    Mnemonic::Cmovb,
    Mnemonic::Cmovbe,
    Mnemonic::Cmovg,
    Mnemonic::Cmovge,
    Mnemonic::Cmovl,
    Mnemonic::Cmovle,
    Mnemonic::Cmovo,
    Mnemonic::Cmovno,
    Mnemonic::Cmovs,
    Mnemonic::Cmovns,
    Mnemonic::Cmovp,
    Mnemonic::Cmovnp,
    Mnemonic::Ja,
    Mnemonic::Jae,
    Mnemonic::Jb,
    Mnemonic::Jbe,
    Mnemonic::Je,
    Mnemonic::Jne,
    Mnemonic::Jg,
    Mnemonic::Jge,
    Mnemonic::Jl,
    Mnemonic::Jle,
    Mnemonic::Jo,
    Mnemonic::Jno,
    Mnemonic::Js,
    Mnemonic::Jns,
    Mnemonic::Jp,
    Mnemonic::Jnp,
    Mnemonic::Jrcxz,
    Mnemonic::Jecxz,
];

fn supported(instruction: &Instruction) -> bool {
    return SUPPORTED.contains(&instruction.mnemonic()) && !prefixed(instruction);
}

fn stop(uc: &mut Engine<State>) {
    uc.emu_stop();
}

fn instruction_verdict(uc: &Engine<State>, address: u64, size: u32) -> Option<bool> {
    let state = uc.data();
    if u64::from(size) > state.mapped_size {
        return None;
    }
    let bytes = uc.mem_read_as_vec(address, size as usize).ok()?;
    return Some(
        x86::decode(state.arch.bits, &bytes, address)
            .is_some_and(|instruction| supported(&instruction)),
    );
}

fn on_code(uc: &mut Engine<State>, address: u64, size: u32) {
    let state = uc.data_mut();
    if Instant::now() >= state.deadline {
        return stop(uc);
    }
    if state.apis.contains_key(&address) {
        state.api = Some(address);
        return stop(uc);
    }
    if state.resume.0 <= address && address <= state.resume.1 {
        state.resumed = Some(address);
        return stop(uc);
    }
    if !state
        .code_ranges
        .iter()
        .any(|&(start, end)| start <= address && address < end)
    {
        return stop(uc);
    }
    state.trace.push(address);
    let verdict = match state.verdicts.get(&address) {
        Some(&verdict) => verdict,
        None => {
            let Some(verdict) = instruction_verdict(uc, address, size) else {
                return stop(uc);
            };
            uc.data_mut().verdicts.insert(address, verdict);
            verdict
        }
    };
    if !verdict {
        stop(uc);
    }
}

fn on_write(
    uc: &mut Engine<State>,
    _kind: Access,
    address: u64,
    size: usize,
    _value: i64,
) -> x86rc_emu::Result<bool> {
    if address < STACK || address + size as u64 > STACK_POINTER + uc.data().arch.ptr {
        stop(uc);
    }
    return Ok(true);
}

fn on_read(
    uc: &mut Engine<State>,
    _kind: Access,
    address: u64,
    size: usize,
    _value: i64,
) -> x86rc_emu::Result<bool> {
    let state = uc.data_mut();
    state.reads.push((address, size));
    let Some(last_slot) = (address + size as u64).checked_sub(state.arch.ptr) else {
        return Ok(true);
    };
    let first = state.slots.partition_point(|&slot| slot < address);
    let count = state.slots[first..].partition_point(|&slot| slot <= last_slot);
    for &slot in &state.slots[first..first + count] {
        state.used.insert(slot - state.base);
    }
    return Ok(true);
}

fn on_invalid(
    uc: &mut Engine<State>,
    _kind: Access,
    _address: u64,
    _size: usize,
    _value: i64,
) -> x86rc_emu::Result<bool> {
    stop(uc);
    return Ok(false);
}

impl WrapperOracle {
    fn new(
        pe: &Pe,
        image: &[u8],
        records: &[WrapperRecord],
        api_targets: Option<&Targets>,
    ) -> Result<WrapperOracle> {
        let arch = for_pe(pe)?;
        let base = pe.optional_header.image_base;
        let slots: BTreeSet<u64> = records
            .iter()
            .map(|record| base + record.slot_rva)
            .collect();
        let mut records = records.to_vec();
        let mut apis: HashMap<u64, Vec<usize>> = HashMap::new();
        for (index, record) in records.iter().enumerate() {
            apis.entry(record.emu_address).or_default().push(index);
        }
        for (&address, target) in api_targets.into_iter().flatten() {
            apis.insert(address, vec![records.len()]);
            records.push(WrapperRecord {
                module: target.key.0.clone(),
                symbol: target.key.1.clone(),
                slot_rva: 0,
                emu_address: address,
            });
        }
        let pages: BTreeSet<u64> = apis
            .keys()
            .map(|&address| round_down(address, PAGE_SIZE))
            .collect();
        let image_size = pe.image_size();
        let state = State {
            arch,
            base,
            code_ranges: pe
                .sections
                .iter()
                .filter(|section| section.is_executable())
                .map(|section| virtual_range(base, section))
                .collect(),
            slots: slots.into_iter().collect(),
            apis,
            verdicts: HashMap::new(),
            mapped_size: image_size + STACK_SIZE + pages.len() as u64 * PAGE_SIZE,
            api: None,
            resume: (0, 0),
            resumed: None,
            deadline: Instant::now(),
            trace: Vec::new(),
            reads: Vec::new(),
            used: HashSet::new(),
        };
        let mut uc = new_engine(arch, state);
        uc.mem_map(base, image_size, Permission::READ | Permission::EXEC)?;
        uc.mem_write(base, image)?;
        uc.mem_map(STACK, STACK_SIZE, Permission::ALL)?;
        for page in pages {
            uc.mem_map(page, PAGE_SIZE, Permission::READ | Permission::EXEC)?;
        }
        uc.add_code_hook(1, 0, |uc, address, size| {
            on_code(uc, address, size);
            Ok(())
        });
        uc.add_mem_hook(MemoryHook::Write, 1, 0, on_write);
        uc.add_mem_hook(MemoryHook::Read, 1, 0, on_read);
        uc.add_mem_hook(MemoryHook::Invalid, 1, 0, on_invalid);
        let context = uc.context_save();
        return Ok(WrapperOracle {
            uc,
            context,
            profile: profile_of(arch),
            arch,
            registers: arch.movable().map(|(_, register)| register).collect(),
            records,
            require_slot: api_targets.is_none(),
            pattern: vec![0; STACK_SIZE as usize],
        });
    }

    fn registers_untainted(&self, value: &dyn Fn(usize) -> u64) -> Result<bool> {
        for (index, &register) in self.registers.iter().enumerate() {
            if !self.profile.scratch.contains(&register)
                && self.uc.reg_read(register)? != value(index)
            {
                return Ok(false);
            }
        }
        return Ok(true);
    }

    fn reg_import_load(&self, value: &dyn Fn(usize) -> u64) -> Result<Option<(u8, u64)>> {
        let mut loaded = None;
        for (index, &register) in self.registers.iter().enumerate() {
            let current = self.uc.reg_read(register)?;
            if current == value(index) {
                continue;
            }
            let order = self.profile.encoding_order;
            let code = order.iter().position(|known| *known == register);
            let single_import = loaded.is_none() && self.uc.data().apis.contains_key(&current);
            let Some(code) = code.filter(|_| single_import) else {
                return Ok(None);
            };
            loaded = Some((code as u8, current));
        }
        return Ok(loaded);
    }

    fn probe(
        &mut self,
        source: u64,
        call_end: u64,
        jump_length: u64,
        seed: u64,
    ) -> Result<Option<Accepted>> {
        self.uc.context_restore(&self.context);
        let state = self.uc.data_mut();
        state.api = None;
        state.resume = (source + call_end, source + LONGEST_SITE);
        state.resumed = None;
        state.trace.clear();
        state.reads.clear();
        state.used.clear();
        for (index, byte) in self.pattern.iter_mut().enumerate() {
            *byte = (index * 37 + seed as usize * 71) as u8;
        }
        self.uc.mem_write(STACK, &self.pattern)?;
        let mask = self.arch.mask;
        let value = |index: usize| {
            if seed == 0 {
                return 0;
            }
            return (0x0102_0304_0506_0708 * (index as u64 + 1) + seed * 0x1738_59AB) & mask;
        };
        let registers = &self.registers;
        let xmms = &XMM[..self.profile.xmm_count];
        for (index, &register) in registers.iter().enumerate() {
            self.uc.reg_write(register, value(index))?;
        }
        for (index, &register) in xmms.iter().enumerate() {
            let bytes = u128::from(value(registers.len() + index)).to_le_bytes();
            self.uc.reg_write_long(register, &bytes)?;
        }
        let flags = FLAGS[seed as usize];
        self.uc.reg_write(x86rc_emu::Register::Eflags, flags)?;
        self.uc.reg_write(self.arch.sp, STACK_POINTER)?;
        let caller = self.uc.mem_read_as_vec(STACK_POINTER, CALLER_SIZE)?;
        self.uc.data_mut().deadline = Instant::now() + TIME_LIMIT;
        let outcome = self
            .uc
            .emu_start(source, None, None, Some(INSTRUCTION_LIMIT));
        if outcome.is_err() {
            return Ok(None);
        }
        let state = self.uc.data();
        let (api, load) = match (state.api, state.resumed) {
            (Some(api), _) if self.registers_untainted(&value)? => (api, None),
            (None, Some(resumed)) => {
                let Some((register, api)) = self.reg_import_load(&value)? else {
                    return Ok(None);
                };
                (api, Some((register, resumed)))
            }
            _ => return Ok(None),
        };
        for (index, &register) in xmms.iter().enumerate() {
            let expected = u128::from(value(registers.len() + index)).to_le_bytes();
            if *self.uc.reg_read_long(register)? != expected {
                return Ok(None);
            }
        }
        if self.uc.reg_read(x86rc_emu::Register::Eflags)? != flags {
            return Ok(None);
        }
        let ptr = self.arch.ptr;
        let stack = self.uc.reg_read(self.arch.sp)?;
        if (stack != STACK_POINTER - ptr && stack != STACK_POINTER)
            || self.uc.mem_read_as_vec(STACK_POINTER, CALLER_SIZE)? != caller
        {
            return Ok(None);
        }
        let (stub, length) = match load {
            Some((register, resumed)) if stack == STACK_POINTER => {
                (StubKind::Load { register }, resumed - source)
            }
            Some(_) => return Ok(None),
            None if stack == STACK_POINTER => (StubKind::Jump, jump_length),
            None => (
                StubKind::Call,
                guest::read_ptr(&self.uc, self.arch, STACK_POINTER - ptr)?.wrapping_sub(source),
            ),
        };
        let accumulator_load = stub == StubKind::Load { register: 0 }
            && self.profile.accumulator_load_length == Some(length);
        if !(matches!(length, 6 | 7) || accumulator_load) || length < call_end {
            return Ok(None);
        }
        let state = self.uc.data();
        let Some(record) = state.apis.get(&api).and_then(|indices| {
            indices.iter().copied().find(|&index| {
                !self.require_slot || state.used.contains(&self.records[index].slot_rva)
            })
        }) else {
            return Ok(None);
        };
        let state = self.uc.data_mut();
        return Ok(Some(Accepted {
            length: length as usize,
            record,
            trace: std::mem::take(&mut state.trace),
            reads: std::mem::take(&mut state.reads),
            stub,
        }));
    }

    fn resolve(
        &mut self,
        source: u64,
        call_end: u64,
        jump_length: u64,
    ) -> Result<Option<Accepted>> {
        let Some(first) = self.probe(source, call_end, jump_length, 0)? else {
            return Ok(None);
        };
        for seed in 1..FLAGS.len() as u64 {
            if self
                .probe(source, call_end, jump_length, seed)?
                .is_none_or(|accepted| accepted != first)
            {
                return Ok(None);
            }
        }
        return Ok(Some(first));
    }
}

fn starts_with_push_or_pop(code: &[u8]) -> bool {
    return matches!(code, [0x41, 0x50..=0x5F, ..] | [0x50..=0x5F, ..]);
}

fn prefix_start(previous: Option<(u64, usize, Mnemonic)>, address: u64) -> (u64, usize) {
    if let Some((previous_address, previous_size, mnemonic)) = previous {
        let joins = match mnemonic {
            Mnemonic::Push | Mnemonic::Pop | Mnemonic::Nop => previous_size <= 2,
            Mnemonic::Pushfq | Mnemonic::Pushfd => true,
            _ => false,
        };
        if joins && previous_address + previous_size as u64 == address {
            return (previous_address, previous_size);
        }
    }
    return (address, 0);
}

impl<'a> Scan<'a> {
    fn resolve_candidate(
        &mut self,
        previous: Option<(u64, usize, Mnemonic)>,
        address: u64,
        call_size: u64,
    ) -> Result<Option<u64>> {
        let (mut source, prefix) = prefix_start(previous, address);
        let call_end = prefix as u64 + call_size;
        let jump_length = call_end + u64::from(prefix == 0);
        let mut accepted = self.oracle.resolve(source, call_end, jump_length)?;
        if accepted.is_none() && prefix != 0 {
            source = address;
            accepted = self.oracle.resolve(source, call_size, call_size + 1)?;
        }
        let Some(accepted) = accepted else {
            return Ok(None);
        };
        let length = accepted.length;
        let rva = source - self.base;
        let record = &self.oracle.records[accepted.record];
        let (mnemonic, loaded_register) = match accepted.stub {
            StubKind::Call => (Mnemonic::Call, None),
            StubKind::Jump => (Mnemonic::Jmp, None),
            StubKind::Load { register } => (Mnemonic::Mov, Some(register)),
        };
        let mut patch = Patch {
            instruction_va: source,
            instruction_size: length,
            mnemonic,
            patch_file_offset: self.pe.file_offset(rva, length as u64)?,
            old_bytes: clamped_slice(self.image, rva, length as u64).to_vec(),
            new_bytes: Vec::new(),
            kind: if self.api_mode {
                PatchKind::ApiWrapper {
                    emu_address: record.emu_address,
                }
            } else {
                PatchKind::EncodedWrapper
            },
            module: record.module.clone(),
            symbol: record.symbol.clone(),
            loaded_register,
        };
        if let Some(destinations) = self.destinations {
            let Some(retargeted) = retarget_wrapper_patch(&patch, destinations, self.arch)? else {
                return Ok(None);
            };
            patch = retargeted;
        }
        self.patches.push(patch);
        return Ok(Some(rva + length as u64));
    }

    fn scan_section(&mut self, section: &Section, target_ranges: &[(u64, u64)]) -> Result<()> {
        let start = u64::from(section.virtual_address);
        let end = start + u64::from(section.virtual_size.min(section.size_of_raw_data));
        let image = self.image;
        let (section_start, section_end) = virtual_range(self.base, section);
        let mut offset = start;
        let mut decoded_end = start;
        let mut previous = None;
        let mut instructions = None;
        while offset < end {
            if offset >= decoded_end {
                decoded_end = (offset + DECODE_WINDOW).min(end);
                let window = clamped_slice(image, offset, decoded_end + DECODE_OVERLAP - offset);
                instructions = Some(x86::decode_skipdata(
                    self.arch.bits,
                    window,
                    self.base + offset,
                )?);
            }
            let Some((address, size, decoded)) =
                instructions.as_mut().and_then(|iterator| iterator.next())
            else {
                break;
            };
            let mnemonic = decoded
                .as_ref()
                .map_or(Mnemonic::INVALID, Instruction::mnemonic);
            let rex = self.arch.bits == 64 && image.get(offset as usize) == Some(&bit64::REX_W);
            let call = x86::branch_at(image, self.base, offset as usize + usize::from(rex))
                .filter(|branch| branch.kind == BranchKind::Call)
                .filter(|branch| {
                    let target = branch.target;
                    let stub_in_section = section_start <= target
                        && target < section_end
                        && starts_with_push_or_pop(clamped_slice(image, target - self.base, 2));
                    stub_in_section
                        || target_ranges
                            .iter()
                            .any(|&(left, right)| left <= target && target < right)
                });
            let resume = match call {
                Some(call) => {
                    let call_size = call.length as u64 + u64::from(rex);
                    self.resolve_candidate(previous, address, call_size)?
                }
                None => None,
            };
            if let Some(resume) = resume {
                offset = resume;
                decoded_end = resume;
                previous = None;
                continue;
            }
            previous = Some((address, size, mnemonic));
            offset += size as u64;
        }
        return Ok(());
    }
}

fn dominant_section(sections: &[&Section], records: &[WrapperRecord]) -> Option<usize> {
    let counts: Vec<usize> = sections
        .iter()
        .map(|section| {
            let start = u64::from(section.virtual_address);
            let end = start + u64::from(section.virtual_size);
            records
                .iter()
                .filter(|record| start <= record.slot_rva && record.slot_rva < end)
                .count()
        })
        .collect();
    let max = counts.iter().copied().max()?;
    if max * 2 <= counts.iter().sum::<usize>() {
        return None;
    }
    return counts.iter().position(|&count| count == max);
}

pub fn retarget_wrapper_patch(
    patch: &Patch,
    destinations: &Destinations,
    arch: &Arch,
) -> Result<Option<Patch>> {
    let destination = *destinations
        .get(&patch.symbol.key(&patch.module))
        .ok_or_else(|| error(format!("no import destination for {}", patch.module)))?;
    let Some(new_bytes) = (profile_of(arch).retarget)(patch, destination)? else {
        return Ok(None);
    };
    return Ok(Some(Patch {
        new_bytes,
        ..patch.clone()
    }));
}

pub fn resolve_import_wrappers(
    pe: &Pe,
    image: &[u8],
    records: &[WrapperRecord],
    destinations: Option<&Destinations>,
    restored_ranges: &[(u64, u64)],
    api_targets: Option<&Targets>,
) -> Result<Vec<Patch>> {
    if records.is_empty() && api_targets.is_none_or(|targets| targets.is_empty()) {
        return Ok(Vec::new());
    }
    let base = pe.optional_header.image_base;
    let sections: Vec<&Section> = pe
        .sections
        .iter()
        .filter(|section| {
            let start = u64::from(section.virtual_address);
            section.is_executable()
                && restored_ranges
                    .iter()
                    .any(|&(left, right)| left <= start && start < right)
        })
        .collect();
    let mut wrapper_section = None;
    if api_targets.is_none() {
        let Some(index) = dominant_section(&sections, records) else {
            return Ok(Vec::new());
        };
        wrapper_section = Some(index);
    }
    let oracle = WrapperOracle::new(pe, image, records, api_targets)?;
    let mut scan = Scan {
        pe,
        image,
        arch: oracle.arch,
        base,
        oracle,
        destinations,
        api_mode: api_targets.is_some(),
        patches: Vec::new(),
    };
    for (index, section) in sections.iter().enumerate() {
        if wrapper_section == Some(index) {
            continue;
        }
        let target_ranges: Vec<(u64, u64)> = sections
            .iter()
            .enumerate()
            .filter(|&(other, _)| {
                other != index && wrapper_section.is_none_or(|wrapper| other == wrapper)
            })
            .map(|(_, other)| virtual_range(base, other))
            .collect();
        scan.scan_section(section, &target_ranges)?;
    }
    return Ok(scan.patches);
}
