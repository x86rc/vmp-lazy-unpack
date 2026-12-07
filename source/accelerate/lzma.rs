use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::{self, Read, Write};
use std::time::Duration;

use iced_x86::{Instruction, InstructionInfoFactory, Mnemonic, Register};
use lzma_rs::decompress::{Options, UnpackedSize};
use lzma_rs::error::Error as LzmaError;
use serde::Serialize;
use x86rc_emu::{Access, Engine, MemoryHook, Permission};

use crate::accelerate::matcher::Matcher;
use crate::accelerate::vectors;
use crate::accelerate::view::{self, Located};
use crate::accelerate::{
    code_spans, ensure_code, overlaps, span, writable, Argument, CodeRange, Convention,
};
use crate::arch::{Arch, XMM};
use crate::binary::{find_all, read_u32};
use crate::error::{error, Error, Result};
use crate::guest::{read_ptr, write_ptr};
use crate::pe::Pe;
use crate::report::Object;
use crate::windows::{new_engine, round_up, PAGE_SIZE};
use crate::x86::{self, DIRECTION_FLAG};

const BASE_PROBABILITIES: u64 = 0x736;
const LITERAL_PROBABILITIES: u64 = 0x300;
const MAX_ENTRY_QUEUE: usize = 16384;
const MAX_FRAME_INSTRUCTIONS: usize = 128;
const MAX_DECODER_INSTRUCTIONS: usize = 8192;
const MAX_DECODER_DEPTH: i64 = 0x10000;
const SEED_WINDOW: usize = 11;
const VALIDATION_INSTRUCTION_LIMIT: usize = 2_000_000;
const VALIDATION_TIMEOUT: Duration = Duration::from_secs(1);
const STREAM_EXCEEDS: &str = "lzma stream exceeds available buffers";
const CORRUPT_INPUT: &str = "corrupt lzma data";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LzmaSite {
    pub address: u64,
    pub bound_branch: u64,
    pub report: Object,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decoder {
    pub address: u64,
    pub code_ranges: Vec<CodeRange>,
    pub stack_size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LzmaProperties {
    pub lc: u32,
    pub lp: u32,
    pub pb: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Decompression {
    pub decoder: u64,
    pub source: u64,
    pub destination: u64,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub section: String,
    pub properties: LzmaProperties,
    pub return_address: u64,
}

pub fn discover_lzma_candidates(pe: &Pe, convention: &'static Convention) -> Vec<LzmaSite> {
    let sections = view::executable_sections(pe);
    let mut matcher = Matcher::new(convention, &sections);
    let mut seeds: Vec<Located> = Vec::new();
    let mut seeded: HashSet<u64> = HashSet::new();
    for section in &sections {
        for position in find_all(section.data, &[0, 0, 0, 1]) {
            for start in position.saturating_sub(SEED_WINDOW)..position {
                let Some(located) = matcher.decode(section.base + start as u64) else {
                    continue;
                };
                let instruction = &located.instruction;
                if instruction.mnemonic() == Mnemonic::Cmp
                    && instruction.op_count() == 2
                    && view::operand(instruction, 0)
                        .register()
                        .is_some_and(|register| register.size() == 4)
                    && view::operand(instruction, 1).immediate() == Some(1 << 24)
                    && instruction.next_ip() - 4 == section.base + position as u64
                    && seeded.insert(instruction.ip())
                {
                    seeds.push(located);
                }
            }
        }
    }
    let mut results: Vec<LzmaSite> = Vec::new();
    for seed in &seeds {
        for site in matcher.match_seed(seed) {
            if !results
                .iter()
                .any(|known| known.bound_branch == site.bound_branch)
            {
                results.push(site);
            }
        }
    }
    results.sort_by_key(|site| site.address);
    return results;
}

fn frame_start(matcher: &mut Matcher, address: u64) -> bool {
    let Some(first) = matcher.decode(address) else {
        return false;
    };
    let convention = matcher.convention();
    let saves = |instruction: &Instruction| {
        return instruction.mnemonic() == Mnemonic::Push
            && view::operand(instruction, 0)
                .register()
                .is_some_and(|register| convention.nonvolatile.contains(&view::root(register)));
    };
    let instruction = &first.instruction;
    let starts_frame = match instruction.mnemonic() {
        Mnemonic::Push => instruction.op_count() == 1 && saves(instruction),
        Mnemonic::Mov => {
            instruction.op_count() == 2
                && view::operand(instruction, 1).register().is_some()
                && view::operand(instruction, 0)
                    .memory()
                    .is_some_and(|memory| {
                        memory.stack_relative()
                            && convention.home_displacements.contains(&memory.disp)
                    })
        }
        _ => false,
    };
    if !starts_frame {
        return false;
    }
    let mut saved = false;
    let mut seen: HashSet<u64> = HashSet::new();
    let mut address = address;
    for _ in 0..MAX_FRAME_INSTRUCTIONS {
        let Some(located) = matcher.decode(address) else {
            return false;
        };
        let instruction = &located.instruction;
        let name = instruction.mnemonic();
        if !seen.insert(address) || matches!(name, Mnemonic::Call | Mnemonic::Ret | Mnemonic::Retf)
        {
            return false;
        }
        if x86::is_jump(name) {
            let Some(target) = view::operand(instruction, 0).immediate() else {
                return false;
            };
            if name != Mnemonic::Jmp {
                return false;
            }
            address = target as u64;
            continue;
        }
        saved |= saves(instruction);
        if saved
            && matches!(name, Mnemonic::Sub | Mnemonic::Lea)
            && view::stack_delta(instruction, convention).is_some_and(|delta| delta < 0)
        {
            return true;
        }
        address += instruction.len() as u64;
    }
    return false;
}

fn collect_decoder(matcher: &mut Matcher, entry: u64, sites: &BTreeSet<u64>) -> Option<Decoder> {
    let convention = matcher.convention();
    let pointer = matcher.pointer();
    let mut pending: Vec<(u64, i64)> = vec![(entry, 0)];
    let mut visited: HashMap<u64, (i64, Located)> = HashMap::new();
    let mut covered: HashSet<u64> = HashSet::new();
    let mut maximum = 0i64;
    let mut returns = 0;
    let mut factory = InstructionInfoFactory::new();
    while let Some((address, mut depth)) = pending.pop() {
        if let Some((known, _)) = visited.get(&address) {
            if *known != depth {
                return None;
            }
            continue;
        }
        if visited.len() >= MAX_DECODER_INSTRUCTIONS || depth < 0 || depth > MAX_DECODER_DEPTH {
            return None;
        }
        let located = matcher.decode(address)?;
        let instruction = &located.instruction;
        let length = instruction.len() as u64;
        if (address..address + length).any(|byte| covered.contains(&byte)) {
            return None;
        }
        covered.extend(address..address + length);
        visited.insert(address, (depth, located));
        let name = instruction.mnemonic();
        let count = instruction.op_count();
        let first = view::operand(instruction, 0);
        if matches!(name, Mnemonic::Ret | Mnemonic::Retf) {
            if name != Mnemonic::Ret || count != 0 || depth != 0 {
                return None;
            }
            returns += 1;
            continue;
        }
        if name == Mnemonic::Call {
            let target = first.immediate().filter(|_| count == 1)?;
            pending.push((target as u64, depth + pointer));
            maximum = maximum.max(depth + pointer);
            continue;
        }
        if view::written_roots(&mut factory, instruction).contains(&Register::RSP) {
            depth = depth.saturating_sub(view::stack_delta(instruction, convention)?);
        }
        if depth < 0 {
            return None;
        }
        maximum = maximum.max(depth);
        if x86::is_jump(name) {
            let target = first.immediate().filter(|_| count == 1)?;
            pending.push((target as u64, depth));
            if name == Mnemonic::Jmp {
                continue;
            }
        }
        pending.push((address + length, depth));
    }
    if returns == 0 || !visited.keys().any(|address| sites.contains(address)) {
        return None;
    }
    let mut ordered: Vec<Located> = visited.into_values().map(|(_, located)| located).collect();
    ordered.sort_by_key(|located| located.instruction.ip());
    return Some(Decoder {
        address: entry,
        code_ranges: view::instruction_ranges(&ordered),
        stack_size: maximum as u64,
    });
}

fn discover_decoders(
    pe: &Pe,
    sites: &[LzmaSite],
    convention: &'static Convention,
) -> BTreeMap<u64, Decoder> {
    let mut result = BTreeMap::new();
    if sites.is_empty() {
        return result;
    }
    let sections = view::executable_sections(pe);
    let mut matcher = Matcher::new(convention, &sections);
    let mut incoming: HashMap<u64, Vec<u64>> = HashMap::new();
    for section in &sections {
        for branch in section.branches().filter(|branch| !branch.is_short()) {
            if view::find_section(&sections, branch.target).is_some() {
                incoming
                    .entry(branch.target)
                    .or_default()
                    .push(section.base + branch.offset as u64);
            }
        }
    }
    let site_addresses: BTreeSet<u64> = sites.iter().map(|site| site.address).collect();
    let mut queue: VecDeque<u64> = site_addresses.iter().copied().collect();
    let mut seen: HashSet<u64> = HashSet::new();
    let mut entries: Vec<u64> = Vec::new();
    while seen.len() < MAX_ENTRY_QUEUE {
        let Some(address) = queue.pop_front() else {
            break;
        };
        if !seen.insert(address) {
            continue;
        }
        if frame_start(&mut matcher, address) {
            entries.push(address);
        }
        if let Some(callers) = incoming.get(&address) {
            queue.extend(callers.iter().copied());
        }
        for start in address.saturating_sub(x86::MAX_INSTRUCTION_LENGTH as u64)..address {
            let Some(located) = matcher.decode(start) else {
                continue;
            };
            let instruction = &located.instruction;
            if instruction.next_ip() == address
                && !matches!(
                    instruction.mnemonic(),
                    Mnemonic::Call | Mnemonic::Ret | Mnemonic::Retf | Mnemonic::Jmp
                )
            {
                queue.push_back(start);
            }
        }
        for section in sections.iter().filter(|section| section.contains(address)) {
            let offset = (address - section.base) as usize;
            let start = offset.saturating_sub(129);
            let window = &section.data[start..section.data.len().min(offset + 128)];
            for branch in x86::branches(window, section.base + start as u64)
                .filter(|branch| branch.is_short() && branch.target == address)
            {
                queue.push_back(section.base + (start + branch.offset) as u64);
            }
        }
    }
    entries.sort_unstable();
    for entry in entries {
        if let Some(candidate) = collect_decoder(&mut matcher, entry, &site_addresses) {
            result.insert(entry, candidate);
        }
    }
    return result;
}

struct Probe {
    failure: Option<&'static str>,
    allowed: Vec<(u64, u64)>,
    code: Vec<(u64, u64)>,
}

struct LimitedOutput {
    data: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl Write for LimitedOutput {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.data.len() + bytes.len() > self.limit {
            self.exceeded = true;
            return Err(io::Error::other("output limit"));
        }
        self.data.extend_from_slice(bytes);
        return Ok(bytes.len());
    }

    fn flush(&mut self) -> io::Result<()> {
        return Ok(());
    }
}

fn decompress_prefix(
    compressed: &[u8],
    header: [u8; 5],
    limit: usize,
) -> (std::result::Result<(), LzmaError>, LimitedOutput, usize) {
    let options = Options {
        unpacked_size: UnpackedSize::UseProvided(None),
        memlimit: None,
        allow_incomplete: false,
    };
    let mut output = LimitedOutput {
        data: Vec::new(),
        limit,
        exceeded: false,
    };
    let mut input = (&header[..]).chain(compressed);
    let outcome = lzma_rs::lzma_decompress_with_options(&mut input, &mut output, &options);
    let consumed = compressed.len() - input.get_ref().1.len();
    return (outcome, output, consumed);
}

fn decompress_raw(
    compressed: &[u8],
    lc: u32,
    lp: u32,
    pb: u32,
    capacity: usize,
) -> Result<(Vec<u8>, usize)> {
    if compressed.first() != Some(&0) {
        return Err(error(CORRUPT_INPUT));
    }
    let dictionary = u32::try_from(capacity + 1).map_err(|_| error(CORRUPT_INPUT))?;
    let mut header = [((pb * 5 + lp) * 9 + lc) as u8; 5];
    header[1..].copy_from_slice(&dictionary.to_le_bytes());
    let mut available = compressed.len();
    let (mut outcome, mut output, mut consumed) = decompress_prefix(compressed, header, capacity);
    if matches!(outcome, Err(LzmaError::LzmaError(_))) && !output.exceeded && consumed < available {
        available = consumed;
        (outcome, output, consumed) = decompress_prefix(&compressed[..available], header, capacity);
    }
    return match outcome {
        Ok(()) => Ok((output.data, consumed)),
        Err(_) if output.exceeded || consumed == available => Err(error(STREAM_EXCEEDS)),
        Err(_) => Err(error(CORRUPT_INPUT)),
    };
}

fn probabilities_size(lc: u32, lp: u32) -> u64 {
    return 2 * (BASE_PROBABILITIES + (LITERAL_PROBABILITIES << (lc + lp)));
}

fn reject_outside(
    uc: &mut Engine<Probe>,
    code: bool,
    address: u64,
    size: u64,
    reason: &'static str,
) {
    let probe = uc.data_mut();
    let ranges = if code { &probe.code } else { &probe.allowed };
    let inside = ranges
        .iter()
        .any(|(start, end)| *start <= address && address + size <= *end);
    if !inside && probe.failure.is_none() {
        probe.failure = Some(reason);
        uc.emu_stop();
    }
}

fn write_wide<D>(uc: &mut Engine<D>, register: x86rc_emu::Register, value: u128) -> Result<()> {
    if XMM.contains(&register) {
        uc.reg_write_long(register, &value.to_le_bytes())?;
    } else {
        uc.reg_write(register, value as u64)?;
    }
    return Ok(());
}

fn wide_matches<D>(uc: &Engine<D>, register: x86rc_emu::Register, value: u128) -> Result<bool> {
    if XMM.contains(&register) {
        return Ok(*uc.reg_read_long(register)? == value.to_le_bytes());
    }
    return Ok(uc.reg_read(register)? == value as u64);
}

fn run_validation_case(candidate: &Decoder, convention: &Convention, seed: usize) -> Result<()> {
    let arch = convention.arch;
    let (payload, lc, lp, pb) = vectors::payload(seed);
    let packed = vectors::PACKED[seed];
    let pages: BTreeSet<u64> = candidate
        .code_ranges
        .iter()
        .flat_map(|range| range.start >> 12..=(range.start + range.code.len() as u64 - 1) >> 12)
        .collect();
    let base = round_up((pages.last().copied().unwrap_or(0) + 1) << 12, 0x10000) + 0x10000;
    let [source, destination, state, probabilities, counts, stack, sentinel] =
        [0, 1, 2, 3, 4, 5, 8].map(|index| base + index * 0x10000);
    let probabilities_size = probabilities_size(lc, lp);
    let sp = stack + 0x10008;
    let probe = Probe {
        failure: None,
        allowed: vec![
            (destination, destination + payload.len() as u64),
            (probabilities, probabilities + probabilities_size),
            (counts, counts + 2 * arch.ptr),
            (stack, sp),
            (sp + arch.ptr, sp + arch.ptr + 0x20),
        ],
        code: candidate
            .code_ranges
            .iter()
            .map(|range| (range.start, range.start + range.code.len() as u64))
            .collect(),
    };
    let mut uc = new_engine(arch, probe);
    for page in &pages {
        uc.mem_map(page << 12, PAGE_SIZE, Permission::READ | Permission::EXEC)?;
    }
    for range in &candidate.code_ranges {
        uc.mem_write(range.start, &range.code)?;
    }
    for (address, size, protection) in [
        (source, PAGE_SIZE, Permission::READ),
        (destination, PAGE_SIZE, Permission::ALL),
        (state, PAGE_SIZE, Permission::READ),
        (
            probabilities,
            round_up(probabilities_size, PAGE_SIZE),
            Permission::ALL,
        ),
        (counts, PAGE_SIZE, Permission::ALL),
        (stack, 0x20000, Permission::ALL),
        (sentinel, PAGE_SIZE, Permission::ALL),
    ] {
        uc.mem_map(address, size, protection)?;
    }
    uc.mem_write(source, packed)?;
    uc.mem_write(destination, &[0xa5; PAGE_SIZE as usize])?;
    uc.mem_write(probabilities, &vec![0xa5; probabilities_size as usize])?;
    let mut descriptor = vec![0u8; convention.state_size as usize];
    for (offset, value) in [(0, lc), (4, lp), (8, pb)] {
        descriptor[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    arch.write_ptr(
        &mut descriptor,
        convention.probabilities_offset as usize,
        probabilities,
    )?;
    uc.mem_write(state, &descriptor)?;
    write_ptr(&mut uc, arch, sp, sentinel)?;
    let values = [
        state,
        source,
        packed.len() as u64,
        counts,
        destination,
        payload.len() as u64 + 16,
        counts + arch.ptr,
    ];
    uc.reg_write(arch.sp, sp)?;
    for (argument, value) in convention.arguments.iter().zip(values) {
        match argument {
            Argument::Register(register) => uc.reg_write(*register, value)?,
            Argument::Stack(offset) => write_ptr(&mut uc, arch, sp + offset, value)?,
        }
    }
    uc.reg_write(
        x86rc_emu::Register::Eflags,
        [0x202, 0x247, 0xA92, 0x246][seed],
    )?;
    let expected: Vec<(x86rc_emu::Register, u128)> = convention
        .preserved()
        .zip(0u128..)
        .map(|(register, index)| (register, (seed as u128 + 1) * 0x123456 + index))
        .collect();
    for (register, value) in &expected {
        write_wide(&mut uc, *register, *value)?;
    }
    uc.add_mem_hook(
        MemoryHook::Write,
        1,
        0,
        |uc, _kind: Access, address, size, _value| {
            reject_outside(
                uc,
                false,
                address,
                size as u64,
                "write outside decoder outputs or scratch",
            );
            Ok(true)
        },
    );
    uc.add_code_hook(1, 0, |uc, address, size| {
        reject_outside(uc, true, address, u64::from(size), "code outside decoder");
        Ok(())
    });
    if let Err(failure) = uc.emu_start(
        candidate.address,
        Some(sentinel),
        Some(VALIDATION_TIMEOUT),
        Some(VALIDATION_INSTRUCTION_LIMIT),
    ) {
        return Err(error(format!("decoder test failed {}", failure)));
    }
    if let Some(failure) = uc.data().failure {
        return Err(error(failure));
    }
    if uc.reg_read(arch.ip)? != sentinel {
        return Err(error("decoder test did not return"));
    }
    if uc.reg_read(arch.ax)? != 0 || uc.reg_read(arch.sp)? != sp + arch.ptr {
        return Err(error("decoder status or return stack mismatch"));
    }
    for (register, value) in &expected {
        if !wide_matches(&uc, *register, *value)? {
            return Err(error("callee saved register mismatch"));
        }
    }
    if uc.reg_read(x86rc_emu::Register::Eflags)? & DIRECTION_FLAG != 0 {
        return Err(error("direction flag not restored"));
    }
    if uc.mem_read_as_vec(destination, payload.len())? != payload {
        return Err(error("decoded output mismatch"));
    }
    let processed_input = read_ptr(&uc, arch, counts)?;
    let processed_output = read_ptr(&uc, arch, counts + arch.ptr)?;
    if processed_input != packed.len() as u64 || processed_output != payload.len() as u64 {
        return Err(error("processed size mismatch"));
    }
    return Ok(());
}

fn validate_decoder(candidate: &Decoder, convention: &Convention) -> Result<()> {
    for seed in 0..vectors::CASE_COUNT {
        run_validation_case(candidate, convention, seed)?;
    }
    return Ok(());
}

fn read_argument<D>(
    uc: &Engine<D>,
    arch: &Arch,
    stack_pointer: u64,
    argument: Argument,
) -> Result<u64> {
    return match argument {
        Argument::Register(register) => Ok(uc.reg_read(register)?),
        Argument::Stack(offset) => Ok(read_ptr(uc, arch, stack_pointer + offset)?),
    };
}

fn decode_call<D>(
    uc: &mut Engine<D>,
    convention: &Convention,
    candidate: &Decoder,
    image_start: u64,
    image_end: u64,
    destination_ranges: &[(u64, u64, String)],
) -> Result<Decompression> {
    let arch = convention.arch;
    ensure_code(uc, &candidate.code_ranges, "decoder code changed")?;
    if uc.reg_read(x86rc_emu::Register::Eflags)? & DIRECTION_FLAG != 0 {
        return Err(error("decoder requires a cleared direction flag"));
    }
    let sp = uc.reg_read(arch.sp)?;
    let return_address = read_ptr(uc, arch, sp)?;
    let mut values = [0u64; 7];
    for (value, argument) in values.iter_mut().zip(convention.arguments) {
        *value = read_argument(uc, arch, sp, argument)?;
    }
    let [state, source, input_limit, input_processed, destination, output_limit, output_processed] =
        values;
    let state_size = convention.state_size;
    if !(image_start <= source && source < image_end)
        || !(image_start <= return_address && return_address < image_end)
    {
        return Err(error("source or return address outside image"));
    }
    let Some((_, section_end, section_name)) = destination_ranges
        .iter()
        .find(|(start, end, _)| *start <= destination && destination < *end)
    else {
        return Err(error("destination outside packed sections"));
    };
    let descriptor = uc.mem_read_as_vec(state, state_size as usize)?;
    let lc = read_u32(&descriptor, 0)?;
    let lp = read_u32(&descriptor, 4)?;
    let pb = read_u32(&descriptor, 8)?;
    if lc > 8 || lp > 4 || pb > 4 || lc + lp > 4 {
        return Err(error("unsupported lzma settings"));
    }
    let capacity = (section_end - destination).min(output_limit);
    let source_size = (image_end - source).min(input_limit);
    if capacity == 0 || source_size < 5 {
        return Err(error("empty decoder buffer"));
    }
    let probabilities = arch.read_ptr(&descriptor, convention.probabilities_offset as usize)?;
    let probabilities_size = probabilities_size(lc, lp);
    if probabilities < image_end && image_start < probabilities + probabilities_size {
        return Err(error(
            "probability buffer overlapping image requires emulation",
        ));
    }
    let writes = [
        (destination, capacity),
        (input_processed, arch.ptr),
        (output_processed, arch.ptr),
        (probabilities, probabilities_size),
    ];
    let frame = (
        i128::from(sp) - i128::from(candidate.stack_size),
        i128::from(sp) + i128::from(convention.frame_size),
    );
    let mut protected = vec![span(state, state_size), frame];
    protected.extend(code_spans(&candidate.code_ranges));
    let regions = uc.mem_regions();
    let spans = writes.map(|(start, length)| span(start, length));
    for (&(start, length), write) in writes.iter().zip(&spans) {
        if start == 0 || !writable(&regions, start, length) {
            return Err(error("decoder output or scratch is not writable"));
        }
        if protected.iter().any(|range| overlaps(*write, *range)) {
            return Err(error("decoder buffers overlap state or code or arguments"));
        }
    }
    if (0..spans.len()).any(|index| {
        spans[index + 1..]
            .iter()
            .any(|other| overlaps(spans[index], *other))
    }) {
        return Err(error("decoder output buffers overlap"));
    }
    let compressed = uc.mem_read_as_vec(source, source_size as usize)?;
    let (output, consumed) = decompress_raw(&compressed, lc, lp, pb, capacity as usize)?;
    if output.len() as u64 >= output_limit {
        return Err(error("output limited decoding requires emulation"));
    }
    let consumed = consumed as u64;
    if spans
        .iter()
        .any(|write| overlaps(*write, span(source, consumed)))
    {
        return Err(error("decoder output overlaps compressed input"));
    }
    if overlaps(span(state, state_size), frame) {
        return Err(error("decoder state overlaps call frame"));
    }
    if overlaps(span(source, consumed), frame) {
        return Err(error("compressed input overlaps call frame"));
    }
    uc.mem_write(destination, &output)?;
    write_ptr(uc, arch, input_processed, consumed)?;
    write_ptr(uc, arch, output_processed, output.len() as u64)?;
    uc.reg_write(arch.ax, 0)?;
    uc.reg_write(arch.sp, sp + arch.ptr)?;
    uc.reg_write(arch.ip, return_address)?;
    return Ok(Decompression {
        decoder: candidate.address,
        source,
        destination,
        compressed_size: consumed,
        uncompressed_size: output.len() as u64,
        section: section_name.clone(),
        properties: LzmaProperties { lc, lp, pb },
        return_address,
    });
}

pub struct DecoderAccelerator {
    convention: &'static Convention,
    pub candidates: BTreeMap<u64, Decoder>,
    validated: HashSet<u64>,
    pub rejected: Vec<(u64, String)>,
    reported: HashSet<u64>,
}

impl DecoderAccelerator {
    pub fn new(pe: &Pe, sites: &[LzmaSite], convention: &'static Convention) -> DecoderAccelerator {
        return DecoderAccelerator {
            convention,
            candidates: discover_decoders(pe, sites, convention),
            validated: HashSet::new(),
            rejected: Vec::new(),
            reported: HashSet::new(),
        };
    }

    pub fn try_decode<D>(
        &mut self,
        uc: &mut Engine<D>,
        address: u64,
        image_start: u64,
        image_end: u64,
        destination_ranges: &[(u64, u64, String)],
    ) -> (Option<Decompression>, Option<String>) {
        if self.rejected.iter().any(|(known, _)| *known == address) {
            return (None, None);
        }
        let Some(candidate) = self.candidates.get(&address) else {
            return (None, None);
        };
        if !self.validated.contains(&address) {
            if let Err(Error(reason)) = validate_decoder(candidate, self.convention) {
                self.rejected.push((address, reason.clone()));
                return (None, Some(reason));
            }
            self.validated.insert(address);
        }
        return match decode_call(
            uc,
            self.convention,
            candidate,
            image_start,
            image_end,
            destination_ranges,
        ) {
            Ok(details) => (Some(details), None),
            Err(Error(reason)) => {
                if self.reported.insert(address) {
                    return (None, Some(reason));
                }
                (None, None)
            }
        };
    }
}
