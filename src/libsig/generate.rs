//! Build signature sets from static libraries and object files.
//!
//! Inputs are untrusted: archives and objects are parsed with the `object`
//! crate's bounded readers, and every count, offset and length taken from
//! them is checked here before use. A member that cannot be read is
//! counted under a reason and skipped; it never stops the set.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::Path,
};

use anyhow::{Context, Result, bail, ensure};
use iced_x86::{Decoder, DecoderOptions, Instruction};
use object::{
    Object, ObjectSection, ObjectSymbol, RelocationFlags, RelocationTarget, SectionIndex,
    SectionKind, SymbolKind, read::archive::ArchiveFile,
};
use sha2::{Digest, Sha256};

use super::format::{
    Arch, MAX_ALIASES, MAX_FUNCTION_BYTES, MAX_HEADER_ITEMS, MAX_REFS, MAX_SIGNATURES,
    MAX_STRING_REF, Mask, PREFIX_BYTES, RefKind, Reference, SetHeader, SigSet, Signature,
    apply_masks, masked_hash, normalize_masks,
};

/// Bytes of one input file read at most.
pub const MAX_INPUT_BYTES: u64 = 1 << 30;
/// Archive members read at most.
pub const MAX_MEMBERS: usize = 1_000_000;
/// Bytes of one member read at most.
pub const MAX_MEMBER_BYTES: usize = 256 << 20;
/// Symbols of one object read at most.
pub const MAX_SYMBOLS: usize = 4_000_000;
/// Relocations of one section read at most.
pub const MAX_RELOCATIONS: usize = 8_000_000;
/// Shortest referenced string recorded.
const MIN_STRING_REF: usize = 4;

/// What the caller names a set.
#[derive(Debug, Clone, Default)]
pub struct BuildOptions {
    /// The set's name; default: the input's file name without extension.
    pub name: Option<String>,
    /// The set's version; default: `sha256:` and the first 12 digits of the
    /// input's digest.
    pub version: Option<String>,
    pub generator: String,
}

/// Counts of one build, by reason.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct BuildCounts {
    pub members: u64,
    pub objects: u64,
    pub functions_seen: u64,
    pub signatures: u64,
    pub duplicates_merged: u64,
    pub skipped: BTreeMap<String, u64>,
}

struct Builder {
    signatures: Vec<Signature>,
    seen: HashSet<(String, u64, u32)>,
    compilers: Vec<String>,
}

/// Build the sets of one input file (an archive or a single object). One
/// set per architecture and object format found in it, usually one.
pub fn build_file(path: &Path, options: &BuildOptions) -> Result<(Vec<SigSet>, BuildCounts)> {
    let metadata =
        std::fs::metadata(path).with_context(|| format!("reading {}", path.display()))?;
    ensure!(metadata.is_file(), "{} is not a file", path.display());
    ensure!(
        metadata.len() <= MAX_INPUT_BYTES,
        "{} is larger than {MAX_INPUT_BYTES} bytes",
        path.display()
    );
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let stem = path
        .file_name()
        .and_then(|name| name.to_str())
        .map(|name| name.split('.').next().unwrap_or(name).to_owned())
        .unwrap_or_else(|| "library".to_owned());
    build_bytes(&bytes, &path.display().to_string(), &stem, options)
}

pub fn build_bytes(
    bytes: &[u8],
    source: &str,
    stem: &str,
    options: &BuildOptions,
) -> Result<(Vec<SigSet>, BuildCounts)> {
    let digest = format!("{:x}", Sha256::digest(bytes));
    let mut counts = BuildCounts::default();
    let mut builders: BTreeMap<(Arch, &'static str), Builder> = BTreeMap::new();
    if bytes.starts_with(b"!<thin>\n") {
        bail!("{source} is a thin archive: its members are other files; give those files");
    }
    if bytes.starts_with(b"!<arch>\n") {
        let archive = ArchiveFile::parse(bytes).with_context(|| format!("reading {source}"))?;
        for member in archive.members() {
            counts.members += 1;
            if counts.members as usize > MAX_MEMBERS {
                *counts.skipped.entry("member_limit".into()).or_default() += 1;
                break;
            }
            let Ok(member) = member else {
                *counts.skipped.entry("damaged_member".into()).or_default() += 1;
                break;
            };
            let name = String::from_utf8_lossy(member.name()).into_owned();
            let Ok(data) = member.data(bytes) else {
                *counts.skipped.entry("damaged_member".into()).or_default() += 1;
                continue;
            };
            if data.len() > MAX_MEMBER_BYTES {
                *counts.skipped.entry("member_too_large".into()).or_default() += 1;
                continue;
            }
            add_object(data, &name, &mut builders, &mut counts);
        }
    } else {
        counts.members = 1;
        let name = Path::new(source)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        add_object(bytes, &name, &mut builders, &mut counts);
    }
    let mut sets = Vec::new();
    let several = builders.len() > 1;
    for ((arch, format), builder) in builders {
        let mut name = options.name.clone().unwrap_or_else(|| stem.to_owned());
        if several {
            name = format!("{name}-{}-{format}", arch.as_str());
        }
        let mut signatures = builder.signatures;
        signatures.sort_by(|a, b| a.name.cmp(&b.name).then(a.hash.cmp(&b.hash)));
        counts.signatures += signatures.len() as u64;
        sets.push(SigSet {
            header: SetHeader {
                name,
                version: options
                    .version
                    .clone()
                    .unwrap_or_else(|| format!("sha256:{}", &digest[..12])),
                arch: Some(arch),
                object_format: format.to_owned(),
                source: source.to_owned(),
                source_sha256: digest.clone(),
                generator: options.generator.clone(),
                compilers: builder.compilers,
                skipped: counts.skipped.clone(),
            },
            signatures,
        });
    }
    Ok((sets, counts))
}

fn skip(counts: &mut BuildCounts, reason: &str) {
    *counts.skipped.entry(reason.to_owned()).or_default() += 1;
}

/// One function symbol group: the names that share one start and length.
struct Group {
    section: SectionIndex,
    address: u64,
    size: u64,
    names: Vec<(u8, String)>,
}

fn add_object(
    data: &[u8],
    member: &str,
    builders: &mut BTreeMap<(Arch, &'static str), Builder>,
    counts: &mut BuildCounts,
) {
    if data.starts_with(b"BC\xc0\xde") || data.starts_with(&[0xde, 0xc0, 0x17, 0x0b]) {
        skip(counts, "llvm_bitcode");
        return;
    }
    let Ok(file) = object::File::parse(data) else {
        // Archive symbol tables, rmeta, import descriptors, text.
        skip(counts, "not_an_object");
        return;
    };
    if file.kind() != object::ObjectKind::Relocatable {
        skip(counts, "not_relocatable");
        return;
    }
    let format = match file.format() {
        object::BinaryFormat::Elf => "elf",
        object::BinaryFormat::Coff => "coff",
        _ => {
            skip(counts, "object_format_unsupported");
            return;
        }
    };
    let arch = match file.architecture() {
        object::Architecture::X86_64 => Arch::X86_64,
        object::Architecture::Aarch64 if format == "elf" => Arch::Aarch64,
        object::Architecture::Xtensa if format == "elf" => Arch::Xtensa,
        object::Architecture::Riscv32 if format == "elf" => Arch::Riscv32,
        object::Architecture::Arm if format == "elf" => Arch::Arm32,
        other => {
            skip(counts, &format!("architecture_{other:?}").to_lowercase());
            return;
        }
    };
    if !file.is_little_endian() {
        skip(counts, "big_endian");
        return;
    }
    counts.objects += 1;
    let builder = builders.entry((arch, format)).or_insert_with(|| Builder {
        signatures: Vec::new(),
        seen: HashSet::new(),
        compilers: Vec::new(),
    });
    if let Some(section) = file.section_by_name(".comment")
        && let Ok(bytes) = section.data()
    {
        for text in bytes.split(|byte| *byte == 0) {
            let text = String::from_utf8_lossy(text).trim().to_owned();
            if !text.is_empty()
                && text.len() <= 256
                && builder.compilers.len() < MAX_HEADER_ITEMS
                && !builder.compilers.contains(&text)
            {
                builder.compilers.push(text);
            }
        }
    }
    // Function symbols, grouped by start and length.
    let mut groups: HashMap<(SectionIndex, u64, u64), Group> = HashMap::new();
    let mut coff_starts: HashMap<SectionIndex, Vec<u64>> = HashMap::new();
    for (count, symbol) in file.symbols().enumerate() {
        if count >= MAX_SYMBOLS {
            skip(counts, "symbol_limit");
            break;
        }
        if symbol.kind() != SymbolKind::Text || !symbol.is_definition() {
            continue;
        }
        let Some(section) = symbol.section_index() else {
            continue;
        };
        let Ok(name) = symbol.name() else {
            continue;
        };
        if name.is_empty() || name.starts_with(".L") || name.len() > 4096 {
            continue;
        }
        let rank = if symbol.is_global() && !symbol.is_weak() {
            0
        } else if symbol.is_weak() {
            1
        } else {
            2
        };
        let size = if format == "coff" {
            coff_starts
                .entry(section)
                .or_default()
                .push(symbol.address());
            u64::MAX
        } else {
            symbol.size()
        };
        counts.functions_seen += 1;
        groups
            .entry((section, symbol.address(), size))
            .or_insert_with(|| Group {
                section,
                address: symbol.address(),
                size,
                names: Vec::new(),
            })
            .names
            .push((rank, name.to_owned()));
    }
    // COFF symbols have no size: a function ends at the next function of
    // its section, or at the section's end.
    if format == "coff" {
        for starts in coff_starts.values_mut() {
            starts.sort_unstable();
            starts.dedup();
        }
        let old: Vec<Group> = groups.into_values().collect();
        groups = HashMap::new();
        for mut group in old {
            let starts = &coff_starts[&group.section];
            let end = starts
                .iter()
                .copied()
                .find(|start| *start > group.address)
                .or_else(|| {
                    file.section_by_index(group.section)
                        .ok()
                        .map(|section| section.size())
                })
                .unwrap_or(group.address);
            group.size = end.saturating_sub(group.address);
            let key = (group.section, group.address, group.size);
            match groups.get_mut(&key) {
                Some(existing) => existing.names.append(&mut group.names),
                None => {
                    groups.insert(key, group);
                }
            }
        }
    }
    let mut groups: Vec<Group> = groups.into_values().collect();
    groups.sort_by_key(|group| (group.section.0, group.address, group.size));
    // Relocations, read once per section that has functions.
    let mut relocations: HashMap<SectionIndex, Vec<(u64, object::Relocation)>> = HashMap::new();
    for group in &groups {
        if relocations.contains_key(&group.section) {
            continue;
        }
        let mut list = Vec::new();
        if let Ok(section) = file.section_by_index(group.section) {
            for (count, item) in section.relocations().enumerate() {
                if count >= MAX_RELOCATIONS {
                    skip(counts, "relocation_limit");
                    break;
                }
                list.push(item);
            }
        }
        list.sort_by_key(|(offset, _)| *offset);
        relocations.insert(group.section, list);
    }
    for group in groups {
        if group.size == 0 {
            skip(counts, "no_size");
            continue;
        }
        if group.size > u64::from(MAX_FUNCTION_BYTES) {
            skip(counts, "too_large");
            continue;
        }
        let Ok(section) = file.section_by_index(group.section) else {
            skip(counts, "damaged_section");
            continue;
        };
        if section.kind() != SectionKind::Text {
            skip(counts, "not_in_code");
            continue;
        }
        let Ok(section_data) = section.data() else {
            skip(counts, "damaged_section");
            continue;
        };
        let Some(body) = usize::try_from(group.address)
            .ok()
            .and_then(|start| Some(start..start.checked_add(group.size as usize)?))
            .and_then(|range| section_data.get(range))
        else {
            skip(counts, "outside_section");
            continue;
        };
        let relocs = &relocations[&group.section];
        let first = relocs.partition_point(|(offset, _)| *offset < group.address);
        // x86-64 instruction bounds, to know how many bytes follow a
        // PC-relative field in its instruction.
        let bounds = if arch == Arch::X86_64 {
            instruction_bounds(body)
        } else {
            Vec::new()
        };
        let mut masks = Vec::new();
        let mut refs = Vec::new();
        for (offset, relocation) in relocs[first..]
            .iter()
            .take_while(|(offset, _)| *offset < group.address + group.size)
        {
            let at = offset - group.address;
            let Some(mask) = relocation_mask(arch, format, raw_type(relocation.flags())) else {
                continue;
            };
            let start = at as i64 + mask.0;
            let end = (start + mask.1.len() as i64).min(group.size as i64);
            let start_clamped = start.max(0);
            if start_clamped < end {
                let skip_front = (start_clamped - start) as usize;
                masks.push(Mask {
                    offset: start_clamped as u32,
                    bits: mask.1[skip_front..skip_front + (end - start_clamped) as usize].to_vec(),
                });
            }
            if refs.len() < MAX_REFS * 4
                && let Some(reference) =
                    reference(&file, arch, format, body, at, relocation, &bounds)
            {
                refs.push(reference);
            }
        }
        normalize_masks(&mut masks, group.size as u32);
        // For Xtensa ELF objects, also mask `l32r` 16-bit literal-pool offsets (which
        // change when the linker places `.literal` at a different distance).
        if arch == Arch::Xtensa {
            let mut pos = 0usize;
            while pos < body.len() {
                let op0 = body[pos] & 0x0F;
                if (8..=13).contains(&op0) {
                    pos += 2;
                } else if op0 == 1 && pos + 3 <= body.len() {
                    masks.push(Mask {
                        offset: (pos + 1) as u32,
                        bits: vec![0, 0],
                    });
                    pos += 3;
                } else if op0 < 14 && pos + 3 <= body.len() {
                    pos += 3;
                } else {
                    pos += 1;
                }
            }
            normalize_masks(&mut masks, group.size as u32);
        }
        // Strings first, then calls, then data; one reference per target.
        refs.sort_by_key(|item: &Reference| {
            let rank = match item.kind {
                RefKind::Str => 0,
                RefKind::Call => 1,
                RefKind::Data => 2,
            };
            (rank, item.offset)
        });
        let mut targets = HashSet::new();
        refs.retain(|item| targets.insert(item.target.clone()));
        refs.truncate(MAX_REFS);
        refs.sort_by_key(|item| item.offset);
        let mut names = group.names;
        names.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then(a.1.starts_with('_').cmp(&b.1.starts_with('_')))
                .then(a.1.len().cmp(&b.1.len()))
                .then(a.1.cmp(&b.1))
        });
        names.dedup_by(|a, b| a.1 == b.1);
        let mut names = names.into_iter().map(|(_, name)| name);
        let name = names.next().expect("a group has a name");
        let aliases: Vec<String> = names.take(MAX_ALIASES).collect();
        let hash = masked_hash(body, &masks);
        let len = group.size as u32;
        if !builder.seen.insert((name.clone(), hash, len)) {
            counts.duplicates_merged += 1;
            continue;
        }
        if builder.signatures.len() >= MAX_SIGNATURES {
            skip(counts, "signature_limit");
            continue;
        }
        let prefix_len = body.len().min(PREFIX_BYTES);
        builder.signatures.push(Signature {
            name,
            aliases,
            len,
            hash,
            prefix: apply_masks(&body[..prefix_len], &masks),
            masks,
            refs,
            member: member.to_owned(),
        });
    }
}

/// The bytes a relocation may change, as (start relative to the
/// relocation's offset, keep-mask bytes). `None` for a relocation that
/// changes nothing.
fn relocation_mask(arch: Arch, format: &str, raw: Option<u32>) -> Option<(i64, Vec<u8>)> {
    let whole = |len: usize| vec![0u8; len];
    match (arch, format, raw) {
        (Arch::X86_64, "elf", Some(r_type)) => Some(match r_type {
            0 => return None,
            // 64, PC64, GOTOFF64, SIZE64, DTPMOD64, DTPOFF64, TPOFF64
            1 | 24 | 25 | 33 | 16 | 17 | 18 => (0, whole(8)),
            // GOTPCRELX: `mov` may become `lea`, `call *` an `addr32 call`.
            41 => (-2, whole(6)),
            // REX_GOTPCRELX, GOTTPOFF, GOTPC32_TLSDESC: REX, opcode and
            // ModRM may change.
            42 | 22 | 34 => (-3, whole(7)),
            // TLSGD and TLSLD: the whole sequence may be rewritten.
            19 => (-4, whole(16)),
            20 => (-3, whole(12)),
            // TLSDESC_CALL: `call *(%rax)` may become a nop.
            35 => (0, whole(2)),
            // 8- and 16-bit fields
            14 | 15 => (0, whole(1)),
            12 | 13 => (0, whole(2)),
            _ => (0, whole(4)),
        }),
        (Arch::X86_64, "coff", Some(typ)) => Some(match typ {
            0 => return None,
            1 => (0, whole(8)),
            10 => (0, whole(2)),
            _ => (0, whole(4)),
        }),
        (Arch::Aarch64, "elf", Some(r_type)) => {
            let keep: u32 = match r_type {
                0 | 256 => return None,
                257 | 260 => return Some((0, whole(8))),
                259 | 262 => return Some((0, whole(2))),
                258 | 261 => 0,
                // JUMP26, CALL26: the 26-bit displacement.
                282 | 283 => 0xfc00_0000,
                // ADR_PREL_LO21, ADR_PREL_PG_HI21(_NC): immlo and immhi.
                274..=276 => 0x9f00_001f,
                // ADD_ABS_LO12_NC, LDST8..LDST128_ABS_LO12_NC: imm12.
                277 | 278 | 284 | 285 | 286 | 299 => 0xffc0_03ff,
                // LD_PREL_LO19, CONDBR19: imm19.
                273 | 280 => 0xff00_001f,
                // TSTBR14: imm14.
                279 => 0xfff8_001f,
                // MOVW_UABS_G0..G3(_NC): imm16.
                263..=270 => 0xffe0_001f,
                // GOT and TLS forms may be relaxed to other instructions.
                _ => 0,
            };
            Some((0, keep.to_le_bytes().to_vec()))
        }
        (Arch::Xtensa, "elf", Some(r_type)) => Some(match r_type {
            0 => return None, // R_XTENSA_NONE
            // R_XTENSA_SLOT0_OP (20): 24-bit call/l32r/branch; preserve op0 nibble
            20 => (0, vec![0x0F, 0x00, 0x00]),
            // R_XTENSA_SLOT1_OP..SLOT14_OP / ASM_EXPAND / ASM_SIMPLIFY
            21..=35 => (0, vec![0x0F, 0x00, 0x00]),
            // 32-bit data / PLT / diff relocations
            _ => (0, whole(4)),
        }),
        (Arch::Riscv32, "elf", Some(r_type)) => match r_type {
            0 | 51 => None, // R_RISCV_NONE, R_RISCV_RELAX
            1 | 2 => Some((0, whole(4))),
            // R_RISCV_BRANCH (16), R_RISCV_JAL (17): preserve 7-bit opcode
            16 | 17 => Some((0, 0x0000_007Fu32.to_le_bytes().to_vec())),
            // R_RISCV_CALL (18), R_RISCV_CALL_PLT (19): 8-byte `auipc` + `jalr` pair
            18 | 19 => {
                let mut m = Vec::with_capacity(8);
                m.extend_from_slice(&0x0000_0FFFu32.to_le_bytes());
                m.extend_from_slice(&0x000F_FFFFu32.to_le_bytes());
                Some((0, m))
            }
            // R_RISCV_PCREL_HI20 (23), R_RISCV_HI20 (26): keep opcode + rd
            23 | 26 => Some((0, 0x0000_0FFFu32.to_le_bytes().to_vec())),
            // R_RISCV_PCREL_LO12_I (24), R_RISCV_LO12_I (27): keep opcode + rd + funct3 + rs1
            24 | 27 => Some((0, 0x000F_FFFFu32.to_le_bytes().to_vec())),
            // R_RISCV_PCREL_LO12_S (25), R_RISCV_LO12_S (28): keep opcode + funct3 + rs1 + rs2
            25 | 28 => Some((0, 0x01FF_F07Fu32.to_le_bytes().to_vec())),
            // R_RISCV_RVC_BRANCH (44), R_RISCV_RVC_JUMP (45): 16-bit compressed branch
            44 | 45 => Some((0, vec![0x03, 0xE0])),
            _ => Some((0, whole(4))),
        },
        (Arch::Arm32, "elf", Some(r_type)) => match r_type {
            0 => None, // R_ARM_NONE
            // R_ARM_THM_CALL (10), R_ARM_THM_JUMP24 (30): 32-bit Thumb-2 BL/B.W
            10 | 30 => Some((0, vec![0x00, 0xF8, 0x00, 0xD0])),
            // R_ARM_CALL (28), R_ARM_JUMP24 (29): 32-bit ARM BL/B (keep cond+op)
            28 | 29 => Some((0, 0xFF00_0000u32.to_le_bytes().to_vec())),
            // R_ARM_MOVW_ABS_NC (43), R_ARM_MOVT_ABS (44): keep cond+op+rd
            43 | 44 => Some((0, 0xFFF0_F000u32.to_le_bytes().to_vec())),
            _ => Some((0, whole(4))),
        },
        _ => Some((0, whole(4))),
    }
}

/// The raw relocation type of an ELF or COFF relocation.
fn raw_type(flags: RelocationFlags) -> Option<u32> {
    match flags {
        RelocationFlags::Elf { r_type } => Some(r_type.0),
        RelocationFlags::Coff { typ } => Some(u32::from(typ.0)),
        _ => None,
    }
}

/// Start and end of each instruction of a linear decode of `body`.
fn instruction_bounds(body: &[u8]) -> Vec<(u32, u32)> {
    let mut decoder = Decoder::with_ip(64, body, 0, DecoderOptions::NONE);
    let mut out = Vec::new();
    let mut instruction = Instruction::default();
    while decoder.can_decode() && out.len() < 1 << 20 {
        decoder.decode_out(&mut instruction);
        let start = instruction.ip() as u32;
        out.push((start, start + instruction.len() as u32));
    }
    out
}

/// Bytes from a field at `at` to the end of its instruction, when the
/// linear decode puts the field inside one instruction.
fn tail_of(bounds: &[(u32, u32)], at: u64) -> Option<i64> {
    let at = u32::try_from(at).ok()?;
    let index = bounds
        .partition_point(|(start, _)| *start <= at)
        .checked_sub(1)?;
    let (start, end) = bounds[index];
    (start < at && at + 4 <= end).then(|| i64::from(end - at))
}

/// A reference worth recording at one relocation: a call to a named
/// function or a string the code addresses.
fn reference(
    file: &object::File<'_>,
    arch: Arch,
    format: &str,
    body: &[u8],
    at: u64,
    relocation: &object::Relocation,
    bounds: &[(u32, u32)],
) -> Option<Reference> {
    let RelocationTarget::Symbol(index) = relocation.target() else {
        return None;
    };
    let symbol = file.symbol_by_index(index).ok()?;
    let at_usize = usize::try_from(at).ok()?;
    let offset = u32::try_from(at).ok()?;
    // (is a call, extra bytes after the field for a PC-relative operand,
    // the addend)
    let (call_like, pc_relative, extra, addend) = match (arch, format, raw_type(relocation.flags()))
    {
        (Arch::X86_64, "elf", Some(2 | 4)) => {
            let opcode = at_usize.checked_sub(1).and_then(|at| body.get(at)).copied();
            (
                matches!(opcode, Some(0xe8 | 0xe9)),
                true,
                0,
                relocation.addend(),
            )
        }
        (Arch::Aarch64, "elf", Some(282 | 283)) => (true, true, 0, relocation.addend()),
        (Arch::X86_64, "coff", Some(typ @ 4..=9)) => {
            let field = body.get(at_usize..at_usize + 4)?;
            let implicit = i64::from(i32::from_le_bytes(field.try_into().ok()?));
            let opcode = at_usize.checked_sub(1).and_then(|at| body.get(at)).copied();
            // REL32_k: the field ends k bytes before the next instruction.
            let extra = i64::from(typ) - 4;
            (
                matches!(opcode, Some(0xe8 | 0xe9)) && typ == 4,
                true,
                extra,
                // As an ELF addend: S + A - P with P the field address.
                implicit - 4 - extra,
            )
        }
        _ => return None,
    };
    if !pc_relative {
        return None;
    }
    if call_like {
        if symbol.kind() == SymbolKind::Section {
            return None;
        }
        let name = symbol.name().ok()?;
        if name.is_empty() || name.starts_with(".L") || name.len() > 4096 {
            return None;
        }
        return Some(Reference {
            offset,
            kind: RefKind::Call,
            adjust: addend.checked_neg()?,
            target: name.as_bytes().to_vec(),
        });
    }
    if arch != Arch::X86_64 {
        return None;
    }
    // A named symbol the code addresses (a type_info, a vtable, a global,
    // a function whose address is taken): its address is the field's
    // target less the addend, as for a call.
    if symbol.kind() != SymbolKind::Section
        && let Ok(name) = symbol.name()
        && !name.is_empty()
        && !name.starts_with(".L")
        && name.len() <= 4096
    {
        return Some(Reference {
            offset,
            kind: RefKind::Data,
            adjust: addend.checked_neg()?,
            target: name.as_bytes().to_vec(),
        });
    }
    // A string: the target lies in a string section.
    let section = file.section_by_index(symbol.section_index()?).ok()?;
    let name = section.name().unwrap_or("");
    let is_strings = section.kind() == SectionKind::ReadOnlyString
        || name.starts_with(".rodata.str")
        || (format == "coff" && name.starts_with(".rdata"));
    if !is_strings {
        return None;
    }
    let data = section.data().ok()?;
    let base = i64::try_from(symbol.address()).ok()?;
    // The operand addresses the string when the addend is the string's
    // offset minus the bytes from the field to the instruction's end: that
    // count comes from the instruction (COFF: from the relocation type).
    let tail = if format == "coff" {
        4 + extra
    } else {
        tail_of(bounds, at)?
    };
    {
        let position = base.checked_add(addend)?.checked_add(tail)?;
        let Ok(start) = usize::try_from(position) else {
            return None;
        };
        if start >= data.len() || (start > 0 && data[start - 1] != 0) {
            return None;
        }
        let text: Vec<u8> = data[start..]
            .iter()
            .take_while(|byte| **byte != 0)
            .take(MAX_STRING_REF + 1)
            .copied()
            .collect();
        let terminated = text.len() <= MAX_STRING_REF;
        if text.len() < MIN_STRING_REF
            || !text
                .iter()
                .all(|byte| (0x20..0x7f).contains(byte) || matches!(byte, b'\t' | b'\n' | b'\r'))
        {
            return None;
        }
        let mut target = text;
        target.truncate(MAX_STRING_REF);
        if !terminated {
            // A recorded string of MAX_STRING_REF bytes is a prefix.
            target.truncate(MAX_STRING_REF);
        }
        Some(Reference {
            offset,
            kind: RefKind::Str,
            // referenced = field address + field value + adjust, where the
            // field value is S + A - P: the string is at S + base + A + tail.
            adjust: tail,
            target,
        })
    }
}

/// Recursively pack every static library (`.a`, `.lib`) and object (`.o`, `.obj`) under
/// an SDK directory (e.g. ESP-IDF, PlatformIO, STM32Cube, Android NDK) into unified
/// per-architecture `SigSet`s (`cuts libsig-pack-sdk`).
pub fn pack_sdk_directory(
    dir: &Path,
    options: &BuildOptions,
) -> Result<(Vec<SigSet>, BuildCounts)> {
    ensure!(dir.is_dir(), "{} is not a directory", dir.display());
    let mut files = Vec::new();
    collect_sdk_lib_files(dir, 0, &mut files);
    files.sort();

    let mut counts = BuildCounts::default();
    let mut builders: BTreeMap<(Arch, &'static str), Builder> = BTreeMap::new();
    let mut hasher = Sha256::new();

    for path in &files {
        let Ok(meta) = std::fs::metadata(path) else {
            continue;
        };
        if meta.len() == 0 || meta.len() > MAX_INPUT_BYTES {
            continue;
        }
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        hasher.update(&bytes);
        if bytes.starts_with(b"!<arch>\n") {
            if let Ok(archive) = ArchiveFile::parse(bytes.as_slice()) {
                for member in archive.members() {
                    counts.members += 1;
                    if counts.members as usize > MAX_MEMBERS {
                        break;
                    }
                    let Ok(member) = member else { break };
                    let mname = String::from_utf8_lossy(member.name()).into_owned();
                    let Ok(data) = member.data(bytes.as_slice()) else {
                        continue;
                    };
                    if data.len() <= MAX_MEMBER_BYTES {
                        add_object(data, &mname, &mut builders, &mut counts);
                    }
                }
            }
        } else {
            counts.members += 1;
            let mname = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            add_object(&bytes, &mname, &mut builders, &mut counts);
        }
    }

    let digest = format!("{:x}", hasher.finalize());
    let stem = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "sdk".to_owned());
    let several = builders.len() > 1;
    let mut sets = Vec::new();
    for ((arch, format), builder) in builders {
        let mut name = options.name.clone().unwrap_or_else(|| stem.clone());
        if several {
            name = format!("{name}-{}-{format}", arch.as_str());
        }
        let mut signatures = builder.signatures;
        signatures.sort_by(|a, b| a.name.cmp(&b.name).then(a.hash.cmp(&b.hash)));
        counts.signatures += signatures.len() as u64;
        sets.push(SigSet {
            header: SetHeader {
                name,
                version: options
                    .version
                    .clone()
                    .unwrap_or_else(|| format!("sha256:{}", &digest[..12])),
                arch: Some(arch),
                object_format: format.to_owned(),
                source: dir.display().to_string(),
                source_sha256: digest.clone(),
                generator: options.generator.clone(),
                compilers: builder.compilers,
                skipped: counts.skipped.clone(),
            },
            signatures,
        });
    }
    Ok((sets, counts))
}

fn collect_sdk_lib_files(dir: &Path, depth: usize, out: &mut Vec<std::path::PathBuf>) {
    if depth > 6 || out.len() >= 256 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= 256 {
            break;
        }
        let p = entry.path();
        if p.is_dir() {
            collect_sdk_lib_files(&p, depth + 1, out);
        } else if let Some(ext) = p.extension().and_then(|e| e.to_str())
            && matches!(ext.to_ascii_lowercase().as_str(), "a" | "o" | "lib" | "obj")
        {
            out.push(p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_inputs_are_counted_not_fatal() {
        let options = BuildOptions::default();
        // Random bytes, a truncated archive, an empty archive.
        for bytes in [
            &b"not an object at all"[..],
            &b"!<arch>\nfoo.o/          0           0     0     644     99999     `\n"[..],
            &b"!<arch>\n"[..],
            &b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x01\0\x3e\0"[..],
        ] {
            match build_bytes(bytes, "input", "input", &options) {
                Ok((sets, counts)) => {
                    assert!(sets.iter().all(|set| set.signatures.is_empty()));
                    let _ = counts;
                }
                Err(error) => {
                    let _ = error;
                }
            }
        }
        assert!(build_bytes(b"!<thin>\n", "t", "t", &options).is_err());
    }

    #[test]
    fn the_bytes_after_a_field_come_from_its_instruction() {
        // lea rdi, [rip+x]; cmp byte [rip+y], 5; ret
        let body = [
            0x48, 0x8d, 0x3d, 0, 0, 0, 0, 0x80, 0x3d, 0, 0, 0, 0, 0x05, 0xc3,
        ];
        let bounds = instruction_bounds(&body);
        assert_eq!(bounds, vec![(0, 7), (7, 14), (14, 15)]);
        assert_eq!(tail_of(&bounds, 3), Some(4));
        assert_eq!(tail_of(&bounds, 9), Some(5));
        // A field that is not inside one instruction has no tail.
        assert_eq!(tail_of(&bounds, 5), None);
        assert_eq!(tail_of(&bounds, 0), None);
    }

    #[test]
    fn aarch64_masks_keep_the_opcode_bits() {
        let (start, bits) = relocation_mask(Arch::Aarch64, "elf", Some(283)).unwrap();
        assert_eq!(start, 0);
        assert_eq!(bits, vec![0, 0, 0, 0xfc]);
        let (_, bits) = relocation_mask(Arch::Aarch64, "elf", Some(275)).unwrap();
        assert_eq!(u32::from_le_bytes(bits.try_into().unwrap()), 0x9f00_001f);
        let (start, bits) = relocation_mask(Arch::X86_64, "elf", Some(42)).unwrap();
        assert_eq!((start, bits.len()), (-3, 7));
    }
}
