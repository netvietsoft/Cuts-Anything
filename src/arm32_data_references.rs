//! Static data-reference tracking for A32 (ARM) and Thumb / Thumb-2 code.
//!
//! Resolves:
//! - Literal-pool loads `LDR Rt, [PC, #+-imm]` (16-bit Thumb, 32-bit Thumb-2, A32)
//! - Direct `ADR` / `ADR.W` (`ADD/SUB Rd, PC, #imm`)
//! - `MOVW` + `MOVT` 32-bit constants (absolute on fixed-base images, or PC-relative
//!   when paired with `ADD Rd, PC`)
//! - PIC PC-relative `LDR Rt, [PC, #imm]` ... `ADD Rd, PC` / `ADD.W Rd, Rn, PC` /
//!   `LDR Rt, [PC, +-Rm]`
//! - GOT-relative `LDR Rt, [Rgot, #imm]` / `LDR Rt, [Rgot, Rm]` slot dereferences
//!
//! PC-bias rules (ARMv7-A Architecture Reference Manual):
//! - A32: `PC = insn_va + 8` for all instructions.
//! - Thumb / Thumb-2 literal `LDR` and `ADR`: `PC = (insn_va + 4) & !3`.
//! - Thumb / Thumb-2 register-form `ADD Rdn, PC` / `ADD.W Rd, Rn, PC`:
//!   `PC = insn_va + 4` (unaligned — masking `& !3` shifts `2 mod 4` callsites
//!   by 2 bytes and misses exact `.rodata` addresses).

use std::path::Path;

use object::{Object, ObjectSection};

use crate::{arm32::ArmMode, image::Image};

const SCRATCH_WINDOW: u32 = 24;
const SAVED_WINDOW: u32 = 64;
const MAX_HITS_PER_STEP: usize = 2;

/// Kind of static data reference discovered at an ARM32 / Thumb-2 instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArmDataKind {
    Address,
    Read,
    Write,
}

/// One resolved data reference emitted by [`ArmRegTracker::step`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArmDataHit {
    pub kind: ArmDataKind,
    pub target: u64,
}

/// Up to two static data references from a single instruction (for example a
/// literal-pool `DataRead` plus its direct `DataAddress` pointer on a
/// fixed-base image, or a GOT slot `DataRead` plus its resolved `DataAddress`).
#[derive(Debug, Clone, Copy, Default)]
pub struct ArmDataHits {
    items: [Option<ArmDataHit>; MAX_HITS_PER_STEP],
    len: usize,
}

impl ArmDataHits {
    #[inline]
    fn push(&mut self, kind: ArmDataKind, target: u64) {
        if self.len < MAX_HITS_PER_STEP {
            self.items[self.len] = Some(ArmDataHit { kind, target });
            self.len += 1;
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = ArmDataHit> + '_ {
        self.items[..self.len].iter().copied().flatten()
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Mapped segment layout and GOT slot ranges for resolving ARM32 pointers.
#[derive(Debug, Clone, Default)]
pub struct ArmImageView {
    /// Sorted `(start, end)` file-backed mapped virtual address ranges.
    mapped: Vec<(u64, u64)>,
    /// True when no mapped segment starts below `0x8000` (non-PIC fixed-base
    /// image). On `0x0`-based PIC shared objects, literal pool words hold
    /// signed PC-relative offsets rather than absolute virtual addresses.
    fixed_base: bool,
    /// Known GOT / import-pointer section ranges whose 32-bit word contents
    /// may be dereferenced as relocated pointers.
    got_ranges: Vec<(u64, u64)>,
}

impl ArmImageView {
    pub fn from_image(image: &Image, snapshot_path: Option<&Path>) -> Self {
        let mut mapped: Vec<(u64, u64)> = image
            .info
            .segments
            .iter()
            .filter_map(|seg| {
                let size = seg.file_size.min(seg.memory_size);
                let end = seg.address.checked_add(size)?;
                (size != 0).then_some((seg.address, end))
            })
            .collect();
        mapped.sort_unstable();
        let fixed_base = mapped.first().is_some_and(|&(start, _)| start >= 0x8000);
        let mut got_ranges = Vec::new();
        for seg in &image.info.segments {
            if let Some(name) = seg.name.as_deref()
                && is_got_section_name(name)
                && let Some(end) = seg.address.checked_add(seg.file_size.min(seg.memory_size))
                && end > seg.address
            {
                got_ranges.push((seg.address, end));
            }
        }
        if let Some(path) = snapshot_path {
            collect_got_sections_from_file(path, &mut got_ranges);
        }
        got_ranges.sort_unstable();
        got_ranges.dedup();
        Self {
            mapped,
            fixed_base,
            got_ranges,
        }
    }

    pub fn from_ranges(mut mapped: Vec<(u64, u64)>, mut got_ranges: Vec<(u64, u64)>) -> Self {
        mapped.sort_unstable();
        got_ranges.sort_unstable();
        let fixed_base = mapped.first().is_some_and(|&(start, _)| start >= 0x8000);
        Self {
            mapped,
            fixed_base,
            got_ranges,
        }
    }

    pub fn is_mapped(&self, addr: u64) -> bool {
        if self.mapped.is_empty() {
            return true;
        }
        self.mapped
            .iter()
            .any(|&(start, end)| addr >= start && addr < end)
    }

    pub fn is_got_slot(&self, addr: u64) -> bool {
        self.got_ranges
            .iter()
            .any(|&(start, end)| addr >= start && addr < end)
    }

    pub fn fixed_base(&self) -> bool {
        self.fixed_base
    }
}

fn is_got_section_name(name: &str) -> bool {
    matches!(
        name,
        ".got"
            | ".got.plt"
            | ".data.rel.ro"
            | "__got"
            | "__la_symbol_ptr"
            | "__nl_symbol_ptr"
            | ".idata"
    )
}

fn collect_got_sections_from_file(path: &Path, out: &mut Vec<(u64, u64)>) {
    let Ok(file) = std::fs::File::open(path) else {
        return;
    };
    let cache = object::read::ReadCache::new(file);
    let Ok(obj) = object::File::parse(&cache) else {
        return;
    };
    for section in obj.sections() {
        let Ok(name) = section.name() else {
            continue;
        };
        if !is_got_section_name(name) {
            continue;
        }
        let start = section.address();
        if let Some(end) = start.checked_add(section.size())
            && end > start
        {
            out.push((start, end));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegVal {
    /// 32-bit word loaded from a literal pool (`LDR Rt, [PC, #+-imm]`).
    Literal(u32),
    /// Low 16 bits written by `MOVW`.
    MovwLo(u16),
    /// Full 32-bit constant built by `MOVW` + `MOVT`.
    Imm32(u32),
    /// Computed virtual address (`ADR`, `ADD Rd, PC`, `Addr +- off`).
    Addr(u32),
}

impl RegVal {
    fn as_offset(self) -> Option<u32> {
        match self {
            Self::Literal(v) | Self::Imm32(v) => Some(v),
            Self::MovwLo(lo) => Some(u32::from(lo)),
            Self::Addr(_) => None,
        }
    }

    fn as_addr(self) -> Option<u32> {
        match self {
            Self::Addr(a) => Some(a),
            Self::Literal(_) | Self::MovwLo(_) | Self::Imm32(_) => None,
        }
    }
}

/// Linear / block-scoped register tracker for ARM32 and Thumb-2 data references.
#[derive(Debug, Clone)]
pub struct ArmRegTracker {
    regs: [Option<(RegVal, u32)>; 16],
    step_count: u32,
}

impl Default for ArmRegTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ArmRegTracker {
    pub fn new() -> Self {
        Self {
            regs: [None; 16],
            step_count: 0,
        }
    }

    pub fn clear_all(&mut self) {
        self.regs = [None; 16];
    }

    pub fn clear_caller_saved(&mut self) {
        for r in [0usize, 1, 2, 3, 12, 14] {
            self.regs[r] = None;
        }
    }

    #[inline]
    fn set(&mut self, reg: usize, val: RegVal) {
        if reg < 13 || reg == 14 {
            self.regs[reg] = Some((val, self.step_count));
        }
    }

    #[inline]
    fn clear(&mut self, reg: usize) {
        if reg < 16 {
            self.regs[reg] = None;
        }
    }

    #[inline]
    fn get(&self, reg: usize) -> Option<RegVal> {
        if reg >= 16 || reg == 13 || reg == 15 {
            return None;
        }
        let (val, at) = self.regs[reg]?;
        let max_age = if (4..=11).contains(&reg) {
            SAVED_WINDOW
        } else {
            SCRATCH_WINDOW
        };
        (self.step_count.wrapping_sub(at) <= max_age).then_some(val)
    }

    #[inline]
    fn emit_got_deref(
        &self,
        slot: u64,
        view: &ArmImageView,
        read_u32: &mut dyn FnMut(u64) -> Option<u32>,
        hits: &mut ArmDataHits,
    ) -> Option<u32> {
        if !view.is_got_slot(slot) {
            return None;
        }
        let target = read_u32(slot)?;
        if target != 0 && view.is_mapped(u64::from(target)) {
            hits.push(ArmDataKind::Address, u64::from(target));
            return Some(target);
        }
        None
    }

    /// Analyze one decoded ARM32 or Thumb/Thumb-2 instruction at `pc`.
    /// `bytes` must contain the exact 2 or 4 instruction bytes (little-endian).
    pub fn step(
        &mut self,
        mode: ArmMode,
        pc: u64,
        bytes: &[u8],
        view: &ArmImageView,
        read_u32: &mut dyn FnMut(u64) -> Option<u32>,
    ) -> ArmDataHits {
        self.step_count = self.step_count.wrapping_add(1);
        let mut hits = ArmDataHits::default();
        let Ok(pc32) = u32::try_from(pc) else {
            self.clear_all();
            return hits;
        };
        match mode {
            ArmMode::Arm if bytes.len() >= 4 => {
                let word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                self.step_a32(pc32, word, view, read_u32, &mut hits);
            }
            ArmMode::Thumb if bytes.len() == 2 => {
                let hw = u16::from_le_bytes([bytes[0], bytes[1]]);
                self.step_thumb16(pc32, hw, view, read_u32, &mut hits);
            }
            ArmMode::Thumb if bytes.len() >= 4 => {
                let hw1 = u16::from_le_bytes([bytes[0], bytes[1]]);
                let hw2 = u16::from_le_bytes([bytes[2], bytes[3]]);
                self.step_thumb32(pc32, hw1, hw2, view, read_u32, &mut hits);
            }
            _ => {}
        }
        hits
    }

    fn step_thumb16(
        &mut self,
        pc: u32,
        hw: u16,
        view: &ArmImageView,
        read_u32: &mut dyn FnMut(u64) -> Option<u32>,
        hits: &mut ArmDataHits,
    ) {
        let pc_aligned = pc.wrapping_add(4) & !3;
        let pc_unaligned = pc.wrapping_add(4);

        // ADR Rd, label: 1010 0ddd imm8
        if hw & 0xf800 == 0xa000 {
            let rd = usize::from((hw >> 8) & 7);
            let imm = u32::from(hw & 0xff) << 2;
            let addr = pc_aligned.wrapping_add(imm);
            if view.is_mapped(u64::from(addr)) {
                hits.push(ArmDataKind::Address, u64::from(addr));
            }
            self.set(rd, RegVal::Addr(addr));
            return;
        }

        // LDR Rt, [PC, #imm8*4]: 0100 1ttt imm8
        if hw & 0xf800 == 0x4800 {
            let rt = usize::from((hw >> 8) & 7);
            let imm = u32::from(hw & 0xff) << 2;
            let lit_va = u64::from(pc_aligned.wrapping_add(imm));
            if view.is_mapped(lit_va) {
                hits.push(ArmDataKind::Read, lit_va);
            }
            if let Some(w) = read_u32(lit_va) {
                self.set(rt, RegVal::Literal(w));
                if view.fixed_base() && w != 0 && view.is_mapped(u64::from(w)) {
                    hits.push(ArmDataKind::Address, u64::from(w));
                }
            } else {
                self.clear(rt);
            }
            return;
        }

        // High register ADD Rdn, Rm (including ADD Rdn, PC): 0100 0100 D Rm Rd
        if hw & 0xff00 == 0x4400 {
            let rd = usize::from(((hw & 0x80) >> 4) | (hw & 7));
            let rm = usize::from((hw >> 3) & 0xf);
            if rd == 15 {
                self.clear_all();
                return;
            }
            if rm == 15 {
                if let Some(off) = self.get(rd).and_then(RegVal::as_offset) {
                    let addr = pc_unaligned.wrapping_add(off);
                    if view.is_mapped(u64::from(addr)) {
                        hits.push(ArmDataKind::Address, u64::from(addr));
                    }
                    self.set(rd, RegVal::Addr(addr));
                } else {
                    self.clear(rd);
                }
                return;
            }
            match (self.get(rd), self.get(rm)) {
                (Some(RegVal::Addr(base)), Some(off_v)) => {
                    if let Some(off) = off_v.as_offset() {
                        let addr = base.wrapping_add(off);
                        if view.is_mapped(u64::from(addr)) {
                            hits.push(ArmDataKind::Address, u64::from(addr));
                        }
                        self.set(rd, RegVal::Addr(addr));
                    } else {
                        self.clear(rd);
                    }
                }
                (Some(off_v), Some(RegVal::Addr(base))) => {
                    if let Some(off) = off_v.as_offset() {
                        let addr = base.wrapping_add(off);
                        if view.is_mapped(u64::from(addr)) {
                            hits.push(ArmDataKind::Address, u64::from(addr));
                        }
                        self.set(rd, RegVal::Addr(addr));
                    } else {
                        self.clear(rd);
                    }
                }
                _ => self.clear(rd),
            }
            return;
        }

        // MOV Rdn, Rm: 0100 0110 D Rm Rd
        if hw & 0xff00 == 0x4600 {
            let rd = usize::from(((hw & 0x80) >> 4) | (hw & 7));
            let rm = usize::from((hw >> 3) & 0xf);
            if rd == 15 {
                self.clear_all();
                return;
            }
            if let Some(v) = self.get(rm) {
                self.set(rd, v);
            } else {
                self.clear(rd);
            }
            return;
        }

        // BX Rm / BLX Rm: 0100 0111 L Rm 000
        if hw & 0xff00 == 0x4700 {
            if hw & 0x0080 != 0 {
                self.clear_caller_saved();
            } else {
                self.clear_all();
            }
            return;
        }

        // ADDS / SUBS imm3 (including MOV Rd, Rn = ADDS Rd, Rn, #0): 0001 11op imm3 Rn Rd
        if hw & 0xfc00 == 0x1c00 {
            let rd = usize::from(hw & 7);
            let rn = usize::from((hw >> 3) & 7);
            let imm3 = u32::from((hw >> 6) & 7);
            let is_sub = hw & 0x0200 != 0;
            if let Some(base) = self.get(rn).and_then(RegVal::as_addr) {
                let addr = if is_sub {
                    base.wrapping_sub(imm3)
                } else {
                    base.wrapping_add(imm3)
                };
                if imm3 != 0 && view.is_mapped(u64::from(addr)) {
                    hits.push(ArmDataKind::Address, u64::from(addr));
                }
                self.set(rd, RegVal::Addr(addr));
            } else if imm3 == 0 && !is_sub {
                if let Some(v) = self.get(rn) {
                    self.set(rd, v);
                } else {
                    self.clear(rd);
                }
            } else {
                self.clear(rd);
            }
            return;
        }

        // ADDS / SUBS Rdn, #imm8: 0011 op Rd imm8
        if hw & 0xf000 == 0x3000 {
            let rd = usize::from((hw >> 8) & 7);
            let imm8 = u32::from(hw & 0xff);
            let is_sub = hw & 0x0800 != 0;
            if let Some(base) = self.get(rd).and_then(RegVal::as_addr) {
                let addr = if is_sub {
                    base.wrapping_sub(imm8)
                } else {
                    base.wrapping_add(imm8)
                };
                if imm8 != 0 && view.is_mapped(u64::from(addr)) {
                    hits.push(ArmDataKind::Address, u64::from(addr));
                }
                self.set(rd, RegVal::Addr(addr));
            } else {
                self.clear(rd);
            }
            return;
        }

        // Load/store register offset: 0101 opc Rm Rn Rt
        if hw & 0xf000 == 0x5000 {
            let opc = (hw >> 9) & 7;
            let rm = usize::from((hw >> 6) & 7);
            let rn = usize::from((hw >> 3) & 7);
            let rt = usize::from(hw & 7);
            let is_store = opc <= 2;
            let is_word_load = opc == 4;
            let mut got_ptr = None;
            let resolved = match (self.get(rn), self.get(rm)) {
                (Some(RegVal::Addr(base)), Some(off_v)) => {
                    off_v.as_offset().map(|off| base.wrapping_add(off))
                }
                (Some(off_v), Some(RegVal::Addr(base))) => {
                    off_v.as_offset().map(|off| base.wrapping_add(off))
                }
                _ => None,
            };
            if let Some(slot32) = resolved {
                let slot = u64::from(slot32);
                if view.is_mapped(slot) {
                    let kind = if is_store {
                        ArmDataKind::Write
                    } else {
                        ArmDataKind::Read
                    };
                    hits.push(kind, slot);
                    if is_word_load {
                        got_ptr = self.emit_got_deref(slot, view, read_u32, hits);
                    }
                }
            }
            if !is_store {
                if let Some(ptr) = got_ptr {
                    self.set(rt, RegVal::Addr(ptr));
                } else {
                    self.clear(rt);
                }
            }
            return;
        }

        // Load/store immediate offset: 0110/0111/1000
        if (0x6000..=0x8fff).contains(&hw) {
            let is_load = hw & 0x0800 != 0;
            let scale = if hw & 0xf000 == 0x6000 {
                2
            } else if hw & 0xf000 == 0x8000 {
                1
            } else {
                0
            };
            let is_word_load = is_load && scale == 2;
            let imm = u32::from((hw >> 6) & 0x1f) << scale;
            let rn = usize::from((hw >> 3) & 7);
            let rt = usize::from(hw & 7);
            let mut got_ptr = None;
            if let Some(base) = self.get(rn).and_then(RegVal::as_addr) {
                let slot = u64::from(base.wrapping_add(imm));
                if view.is_mapped(slot) {
                    let kind = if is_load {
                        ArmDataKind::Read
                    } else {
                        ArmDataKind::Write
                    };
                    hits.push(kind, slot);
                    if is_word_load {
                        got_ptr = self.emit_got_deref(slot, view, read_u32, hits);
                    }
                }
            }
            if is_load {
                if let Some(ptr) = got_ptr {
                    self.set(rt, RegVal::Addr(ptr));
                } else {
                    self.clear(rt);
                }
            }
            return;
        }

        // Unconditional branch B: 1110 0 imm11
        if hw & 0xf800 == 0xe000 {
            self.clear_all();
            return;
        }

        // POP: 1011 110 P reglist
        if hw & 0xfe00 == 0xbc00 {
            if hw & 0x0100 != 0 {
                self.clear_all();
                return;
            }
            for r in 0..8 {
                if hw & (1 << r) != 0 {
                    self.clear(r);
                }
            }
            return;
        }

        // LDMIA Rn!, {reglist}: 1100 1 Rn reglist
        if hw & 0xf800 == 0xc800 {
            let rn = usize::from((hw >> 8) & 7);
            self.clear(rn);
            for r in 0..8 {
                if hw & (1 << r) != 0 {
                    self.clear(r);
                }
            }
            return;
        }

        // Remaining ALU / shift / mov imm / SP-relative / conditional branches.
        match hw & 0xf000 {
            0x0000..=0x2fff => {
                if hw & 0xf800 == 0x2000 || hw & 0xf800 == 0x2800 {
                    // MOVS Rd, #imm8 / CMP Rn, #imm8
                    if hw & 0xf800 == 0x2000 {
                        self.clear(usize::from((hw >> 8) & 7));
                    }
                } else {
                    self.clear(usize::from(hw & 7));
                }
            }
            0x4000 => {
                // 0x4000..0x43ff data processing (Rd = low 3 bits)
                if hw & 0xfc00 == 0x4000 {
                    let op = (hw >> 6) & 0xf;
                    if !matches!(op, 8 | 10 | 11) {
                        // TST/CMP/CMN do not write Rd
                        self.clear(usize::from(hw & 7));
                    }
                }
            }
            0x9000 => {
                // LDR Rt, [SP, #imm]
                if hw & 0x0800 != 0 {
                    self.clear(usize::from((hw >> 8) & 7));
                }
            }
            0xa000 => {
                // ADD Rd, SP, #imm8*4
                self.clear(usize::from((hw >> 8) & 7));
            }
            0xb000 => {
                // SXTH/SXTB/UXTH/UXTB/REV: 0xb2xx, 0xbaxx
                if matches!(hw & 0xff00, 0xb200 | 0xba00) {
                    self.clear(usize::from(hw & 7));
                }
            }
            0xc000..=0xdfff => {}
            _ => {}
        }
    }

    fn step_thumb32(
        &mut self,
        pc: u32,
        hw1: u16,
        hw2: u16,
        view: &ArmImageView,
        read_u32: &mut dyn FnMut(u64) -> Option<u32>,
        hits: &mut ArmDataHits,
    ) {
        let pc_aligned = pc.wrapping_add(4) & !3;
        let pc_unaligned = pc.wrapping_add(4);

        // Branches & BL / BLX immediate: hw1 = 11110 S imm10
        if hw1 & 0xf800 == 0xf000 && hw2 & 0x8000 != 0 {
            if hw2 & 0xc000 == 0xc000 {
                // BL / BLX imm
                self.clear_caller_saved();
            } else if hw2 & 0xd000 == 0x9000 {
                // Unconditional B.W
                self.clear_all();
            }
            // Conditional B<cond>.W preserves fallthrough state.
            return;
        }

        // TBB / TBH
        if (hw1 & 0xfff0 == 0xe8d0) && (hw2 & 0xffe0 == 0xf000) {
            self.clear_all();
            return;
        }

        // ADR.W (ADDW/SUBW Rd, PC, #imm12): hw1 & 0xfbef == 0xf20f / 0xf2af
        if ((hw1 & 0xfbef == 0xf20f) || (hw1 & 0xfbef == 0xf2af)) && (hw2 & 0x8000 == 0) {
            let rd = usize::from((hw2 >> 8) & 0xf);
            let imm12 = u32::from(((hw1 >> 10) & 1) << 11)
                | u32::from(((hw2 >> 12) & 7) << 8)
                | u32::from(hw2 & 0xff);
            let is_sub = hw1 & 0x00a0 == 0x00a0;
            let addr = if is_sub {
                pc_aligned.wrapping_sub(imm12)
            } else {
                pc_aligned.wrapping_add(imm12)
            };
            if view.is_mapped(u64::from(addr)) {
                hits.push(ArmDataKind::Address, u64::from(addr));
            }
            self.set(rd, RegVal::Addr(addr));
            return;
        }

        // MOVW Rd, #imm16: 11110 i 100100 imm4 | 0 imm3 Rd imm8
        if (hw1 & 0xfbf0 == 0xf240) && (hw2 & 0x8000 == 0) {
            let rd = usize::from((hw2 >> 8) & 0xf);
            let imm4 = u32::from(hw1 & 0xf);
            let i = u32::from((hw1 >> 10) & 1);
            let imm3 = u32::from((hw2 >> 12) & 7);
            let imm8 = u32::from(hw2 & 0xff);
            let imm16 = (imm4 << 12) | (i << 11) | (imm3 << 8) | imm8;
            self.set(rd, RegVal::MovwLo(imm16 as u16));
            return;
        }

        // MOVT Rd, #imm16: 11110 i 101100 imm4 | 0 imm3 Rd imm8
        if (hw1 & 0xfbf0 == 0xf2c0) && (hw2 & 0x8000 == 0) {
            let rd = usize::from((hw2 >> 8) & 0xf);
            let imm4 = u32::from(hw1 & 0xf);
            let i = u32::from((hw1 >> 10) & 1);
            let imm3 = u32::from((hw2 >> 12) & 7);
            let imm8 = u32::from(hw2 & 0xff);
            let hi16 = (imm4 << 12) | (i << 11) | (imm3 << 8) | imm8;
            let lo16 = match self.get(rd) {
                Some(RegVal::MovwLo(lo)) => u32::from(lo),
                _ => 0,
            };
            let val = (hi16 << 16) | lo16;
            self.set(rd, RegVal::Imm32(val));
            if view.fixed_base() && val != 0 && view.is_mapped(u64::from(val)) {
                hits.push(ArmDataKind::Address, u64::from(val));
            }
            return;
        }

        // LDR.W Rt, [PC, #+-imm12]: 11111000 U 1011111 | Rt imm12
        if hw1 & 0xff7f == 0xf85f {
            let rt = usize::from((hw2 >> 12) & 0xf);
            if rt == 15 {
                self.clear_all();
                return;
            }
            let imm12 = u32::from(hw2 & 0xfff);
            let lit_va32 = if hw1 & 0x0080 != 0 {
                pc_aligned.wrapping_add(imm12)
            } else {
                pc_aligned.wrapping_sub(imm12)
            };
            let lit_va = u64::from(lit_va32);
            if view.is_mapped(lit_va) {
                hits.push(ArmDataKind::Read, lit_va);
            }
            if let Some(w) = read_u32(lit_va) {
                self.set(rt, RegVal::Literal(w));
                if view.fixed_base() && w != 0 && view.is_mapped(u64::from(w)) {
                    hits.push(ArmDataKind::Address, u64::from(w));
                }
            } else {
                self.clear(rt);
            }
            return;
        }

        // ADD.W Rd, Rn, Rm (unshifted): hw1 & 0xffe0 == 0xeb00
        if (hw1 & 0xffe0 == 0xeb00) && (hw2 & 0x70f0 == 0) {
            let rn = usize::from(hw1 & 0xf);
            let rd = usize::from((hw2 >> 8) & 0xf);
            let rm = usize::from(hw2 & 0xf);
            if rd == 15 {
                self.clear_all();
                return;
            }
            let resolved = if rn == 15 {
                self.get(rm)
                    .and_then(RegVal::as_offset)
                    .map(|off| pc_unaligned.wrapping_add(off))
            } else if rm == 15 {
                self.get(rn)
                    .and_then(RegVal::as_offset)
                    .map(|off| pc_unaligned.wrapping_add(off))
            } else {
                match (self.get(rn), self.get(rm)) {
                    (Some(RegVal::Addr(base)), Some(off_v)) => {
                        off_v.as_offset().map(|off| base.wrapping_add(off))
                    }
                    (Some(off_v), Some(RegVal::Addr(base))) => {
                        off_v.as_offset().map(|off| base.wrapping_add(off))
                    }
                    _ => None,
                }
            };
            if let Some(addr) = resolved {
                if view.is_mapped(u64::from(addr)) {
                    hits.push(ArmDataKind::Address, u64::from(addr));
                }
                self.set(rd, RegVal::Addr(addr));
            } else {
                self.clear(rd);
            }
            return;
        }

        // ADDW / SUBW Rd, Rn, #imm12
        if ((hw1 & 0xfbf0 == 0xf200) || (hw1 & 0xfbf0 == 0xf2a0)) && (hw2 & 0x8000 == 0) {
            let rn = usize::from(hw1 & 0xf);
            let rd = usize::from((hw2 >> 8) & 0xf);
            let imm12 = u32::from(((hw1 >> 10) & 1) << 11)
                | u32::from(((hw2 >> 12) & 7) << 8)
                | u32::from(hw2 & 0xff);
            let is_sub = hw1 & 0x00a0 == 0x00a0;
            if let Some(base) = self.get(rn).and_then(RegVal::as_addr) {
                let addr = if is_sub {
                    base.wrapping_sub(imm12)
                } else {
                    base.wrapping_add(imm12)
                };
                if imm12 != 0 && view.is_mapped(u64::from(addr)) {
                    hits.push(ArmDataKind::Address, u64::from(addr));
                }
                self.set(rd, RegVal::Addr(addr));
            } else {
                self.clear(rd);
            }
            return;
        }

        // ADD.W / SUB.W Rd, Rn, #ThumbExpandImm
        if ((hw1 & 0xfbe0 == 0xf100) || (hw1 & 0xfbe0 == 0xf1a0)) && (hw2 & 0x8000 == 0) {
            let rn = usize::from(hw1 & 0xf);
            let rd = usize::from((hw2 >> 8) & 0xf);
            let is_sub = hw1 & 0x00a0 == 0x00a0;
            let imm12 = ((u32::from((hw1 >> 10) & 1)) << 11)
                | ((u32::from((hw2 >> 12) & 7)) << 8)
                | u32::from(hw2 & 0xff);
            let imm = thumb_expand_imm(imm12);
            if let Some(base) = self.get(rn).and_then(RegVal::as_addr) {
                let addr = if is_sub {
                    base.wrapping_sub(imm)
                } else {
                    base.wrapping_add(imm)
                };
                if imm != 0 && view.is_mapped(u64::from(addr)) {
                    hits.push(ArmDataKind::Address, u64::from(addr));
                }
                self.set(rd, RegVal::Addr(addr));
            } else {
                self.clear(rd);
            }
            return;
        }

        // Single-data-item loads/stores: 1111 100S 0.. (0xf800..=0xf9ff)
        if hw1 & 0xfe00 == 0xf800 {
            let rn = usize::from(hw1 & 0xf);
            let rt = usize::from((hw2 >> 12) & 0xf);
            let is_load = hw1 & 0x0010 != 0;
            let size_bits = (hw1 >> 5) & 3;
            let is_word_load = is_load && (hw1 & 0x0100 == 0) && size_bits == 2;
            let is_imm12 = (hw1 & 0x0080 != 0) && size_bits != 3;
            let is_imm8 = (hw1 & 0x0080 == 0) && (hw2 & 0x0800 != 0);
            let is_reg = (hw1 & 0x0080 == 0) && (hw2 & 0x0fc0 == 0);
            let mut got_ptr = None;
            let mut wb_rn = false;

            if is_imm12 {
                let off = u32::from(hw2 & 0xfff);
                if let Some(base) = self.get(rn).and_then(RegVal::as_addr) {
                    let slot = u64::from(base.wrapping_add(off));
                    if view.is_mapped(slot) {
                        hits.push(
                            if is_load {
                                ArmDataKind::Read
                            } else {
                                ArmDataKind::Write
                            },
                            slot,
                        );
                        if is_word_load {
                            got_ptr = self.emit_got_deref(slot, view, read_u32, hits);
                        }
                    }
                }
            } else if is_imm8 {
                let p = hw2 & 0x0400 != 0;
                let u = hw2 & 0x0200 != 0;
                wb_rn = hw2 & 0x0100 != 0;
                let imm8 = u32::from(hw2 & 0xff);
                if let Some(base) = self.get(rn).and_then(RegVal::as_addr) {
                    let eff = if !p {
                        base
                    } else if u {
                        base.wrapping_add(imm8)
                    } else {
                        base.wrapping_sub(imm8)
                    };
                    let slot = u64::from(eff);
                    if view.is_mapped(slot) {
                        hits.push(
                            if is_load {
                                ArmDataKind::Read
                            } else {
                                ArmDataKind::Write
                            },
                            slot,
                        );
                        if is_word_load {
                            got_ptr = self.emit_got_deref(slot, view, read_u32, hits);
                        }
                    }
                }
            } else if is_reg {
                let rm = usize::from(hw2 & 0xf);
                let shift = (hw2 >> 4) & 3;
                if let (Some(base), Some(off)) = (
                    self.get(rn).and_then(RegVal::as_addr),
                    self.get(rm).and_then(RegVal::as_offset),
                ) {
                    let slot = u64::from(base.wrapping_add(off.wrapping_shl(u32::from(shift))));
                    if view.is_mapped(slot) {
                        hits.push(
                            if is_load {
                                ArmDataKind::Read
                            } else {
                                ArmDataKind::Write
                            },
                            slot,
                        );
                        if is_word_load {
                            got_ptr = self.emit_got_deref(slot, view, read_u32, hits);
                        }
                    }
                }
            }
            if wb_rn {
                self.clear(rn);
            }
            if is_load {
                if rt == 15 {
                    self.clear_all();
                } else if let Some(ptr) = got_ptr {
                    self.set(rt, RegVal::Addr(ptr));
                } else {
                    self.clear(rt);
                }
            }
            return;
        }

        // LDM.W / POP.W
        if (hw1 & 0xfe40 == 0xe800) && (hw1 & 0x0010 != 0) {
            if hw2 & 0x8000 != 0 {
                self.clear_all();
                return;
            }
            if hw1 & 0x0020 != 0 {
                self.clear(usize::from(hw1 & 0xf));
            }
            for r in 0..15 {
                if hw2 & (1 << r) != 0 {
                    self.clear(r);
                }
            }
            return;
        }

        // Fallback: conservatively clear destination registers of 32-bit data ops.
        match hw1 & 0xfe00 {
            0xea00 | 0xf000 | 0xf200 | 0xfa00 => {
                self.clear(usize::from((hw2 >> 8) & 0xf));
            }
            0xe800 => {
                if hw1 & 0x0010 != 0 {
                    self.clear(usize::from((hw2 >> 12) & 0xf));
                    self.clear(usize::from((hw2 >> 8) & 0xf));
                }
            }
            _ => {}
        }
    }

    fn step_a32(
        &mut self,
        pc: u32,
        word: u32,
        view: &ArmImageView,
        read_u32: &mut dyn FnMut(u64) -> Option<u32>,
        hits: &mut ArmDataHits,
    ) {
        let cond = word >> 28;
        let pc_val = pc.wrapping_add(8);

        // Unconditional BLX immediate: 1111 101 H imm24
        if word & 0xfe00_0000 == 0xfa00_0000 {
            self.clear_caller_saved();
            return;
        }
        if cond == 0xf {
            return;
        }

        // Branch / BL
        if word & 0x0e00_0000 == 0x0a00_0000 {
            if word & 0x0100_0000 != 0 {
                self.clear_caller_saved();
            } else if cond == 0xe {
                self.clear_all();
            }
            return;
        }

        // BX / BLX register
        if word & 0x0fff_ffd0 == 0x012f_ff10 {
            if word & 0x0000_0020 != 0 {
                self.clear_caller_saved();
            } else if cond == 0xe {
                self.clear_all();
            }
            return;
        }

        // ADR: ADD/SUB Rd, PC, #rot_imm8
        if (word & 0x0fef_0000 == 0x028f_0000) || (word & 0x0fef_0000 == 0x024f_0000) {
            let rd = ((word >> 12) & 0xf) as usize;
            let imm = a32_expand_imm(word);
            let is_sub = word & 0x0040_0000 != 0;
            let addr = if is_sub {
                pc_val.wrapping_sub(imm)
            } else {
                pc_val.wrapping_add(imm)
            };
            if view.is_mapped(u64::from(addr)) {
                hits.push(ArmDataKind::Address, u64::from(addr));
            }
            self.set(rd, RegVal::Addr(addr));
            return;
        }

        // MOVW Rd, #imm16: cond 0011 0000 imm4 Rd imm12
        if word & 0x0ff0_0000 == 0x0300_0000 {
            let rd = ((word >> 12) & 0xf) as usize;
            let imm16 = (((word >> 16) & 0xf) << 12) | (word & 0xfff);
            self.set(rd, RegVal::MovwLo(imm16 as u16));
            return;
        }

        // MOVT Rd, #imm16: cond 0011 0100 imm4 Rd imm12
        if word & 0x0ff0_0000 == 0x0340_0000 {
            let rd = ((word >> 12) & 0xf) as usize;
            let hi16 = (((word >> 16) & 0xf) << 12) | (word & 0xfff);
            let lo16 = match self.get(rd) {
                Some(RegVal::MovwLo(lo)) => u32::from(lo),
                _ => 0,
            };
            let val = (hi16 << 16) | lo16;
            self.set(rd, RegVal::Imm32(val));
            if view.fixed_base() && val != 0 && view.is_mapped(u64::from(val)) {
                hits.push(ArmDataKind::Address, u64::from(val));
            }
            return;
        }

        // LDR Rt, [PC, #+-imm12]: cond 0101 U001 1111 Rt imm12
        if word & 0x0f7f_0000 == 0x051f_0000 {
            let rt = ((word >> 12) & 0xf) as usize;
            if rt == 15 {
                self.clear_all();
                return;
            }
            let imm12 = word & 0xfff;
            let lit_va32 = if word & 0x0080_0000 != 0 {
                pc_val.wrapping_add(imm12)
            } else {
                pc_val.wrapping_sub(imm12)
            };
            let lit_va = u64::from(lit_va32);
            if view.is_mapped(lit_va) {
                hits.push(ArmDataKind::Read, lit_va);
            }
            if let Some(w) = read_u32(lit_va) {
                self.set(rt, RegVal::Literal(w));
                if view.fixed_base() && w != 0 && view.is_mapped(u64::from(w)) {
                    hits.push(ArmDataKind::Address, u64::from(w));
                }
            } else {
                self.clear(rt);
            }
            return;
        }

        // LDR Rt, [PC, +-Rm]: cond 0111 U001 1111 Rt 00000000 Rm
        if word & 0x0f7f_0ff0 == 0x071f_0000 {
            let rt = ((word >> 12) & 0xf) as usize;
            let rm = (word & 0xf) as usize;
            let mut got_ptr = None;
            if let Some(off) = self.get(rm).and_then(RegVal::as_offset) {
                let slot32 = if word & 0x0080_0000 != 0 {
                    pc_val.wrapping_add(off)
                } else {
                    pc_val.wrapping_sub(off)
                };
                let slot = u64::from(slot32);
                if view.is_mapped(slot) {
                    hits.push(ArmDataKind::Read, slot);
                    got_ptr = self.emit_got_deref(slot, view, read_u32, hits);
                }
            }
            if rt == 15 {
                self.clear_all();
            } else if let Some(ptr) = got_ptr {
                self.set(rt, RegVal::Addr(ptr));
            } else {
                self.clear(rt);
            }
            return;
        }

        // ADD Rd, Rn, Rm (including ADD Rd, Rn, PC / ADD Rd, PC, Rm)
        if word & 0x0fe0_0ff0 == 0x0080_0000 {
            let rn = ((word >> 16) & 0xf) as usize;
            let rd = ((word >> 12) & 0xf) as usize;
            let rm = (word & 0xf) as usize;
            if rd == 15 {
                self.clear_all();
                return;
            }
            let resolved = if rn == 15 {
                self.get(rm)
                    .and_then(RegVal::as_offset)
                    .map(|off| pc_val.wrapping_add(off))
            } else if rm == 15 {
                self.get(rn)
                    .and_then(RegVal::as_offset)
                    .map(|off| pc_val.wrapping_add(off))
            } else {
                match (self.get(rn), self.get(rm)) {
                    (Some(RegVal::Addr(base)), Some(off_v)) => {
                        off_v.as_offset().map(|off| base.wrapping_add(off))
                    }
                    (Some(off_v), Some(RegVal::Addr(base))) => {
                        off_v.as_offset().map(|off| base.wrapping_add(off))
                    }
                    _ => None,
                }
            };
            if let Some(addr) = resolved {
                if view.is_mapped(u64::from(addr)) {
                    hits.push(ArmDataKind::Address, u64::from(addr));
                }
                self.set(rd, RegVal::Addr(addr));
            } else {
                self.clear(rd);
            }
            return;
        }

        // ADD / SUB Rd, Rn, #rot_imm8
        if (word & 0x0fe0_0000 == 0x0280_0000) || (word & 0x0fe0_0000 == 0x0240_0000) {
            let rn = ((word >> 16) & 0xf) as usize;
            let rd = ((word >> 12) & 0xf) as usize;
            let imm = a32_expand_imm(word);
            let is_sub = word & 0x0040_0000 != 0;
            if let Some(base) = self.get(rn).and_then(RegVal::as_addr) {
                let addr = if is_sub {
                    base.wrapping_sub(imm)
                } else {
                    base.wrapping_add(imm)
                };
                if imm != 0 && view.is_mapped(u64::from(addr)) {
                    hits.push(ArmDataKind::Address, u64::from(addr));
                }
                self.set(rd, RegVal::Addr(addr));
            } else {
                self.clear(rd);
            }
            return;
        }

        // Single-data LDR/STR immediate offset: cond 010 P U B W L Rn Rt imm12
        if word & 0x0e00_0000 == 0x0400_0000 {
            let p = word & 0x0100_0000 != 0;
            let u = word & 0x0080_0000 != 0;
            let is_byte = word & 0x0040_0000 != 0;
            let w = word & 0x0020_0000 != 0;
            let is_load = word & 0x0010_0000 != 0;
            let rn = ((word >> 16) & 0xf) as usize;
            let rt = ((word >> 12) & 0xf) as usize;
            let imm12 = word & 0xfff;
            let mut got_ptr = None;
            if let Some(base) = self.get(rn).and_then(RegVal::as_addr) {
                let eff = if !p {
                    base
                } else if u {
                    base.wrapping_add(imm12)
                } else {
                    base.wrapping_sub(imm12)
                };
                let slot = u64::from(eff);
                if view.is_mapped(slot) {
                    hits.push(
                        if is_load {
                            ArmDataKind::Read
                        } else {
                            ArmDataKind::Write
                        },
                        slot,
                    );
                    if is_load && !is_byte {
                        got_ptr = self.emit_got_deref(slot, view, read_u32, hits);
                    }
                }
            }
            if w || !p {
                self.clear(rn);
            }
            if is_load {
                if rt == 15 {
                    self.clear_all();
                } else if let Some(ptr) = got_ptr {
                    self.set(rt, RegVal::Addr(ptr));
                } else {
                    self.clear(rt);
                }
            }
            return;
        }

        // Single-data LDR/STR register offset (unshifted): cond 011 P U B W L Rn Rt 00000000 Rm
        if word & 0x0e00_0ff0 == 0x0600_0000 {
            let p = word & 0x0100_0000 != 0;
            let u = word & 0x0080_0000 != 0;
            let is_byte = word & 0x0040_0000 != 0;
            let w = word & 0x0020_0000 != 0;
            let is_load = word & 0x0010_0000 != 0;
            let rn = ((word >> 16) & 0xf) as usize;
            let rt = ((word >> 12) & 0xf) as usize;
            let rm = (word & 0xf) as usize;
            let mut got_ptr = None;
            if let (Some(base), Some(off)) = (
                self.get(rn).and_then(RegVal::as_addr),
                self.get(rm).and_then(RegVal::as_offset),
            ) {
                let eff = if !p {
                    base
                } else if u {
                    base.wrapping_add(off)
                } else {
                    base.wrapping_sub(off)
                };
                let slot = u64::from(eff);
                if view.is_mapped(slot) {
                    hits.push(
                        if is_load {
                            ArmDataKind::Read
                        } else {
                            ArmDataKind::Write
                        },
                        slot,
                    );
                    if is_load && !is_byte {
                        got_ptr = self.emit_got_deref(slot, view, read_u32, hits);
                    }
                }
            }
            if w || !p {
                self.clear(rn);
            }
            if is_load {
                if rt == 15 {
                    self.clear_all();
                } else if let Some(ptr) = got_ptr {
                    self.set(rt, RegVal::Addr(ptr));
                } else {
                    self.clear(rt);
                }
            }
            return;
        }

        // LDM: cond 100 P U S W 1 Rn reglist
        if word & 0x0e10_0000 == 0x0810_0000 {
            if word & 0x8000 != 0 {
                self.clear_all();
                return;
            }
            if word & 0x0020_0000 != 0 {
                self.clear(((word >> 16) & 0xf) as usize);
            }
            for r in 0..15 {
                if word & (1 << r) != 0 {
                    self.clear(r);
                }
            }
            return;
        }

        // Other data-processing instructions: clear Rd (skip TST/TEQ/CMP/CMN).
        if word & 0x0c00_0000 == 0 {
            let op = (word >> 21) & 0xf;
            if !matches!(op, 8..=11) {
                self.clear(((word >> 12) & 0xf) as usize);
            }
        }
    }
}

#[inline]
fn a32_expand_imm(word: u32) -> u32 {
    let imm8 = word & 0xff;
    let rot = ((word >> 8) & 0xf) * 2;
    imm8.rotate_right(rot)
}

#[inline]
fn thumb_expand_imm(imm12: u32) -> u32 {
    let imm8 = imm12 & 0xff;
    match imm12 >> 10 {
        0 => match (imm12 >> 8) & 3 {
            0 => imm8,
            1 => (imm8 << 16) | imm8,
            2 => (imm8 << 24) | (imm8 << 8),
            _ => imm8.wrapping_mul(0x0101_0101),
        },
        _ => {
            let unrot = 0x80 | (imm12 & 0x7f);
            let rot = (imm12 >> 7) & 0x1f;
            unrot.rotate_right(rot)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_seq(
        mode: ArmMode,
        view: &ArmImageView,
        mem: &std::collections::HashMap<u32, u32>,
        insns: &[(u64, Vec<u8>)],
    ) -> Vec<(u64, ArmDataKind, u64)> {
        let mut tracker = ArmRegTracker::new();
        let mut out = Vec::new();
        for (pc, bytes) in insns {
            let hits = tracker.step(mode, *pc, bytes, view, &mut |va| {
                mem.get(&(va as u32)).copied()
            });
            for h in hits.iter() {
                out.push((*pc, h.kind, h.target));
            }
        }
        out
    }

    #[test]
    fn thumb16_pic_ldr_add_pc_aligned_and_unaligned() {
        // PIC shared library mapped at 0x0..0x2000000
        let view = ArmImageView::from_ranges(vec![(0x0, 0x0200_0000)], vec![]);
        let mut mem = std::collections::HashMap::new();
        // Aligned callsite: 0x192e716 LDR r1, [pc, #0x38c] -> lit 0x192eaa4
        // 0x192e71c ADD r1, pc (pc+4 = 0x192e720) -> 0x00ed4a3d
        mem.insert(0x192eaa4, 0xff5a_631d);
        let hits = run_seq(
            ArmMode::Thumb,
            &view,
            &mem,
            &[
                (0x192e716, 0x49e3u16.to_le_bytes().to_vec()), // LDR r1, [pc, #0x38c]
                (0x192e718, [0x0d, 0xf1, 0x68, 0x08].to_vec()), // ADD.W r8, sp, #0x68
                (0x192e71c, 0x4479u16.to_le_bytes().to_vec()), // ADD r1, pc
            ],
        );
        assert!(hits.contains(&(0x192e716, ArmDataKind::Read, 0x192eaa4)));
        assert!(hits.contains(&(0x192e71c, ArmDataKind::Address, 0x00ed_4a3d)));
        // Must NOT emit raw signed offset as an absolute address on 0x0-based PIC image.
        assert!(!hits.iter().any(|h| h.2 == 0xff5a_631d));

        // Unaligned (2 mod 4) callsite: 0x1929138 LDR r0, [pc, #0x2d0] -> lit 0x192940c
        // 0x192913a ADD r0, pc (pc+4 = 0x192913e, NOT 0x192913c!) -> odd target 0x00ed4a2e
        let target = 0x00ed_4a2eu32;
        let off = target.wrapping_sub(0x192_913eu32);
        mem.insert(0x192_940c, off);
        let hits2 = run_seq(
            ArmMode::Thumb,
            &view,
            &mem,
            &[
                (0x192_9138, 0x48b4u16.to_le_bytes().to_vec()),
                (0x192_913a, 0x4478u16.to_le_bytes().to_vec()),
            ],
        );
        assert!(hits2.contains(&(0x192_9138, ArmDataKind::Read, 0x192_940c)));
        assert!(hits2.contains(&(0x192_913a, ArmDataKind::Address, u64::from(target))));
    }

    #[test]
    fn thumb2_ldrw_movw_movt_adr_and_got_slot() {
        let view =
            ArmImageView::from_ranges(vec![(0x0, 0x0020_0000)], vec![(0x0010_0000, 0x0010_1000)]);
        let mut mem = std::collections::HashMap::new();
        // GOT base = 0x0010_0000, slot = 0x0010_0010 -> target string 0x0002_1234
        let got_lit = 0x0000_2000u32;
        let got_off = 0x0010_0000u32.wrapping_sub(0x1008);
        mem.insert(got_lit, got_off);
        mem.insert(0x0010_0010, 0x0002_1234);
        // LDR.W r4, [pc, #0xffc] -> lit at (0x1004 & !3) + 0xffc = 0x2000
        let ldr_w = [0xdfu8, 0xf8, 0xfc, 0x4f].to_vec();
        // ADD r4, pc (pc+4 = 0x1008) -> r4 = 0x0010_0000
        let add_got = 0x447cu16.to_le_bytes().to_vec();
        // MOVW r2, #0x0010 -> f240 0210
        let movw = [0x40u8, 0xf2, 0x10, 0x02].to_vec();
        // MOVT r2, #0x0000 -> f2c0 0200
        let movt = [0xc0u8, 0xf2, 0x00, 0x02].to_vec();
        // LDR.W r0, [r4, r2] -> f854 0002
        let ldr_got = [0x54u8, 0xf8, 0x02, 0x00].to_vec();
        // ADR.W r1, +0x100 at 0x1014 -> 0x1118 (f20f 1100)
        let adr_w = [0x0fu8, 0xf2, 0x00, 0x11].to_vec();

        let hits = run_seq(
            ArmMode::Thumb,
            &view,
            &mem,
            &[
                (0x1000, ldr_w),
                (0x1004, add_got),
                (0x1006, movw),
                (0x100a, movt),
                (0x100e, ldr_got),
                (0x1014, adr_w),
            ],
        );
        assert!(hits.contains(&(0x1000, ArmDataKind::Read, 0x2000)));
        assert!(hits.contains(&(0x1004, ArmDataKind::Address, 0x0010_0000)));
        assert!(hits.contains(&(0x100e, ArmDataKind::Read, 0x0010_0010)));
        assert!(hits.contains(&(0x100e, ArmDataKind::Address, 0x0002_1234)));
        assert!(hits.contains(&(0x1014, ArmDataKind::Address, 0x1118)));
    }

    #[test]
    fn a32_pic_and_fixed_base_patterns() {
        // Non-PIC fixed-base A32 binary at 0x10000..0x20000
        let view = ArmImageView::from_ranges(vec![(0x1_0000, 0x2_0000)], vec![]);
        let mut mem = std::collections::HashMap::new();
        mem.insert(0x1_0108, 0x1_8040);
        // LDR r0, [pc, #0x100] at 0x10000 (pc+8 = 0x10008 -> lit 0x10108)
        let ldr = 0xe59f_0100u32.to_le_bytes().to_vec();
        // ADR r1, +0x40 at 0x10004 (ADD r1, pc, #0x40 -> 0x1004c)
        let adr = 0xe28f_1040u32.to_le_bytes().to_vec();
        // MOVW r2, #0x8100; MOVT r2, #0x0001 -> 0x18100
        let movw = 0xe308_2100u32.to_le_bytes().to_vec();
        let movt = 0xe340_2001u32.to_le_bytes().to_vec();
        let hits = run_seq(
            ArmMode::Arm,
            &view,
            &mem,
            &[
                (0x1_0000, ldr),
                (0x1_0004, adr),
                (0x1_0008, movw),
                (0x1_000c, movt),
            ],
        );
        assert!(hits.contains(&(0x1_0000, ArmDataKind::Read, 0x1_0108)));
        assert!(hits.contains(&(0x1_0000, ArmDataKind::Address, 0x1_8040)));
        assert!(hits.contains(&(0x1_0004, ArmDataKind::Address, 0x1_004c)));
        assert!(hits.contains(&(0x1_000c, ArmDataKind::Address, 0x1_8100)));

        // PIC A32: LDR r3, [pc, #0x100] + ADD r3, r3, pc
        let pic_view = ArmImageView::from_ranges(vec![(0x0, 0x0010_0000)], vec![]);
        let mut pmem = std::collections::HashMap::new();
        pmem.insert(0x1108, 0x0000_5000);
        let add_pc = 0xe083_300fu32.to_le_bytes().to_vec(); // ADD r3, r3, pc
        let ldr3 = 0xe59f_3100u32.to_le_bytes().to_vec();
        let phits = run_seq(
            ArmMode::Arm,
            &pic_view,
            &pmem,
            &[(0x1000, ldr3), (0x1004, add_pc)],
        );
        assert!(phits.contains(&(0x1000, ArmDataKind::Read, 0x1108)));
        assert!(phits.contains(&(0x1004, ArmDataKind::Address, 0x600c)));
    }
}
