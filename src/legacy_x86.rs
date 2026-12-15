//! Classic 16-bit `NE` (Windows 3.x / OS/2 1.x) & 16/32-bit `LE`/`LX`
//! (VxD / DOS4GW / OS/2 2.x) segment/object loader, import ordinal resolver,
//! `iced-x86` 16/32-bit disassembler, CFG builder, and C pseudocode decompiler.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail, ensure};
use iced_x86::{
    Decoder, DecoderOptions, Formatter, Instruction, MasmFormatter, Mnemonic, OpKind, Register,
};
use serde::Serialize;

pub const MAX_LEGACY_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct LegacyFunctionInfo {
    pub name: String,
    pub address: String,
    pub ordinal: Option<u16>,
    pub bitness: u32,
    pub size_bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct LegacyDecompileReport {
    pub status: &'static str,
    pub format: String,
    pub module_name: Option<String>,
    pub imported_modules: Vec<String>,
    pub segment_count: usize,
    pub function_count: usize,
    pub functions: Vec<LegacyFunctionInfo>,
    pub c_code: String,
}

#[derive(Debug, Clone)]
struct CodeSegment {
    index_1: u16,
    bitness: u32,
    base_va: u64,
    bytes: Vec<u8>,
    reloc_targets: BTreeMap<usize, String>,
}

struct LoadedLegacy {
    format: &'static str,
    module_name: Option<String>,
    imported_modules: Vec<String>,
    segments: Vec<CodeSegment>,
    entries: Vec<(u64, String, Option<u16>)>,
}

fn r16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn r32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_pascal_str(b: &[u8], off: usize) -> Option<(String, usize)> {
    let len = usize::from(*b.get(off)?);
    let end = off + 1 + len;
    let s = b.get(off + 1..end)?;
    Some((String::from_utf8_lossy(s).into_owned(), end))
}

fn win16_ordinal_name(module: &str, ord: u16) -> Option<&'static str> {
    match (module.to_ascii_uppercase().as_str(), ord) {
        ("KERNEL", 1) => Some("FatalExit"),
        ("KERNEL", 4) => Some("LocalInit"),
        ("KERNEL", 5) => Some("LocalAlloc"),
        ("KERNEL", 7) => Some("LocalFree"),
        ("KERNEL", 15) => Some("GlobalAlloc"),
        ("KERNEL", 17) => Some("GlobalFree"),
        ("KERNEL", 18) => Some("GlobalLock"),
        ("KERNEL", 19) => Some("GlobalUnlock"),
        ("KERNEL", 30) => Some("WaitEvent"),
        ("KERNEL", 47) => Some("GetModuleHandle"),
        ("KERNEL", 49) => Some("GetModuleFileName"),
        ("KERNEL", 50) => Some("GetProcAddress"),
        ("KERNEL", 89) => Some("lstrcpy"),
        ("KERNEL", 90) => Some("lstrlen"),
        ("KERNEL", 102) => Some("DOS3Call"),
        ("USER", 1) => Some("MessageBox"),
        ("USER", 33) => Some("GetClientRect"),
        ("USER", 39) => Some("BeginPaint"),
        ("USER", 40) => Some("EndPaint"),
        ("USER", 41) => Some("CreateWindow"),
        ("USER", 107) => Some("DefWindowProc"),
        ("USER", 111) => Some("GetMessage"),
        ("USER", 113) => Some("TranslateMessage"),
        ("USER", 114) => Some("DispatchMessage"),
        ("USER", 244) => Some("EqualRect"),
        ("GDI", 19) => Some("TextOut"),
        ("GDI", 45) => Some("SelectObject"),
        _ => None,
    }
}

fn load_ne(bytes: &[u8], lfanew: usize) -> Result<LoadedLegacy> {
    let ne = bytes.get(lfanew..).context("truncated NE header")?;
    ensure!(ne.len() >= 64 && &ne[0..2] == b"NE", "invalid NE signature");

    let align_shift = {
        let raw = r16(ne, 0x32).unwrap_or(9);
        if raw == 0 {
            9u32
        } else {
            u32::from(raw).min(16)
        }
    };
    let csip_ip = u64::from(r16(ne, 0x14).unwrap_or(0));
    let csip_cs = r16(ne, 0x16).unwrap_or(0);
    let cseg = usize::from(r16(ne, 0x1c).unwrap_or(0));
    let cmod = usize::from(r16(ne, 0x1e).unwrap_or(0));
    let segtab_rel = usize::from(r16(ne, 0x22).unwrap_or(0));
    let restab_rel = usize::from(r16(ne, 0x26).unwrap_or(0));
    let modtab_rel = usize::from(r16(ne, 0x28).unwrap_or(0));
    let imptab_rel = usize::from(r16(ne, 0x2a).unwrap_or(0));
    let enttab_rel = usize::from(r16(ne, 0x04).unwrap_or(0));
    let enttab_len = usize::from(r16(ne, 0x06).unwrap_or(0));
    let nrestab_abs = r32(ne, 0x2c).unwrap_or(0) as usize;
    let nrestab_len = usize::from(r16(ne, 0x20).unwrap_or(0));

    // Imported module names table
    let mut imported_modules = Vec::new();
    let imptab_abs = lfanew + imptab_rel;
    let modtab_abs = lfanew + modtab_rel;
    for i in 0..cmod.min(512) {
        if let Some(name_rel) = r16(bytes, modtab_abs + i * 2) {
            if let Some((nm, _)) = read_pascal_str(bytes, imptab_abs + usize::from(name_rel)) {
                imported_modules.push(nm);
            }
        }
    }

    // Resident & Non-Resident Name Tables (`ordinal -> name`)
    let mut module_name = None;
    let mut ordinal_names: BTreeMap<u16, String> = BTreeMap::new();
    let mut parse_name_table = |start: usize, max_end: usize, is_res: bool| {
        let mut p = start;
        let mut first = true;
        while p < max_end && p < bytes.len() {
            let len = usize::from(bytes[p]);
            if len == 0 {
                break;
            }
            if p + 1 + len + 2 > bytes.len() {
                break;
            }
            let nm = String::from_utf8_lossy(&bytes[p + 1..p + 1 + len]).into_owned();
            let ord = r16(bytes, p + 1 + len).unwrap_or(0);
            if first && is_res {
                module_name = Some(nm);
            } else {
                ordinal_names.insert(ord, nm);
            }
            first = false;
            p += 1 + len + 2;
        }
    };
    if restab_rel > 0 {
        let start = lfanew + restab_rel;
        parse_name_table(start, (start + 4096).min(bytes.len()), true);
    }
    if nrestab_abs > 0 && nrestab_abs < bytes.len() {
        let end = nrestab_abs
            .saturating_add(nrestab_len.max(4096))
            .min(bytes.len());
        parse_name_table(nrestab_abs, end, false);
    }

    // Entry Table bundles -> exported `(seg, off)` per ordinal (1-based)
    let mut entries = Vec::new();
    if enttab_rel > 0 && enttab_len > 0 {
        let start = lfanew + enttab_rel;
        let end = start.saturating_add(enttab_len).min(bytes.len());
        let mut p = start;
        let mut ord = 1u16;
        while p + 2 <= end {
            let cnt = bytes[p];
            p += 1;
            if cnt == 0 {
                break;
            }
            let ind = bytes[p];
            p += 1;
            if ind == 0 {
                ord = ord.saturating_add(u16::from(cnt));
                continue;
            }
            for _ in 0..cnt {
                if ind == 0xff {
                    // Movable entry: flags(1), int3f(2), seg(1), off(2) = 6B
                    if p + 6 > end {
                        break;
                    }
                    let seg = bytes[p + 3];
                    let off = u16::from_le_bytes([bytes[p + 4], bytes[p + 5]]);
                    let va = (u64::from(seg) << 16) | u64::from(off);
                    let nm = ordinal_names
                        .get(&ord)
                        .cloned()
                        .unwrap_or_else(|| format!("Ordinal_{ord}"));
                    entries.push((va, nm, Some(ord)));
                    p += 6;
                } else {
                    // Fixed segment entry (`ind` == 1-based seg): flags(1), off(2) = 3B
                    if p + 3 > end {
                        break;
                    }
                    let off = u16::from_le_bytes([bytes[p + 1], bytes[p + 2]]);
                    let va = (u64::from(ind) << 16) | u64::from(off);
                    let nm = ordinal_names
                        .get(&ord)
                        .cloned()
                        .unwrap_or_else(|| format!("Ordinal_{ord}"));
                    entries.push((va, nm, Some(ord)));
                    p += 3;
                }
                ord = ord.saturating_add(1);
            }
        }
    }

    if csip_cs != 0 {
        let entry_va = (u64::from(csip_cs) << 16) | csip_ip;
        if !entries.iter().any(|(va, _, _)| *va == entry_va) {
            entries.insert(0, (entry_va, "start".to_owned(), None));
        }
    }

    // Segments & per-segment relocations
    let mut segments = Vec::new();
    let segtab_abs = lfanew + segtab_rel;
    for idx in 0..cseg.min(256) {
        let rec = segtab_abs + idx * 8;
        let Some(sector) = r16(bytes, rec) else {
            break;
        };
        let len_raw = r16(bytes, rec + 2).unwrap_or(0);
        let flags = r16(bytes, rec + 4).unwrap_or(0);
        if (flags & 0x0001) != 0 || sector == 0 {
            continue; // skip DATA or empty segments
        }
        let seg_len = if len_raw == 0 {
            65536usize
        } else {
            usize::from(len_raw)
        };
        let file_off = (usize::from(sector)) << align_shift;
        if file_off + seg_len > bytes.len() {
            continue;
        }
        let seg_bytes = bytes[file_off..file_off + seg_len].to_vec();
        let mut reloc_targets = BTreeMap::new();

        if (flags & 0x0100) != 0 {
            // Trailing relocation table right after `file_off + seg_len`
            let rel_base = file_off + seg_len;
            if let Some(rcount) = r16(bytes, rel_base) {
                for ri in 0..usize::from(rcount).min(8192) {
                    let r_off = rel_base + 2 + ri * 8;
                    if r_off + 8 > bytes.len() {
                        break;
                    }
                    let _src_type = bytes[r_off];
                    let rel_type = bytes[r_off + 1];
                    let target_off =
                        usize::from(u16::from_le_bytes([bytes[r_off + 2], bytes[r_off + 3]]));
                    let mod_idx = u16::from_le_bytes([bytes[r_off + 4], bytes[r_off + 5]]);
                    let proc_ord = u16::from_le_bytes([bytes[r_off + 6], bytes[r_off + 7]]);
                    let resolved = match rel_type & 0x03 {
                        0 => {
                            let va = (u64::from(mod_idx) << 16) | u64::from(proc_ord);
                            format!("sub_{mod_idx:04x}_{proc_ord:04x} /* 0x{va:x} */")
                        }
                        1 => {
                            let mname = imported_modules
                                .get(usize::from(mod_idx.saturating_sub(1)))
                                .map(String::as_str)
                                .unwrap_or("IMPORT");
                            if let Some(known) = win16_ordinal_name(mname, proc_ord) {
                                format!("{mname}_{known}")
                            } else {
                                format!("{mname}_ord_{proc_ord}")
                            }
                        }
                        2 => {
                            let mname = imported_modules
                                .get(usize::from(mod_idx.saturating_sub(1)))
                                .map(String::as_str)
                                .unwrap_or("IMPORT");
                            let pname = read_pascal_str(bytes, imptab_abs + usize::from(proc_ord))
                                .map(|(s, _)| s)
                                .unwrap_or_else(|| format!("proc_{proc_ord}"));
                            format!("{mname}_{pname}")
                        }
                        _ => format!("osfixup_{proc_ord}"),
                    };
                    // Record both exact offset and call-opcode-start (`target_off - 1` when `E8/9A` call precedes immediate!)
                    reloc_targets.insert(target_off, resolved.clone());
                    if target_off >= 1 {
                        reloc_targets.insert(target_off - 1, resolved);
                    }
                }
            }
        }

        let seg_num = (idx + 1) as u16;
        segments.push(CodeSegment {
            index_1: seg_num,
            bitness: 16,
            base_va: u64::from(seg_num) << 16,
            bytes: seg_bytes,
            reloc_targets,
        });
    }

    Ok(LoadedLegacy {
        format: "NE (16-bit Windows/OS2)",
        module_name,
        imported_modules,
        segments,
        entries,
    })
}

fn load_le_lx(bytes: &[u8], lfanew: usize, is_lx: bool) -> Result<LoadedLegacy> {
    let hdr = bytes.get(lfanew..).context("truncated LE/LX header")?;
    ensure!(hdr.len() >= 0xc4, "LE/LX header too short");

    let eip_obj = r32(hdr, 0x18).unwrap_or(0);
    let eip_off = r32(hdr, 0x1c).unwrap_or(0);
    let page_size = r32(hdr, 0x28).unwrap_or(4096).max(512) as usize;
    let obj_tab_off = lfanew + r32(hdr, 0x40).unwrap_or(0) as usize;
    let obj_cnt = r32(hdr, 0x44).unwrap_or(0) as usize;
    let obj_map_off = lfanew + r32(hdr, 0x48).unwrap_or(0) as usize;
    let restab_off = lfanew + r32(hdr, 0x58).unwrap_or(0) as usize;
    let data_pages_off = r32(hdr, 0x80).unwrap_or(0) as usize;

    let module_name = if restab_off < bytes.len() {
        read_pascal_str(bytes, restab_off).map(|(s, _)| s)
    } else {
        None
    };

    let mut segments = Vec::new();
    for i in 0..obj_cnt.min(128) {
        let orec = obj_tab_off + i * 24;
        let Some(vsize) = r32(bytes, orec) else {
            break;
        };
        let reloc_base = r32(bytes, orec + 4).unwrap_or(0x10000) as u64;
        let flags = r32(bytes, orec + 8).unwrap_or(0);
        let page_map_idx = r32(bytes, orec + 12).unwrap_or(1) as usize;
        let page_cnt = r32(bytes, orec + 16).unwrap_or(0) as usize;
        if (flags & 0x0004) == 0 || page_cnt == 0 {
            continue; // non-executable object
        }
        let bitness = if (flags & 0x2000) != 0 { 32 } else { 16 };
        let mut obj_bytes = Vec::new();
        for pi in 0..page_cnt.min(4096) {
            let map_idx = page_map_idx.saturating_sub(1) + pi;
            if is_lx {
                let rec = obj_map_off + map_idx * 8;
                let off_pages = r32(bytes, rec).unwrap_or(0) as usize;
                let dsz = usize::from(r16(bytes, rec + 4).unwrap_or(0));
                let file_p = data_pages_off + off_pages * page_size;
                if file_p + dsz <= bytes.len() {
                    obj_bytes.extend_from_slice(&bytes[file_p..file_p + dsz]);
                }
            } else {
                let file_p = data_pages_off + map_idx * page_size;
                let take = (vsize as usize)
                    .saturating_sub(obj_bytes.len())
                    .min(page_size);
                if file_p + take <= bytes.len() {
                    obj_bytes.extend_from_slice(&bytes[file_p..file_p + take]);
                }
            }
        }
        if !obj_bytes.is_empty() {
            segments.push(CodeSegment {
                index_1: (i + 1) as u16,
                bitness,
                base_va: reloc_base,
                bytes: obj_bytes,
                reloc_targets: BTreeMap::new(),
            });
        }
    }

    let mut entries = Vec::new();
    if let Some(seg) = segments.iter().find(|s| u32::from(s.index_1) == eip_obj) {
        entries.push((seg.base_va + u64::from(eip_off), "start".to_owned(), None));
    } else if let Some(seg) = segments.first() {
        entries.push((seg.base_va, "start".to_owned(), None));
    }

    Ok(LoadedLegacy {
        format: if is_lx {
            "LX (32-bit OS/2)"
        } else {
            "LE (Linear Executable / VxD)"
        },
        module_name,
        imported_modules: Vec::new(),
        segments,
        entries,
    })
}

fn find_prologue_starts(seg: &CodeSegment, already: &[u64]) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let code = &seg.bytes;
    let mut i = 0usize;
    while i + 3 <= code.len() && out.len() < 64 {
        let matched = if seg.bitness == 16 {
            code[i..i + 3] == [0x55, 0x8b, 0xec] || code[i..i + 3] == [0x55, 0x89, 0xe5]
        } else {
            code[i..i + 3] == [0x55, 0x89, 0xe5] || code[i..i + 3] == [0x55, 0x8b, 0xec]
        };
        if matched {
            let va = seg.base_va + i as u64;
            if !already.contains(&va) {
                out.push((va, format!("sub_{:04x}_{:04x}", seg.index_1, i)));
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    out
}

struct LegacyCtx<'a> {
    bitness: u32,
    is_far: bool,
    relocs: &'a BTreeMap<usize, String>,
    seg_base: u64,
    regs: BTreeMap<Register, String>,
    arg_stack: Vec<String>,
    last_cmp: Option<(String, String)>,
    indent: usize,
    lines: Vec<String>,
}

impl<'a> LegacyCtx<'a> {
    fn new(seg: &'a CodeSegment, is_far: bool) -> Self {
        Self {
            bitness: seg.bitness,
            is_far,
            relocs: &seg.reloc_targets,
            seg_base: seg.base_va,
            regs: BTreeMap::new(),
            arg_stack: Vec::new(),
            last_cmp: None,
            indent: 1,
            lines: Vec::new(),
        }
    }

    fn emit(&mut self, s: String) {
        self.lines.push(format!("{}{s}", "  ".repeat(self.indent)));
    }

    fn canon_reg(r: Register) -> Register {
        match r {
            Register::AL | Register::AH | Register::AX | Register::EAX => Register::AX,
            Register::BL | Register::BH | Register::BX | Register::EBX => Register::BX,
            Register::CL | Register::CH | Register::CX | Register::ECX => Register::CX,
            Register::DL | Register::DH | Register::DX | Register::EDX => Register::DX,
            Register::SI | Register::ESI => Register::SI,
            Register::DI | Register::EDI => Register::DI,
            Register::BP | Register::EBP => Register::BP,
            Register::SP | Register::ESP => Register::SP,
            other => other,
        }
    }

    fn reg_name(&self, r: Register) -> String {
        match Self::canon_reg(r) {
            Register::AX => if self.bitness == 32 { "eax" } else { "ax" }.to_owned(),
            Register::BX => if self.bitness == 32 { "ebx" } else { "bx" }.to_owned(),
            Register::CX => if self.bitness == 32 { "ecx" } else { "cx" }.to_owned(),
            Register::DX => if self.bitness == 32 { "edx" } else { "dx" }.to_owned(),
            Register::SI => if self.bitness == 32 { "esi" } else { "si" }.to_owned(),
            Register::DI => if self.bitness == 32 { "edi" } else { "di" }.to_owned(),
            other => format!("{other:?}").to_ascii_lowercase(),
        }
    }

    fn reg_expr(&self, r: Register) -> String {
        let cr = Self::canon_reg(r);
        self.regs
            .get(&cr)
            .cloned()
            .unwrap_or_else(|| self.reg_name(cr))
    }

    fn set_reg(&mut self, r: Register, expr: String) {
        self.regs.insert(Self::canon_reg(r), expr);
    }

    fn op_expr(&self, insn: &Instruction, op: u32) -> String {
        match insn.op_kind(op) {
            OpKind::Register => self.reg_expr(insn.op_register(op)),
            OpKind::Immediate8 => format!("{}", insn.immediate8()),
            OpKind::Immediate8to16 => format!("{}", insn.immediate8to16()),
            OpKind::Immediate8to32 => format!("{}", insn.immediate8to32()),
            OpKind::Immediate16 => format!("0x{:x}", insn.immediate16()),
            OpKind::Immediate32 => format!("0x{:x}", insn.immediate32()),
            OpKind::Memory => {
                let base = insn.memory_base();
                let disp = insn.memory_displacement64() as i64;
                if matches!(base, Register::BP | Register::EBP) {
                    if disp > 0 {
                        let first_arg = if self.bitness == 16 {
                            if self.is_far { 6i64 } else { 4i64 }
                        } else {
                            8i64
                        };
                        if disp >= first_arg {
                            return format!(
                                "arg_{}",
                                (disp - first_arg) / if self.bitness == 16 { 2 } else { 4 }
                            );
                        }
                    } else if disp < 0 {
                        return format!("local_{}", -disp);
                    }
                }
                if base != Register::None {
                    if disp >= 0 {
                        format!(
                            "*(uint{}_t *)({} + 0x{disp:x})",
                            self.bitness,
                            self.reg_expr(base)
                        )
                    } else {
                        format!(
                            "*(uint{}_t *)({} - 0x{:x})",
                            self.bitness,
                            self.reg_expr(base),
                            -disp
                        )
                    }
                } else {
                    format!(
                        "*(uint{}_t *)0x{:x}",
                        self.bitness,
                        insn.memory_displacement64()
                    )
                }
            }
            _ => "0".to_owned(),
        }
    }
}

fn format_cond_from_mnemonic(cmp: &Option<(String, String)>, m: Mnemonic) -> String {
    let (l, r) = cmp
        .clone()
        .unwrap_or_else(|| ("flags".to_owned(), "0".to_owned()));
    let sym = match m {
        Mnemonic::Je => "==",
        Mnemonic::Jne => "!=",
        Mnemonic::Jl | Mnemonic::Jb => "<",
        Mnemonic::Jle | Mnemonic::Jbe => "<=",
        Mnemonic::Jg | Mnemonic::Ja => ">",
        Mnemonic::Jge | Mnemonic::Jae => ">=",
        _ => "!= 0 /* jcc */",
    };
    if sym.contains("jcc") {
        format!("{l} {sym}")
    } else {
        format!("({l} {sym} {r})")
    }
}

fn invert_jcc(m: Mnemonic) -> Mnemonic {
    match m {
        Mnemonic::Je => Mnemonic::Jne,
        Mnemonic::Jne => Mnemonic::Je,
        Mnemonic::Jl => Mnemonic::Jge,
        Mnemonic::Jge => Mnemonic::Jl,
        Mnemonic::Jle => Mnemonic::Jg,
        Mnemonic::Jg => Mnemonic::Jle,
        Mnemonic::Jb => Mnemonic::Jae,
        Mnemonic::Jae => Mnemonic::Jb,
        Mnemonic::Jbe => Mnemonic::Ja,
        Mnemonic::Ja => Mnemonic::Jbe,
        other => other,
    }
}

fn resolve_branch_va(bitness: u32, seg_base: u64, insn: &Instruction) -> u64 {
    let t = insn.near_branch_target();
    if t == 0 {
        0
    } else if bitness == 16 {
        (seg_base & !0xffff) | (t & 0xffff)
    } else {
        t
    }
}

fn decompile_legacy_function(seg: &CodeSegment, entry_va: u64, name: &str) -> (usize, String) {
    let start_off = entry_va.saturating_sub(seg.base_va) as usize;
    let slice = &seg.bytes[start_off.min(seg.bytes.len())..];
    let mut dec = Decoder::with_ip(seg.bitness, slice, entry_va, DecoderOptions::NONE);

    let mut insns = Vec::new();
    let mut ip_to_idx = BTreeMap::new();
    while dec.can_decode() && insns.len() < 512 {
        let mut insn = Instruction::default();
        dec.decode_out(&mut insn);
        if insn.is_invalid() {
            break;
        }
        ip_to_idx.insert(insn.ip(), insns.len());
        let stop = matches!(
            insn.mnemonic(),
            Mnemonic::Ret | Mnemonic::Retf | Mnemonic::Iret | Mnemonic::Int3
        );
        insns.push(insn);
        // Stop only once past all discovered forward jump targets
        if stop
            && !insns.iter().any(|x| {
                resolve_branch_va(seg.bitness, seg.base_va, x) > insns.last().unwrap().ip()
            })
        {
            break;
        }
    }

    let size_bytes = insns.iter().map(|i| i.len()).sum();
    let is_far = seg.bitness == 16 && insns.iter().any(|x| x.mnemonic() == Mnemonic::Retf);
    let mut ctx = LegacyCtx::new(seg, is_far);
    lift_legacy_range(&mut ctx, &insns, &ip_to_idx, 0, insns.len());
    if ctx.lines.is_empty() && !insns.is_empty() {
        let mut formatter = MasmFormatter::new();
        for insn in insns.iter().take(16) {
            let mut s = String::new();
            formatter.format(insn, &mut s);
            ctx.emit(format!("__asm(\"{s}\");"));
        }
    }

    let ret_ty = if seg.bitness == 32 {
        "uint32_t"
    } else {
        "uint16_t"
    };
    let mut out = format!("{ret_ty} {name}(void) {{\n");
    for l in ctx.lines {
        out.push_str(&l);
        out.push('\n');
    }
    out.push_str("}\n");
    (size_bytes, out)
}

fn lift_legacy_range(
    ctx: &mut LegacyCtx<'_>,
    insns: &[Instruction],
    ip_to_idx: &BTreeMap<u64, usize>,
    start: usize,
    end: usize,
) {
    let mut i = start;
    while i < end {
        let insn = &insns[i];
        let m = insn.mnemonic();

        if matches!(
            m,
            Mnemonic::Je
                | Mnemonic::Jne
                | Mnemonic::Jl
                | Mnemonic::Jle
                | Mnemonic::Jg
                | Mnemonic::Jge
                | Mnemonic::Jb
                | Mnemonic::Jbe
                | Mnemonic::Ja
                | Mnemonic::Jae
        ) {
            let target_ip = resolve_branch_va(ctx.bitness, ctx.seg_base, insn);
            if let Some(&t_idx) = ip_to_idx.get(&target_ip) {
                if t_idx > i + 1 && t_idx <= end {
                    // Check if end of fallthrough block jumps over else (`JMP after_else`).
                    if insns
                        .get(t_idx - 1)
                        .is_some_and(|x| x.mnemonic() == Mnemonic::Jmp)
                    {
                        let jmp_target =
                            resolve_branch_va(ctx.bitness, ctx.seg_base, &insns[t_idx - 1]);
                        if let Some(&e_idx) = ip_to_idx.get(&jmp_target) {
                            if e_idx > t_idx && e_idx <= end {
                                let cond = format_cond_from_mnemonic(&ctx.last_cmp, invert_jcc(m));
                                ctx.emit(format!("if ({cond}) {{"));
                                ctx.indent += 1;
                                lift_legacy_range(ctx, insns, ip_to_idx, i + 1, t_idx - 1);
                                ctx.indent -= 1;
                                ctx.emit("} else {".to_owned());
                                ctx.indent += 1;
                                lift_legacy_range(ctx, insns, ip_to_idx, t_idx, e_idx);
                                ctx.indent -= 1;
                                ctx.emit("}".to_owned());
                                i = e_idx;
                                continue;
                            }
                        }
                    }
                    let cond = format_cond_from_mnemonic(&ctx.last_cmp, invert_jcc(m));
                    ctx.emit(format!("if ({cond}) {{"));
                    let pre_if_ax = ctx.regs.get(&Register::AX).cloned();
                    ctx.indent += 1;
                    lift_legacy_range(ctx, insns, ip_to_idx, i + 1, t_idx);
                    ctx.indent -= 1;
                    ctx.emit("}".to_owned());
                    let then_returns = insns[i + 1..t_idx]
                        .iter()
                        .any(|x| matches!(x.mnemonic(), Mnemonic::Ret | Mnemonic::Retf));
                    if !then_returns {
                        if let Some(ax_val) = pre_if_ax {
                            ctx.regs.insert(Register::AX, ax_val);
                        }
                    }
                    i = t_idx;
                    continue;
                }
            }
        }

        match m {
            Mnemonic::Push => {
                let op0 = insn.op0_register();
                if !matches!(
                    op0,
                    Register::BP | Register::EBP | Register::DS | Register::ES
                ) {
                    ctx.arg_stack.push(ctx.op_expr(insn, 0));
                }
            }
            Mnemonic::Pop | Mnemonic::Leave | Mnemonic::Nop => {}
            Mnemonic::Mov => {
                let dst0 = insn.op0_kind();
                let rhs = ctx.op_expr(insn, 1);
                if dst0 == OpKind::Register {
                    let dr = insn.op0_register();
                    if !matches!(dr, Register::BP | Register::EBP) {
                        ctx.set_reg(dr, rhs);
                    }
                } else {
                    let lhs = ctx.op_expr(insn, 0);
                    ctx.emit(format!("{lhs} = {rhs};"));
                }
            }
            Mnemonic::Add
            | Mnemonic::Sub
            | Mnemonic::And
            | Mnemonic::Or
            | Mnemonic::Xor
            | Mnemonic::Shl
            | Mnemonic::Shr
            | Mnemonic::Sar
            | Mnemonic::Imul => {
                if m == Mnemonic::Xor
                    && insn.op0_kind() == OpKind::Register
                    && insn.op1_kind() == OpKind::Register
                    && insn.op0_register() == insn.op1_register()
                {
                    ctx.set_reg(insn.op0_register(), "0".to_owned());
                    i += 1;
                    continue;
                }
                let sym = match m {
                    Mnemonic::Add => "+",
                    Mnemonic::Sub => "-",
                    Mnemonic::And => "&",
                    Mnemonic::Or => "|",
                    Mnemonic::Xor => "^",
                    Mnemonic::Shl => "<<",
                    Mnemonic::Shr | Mnemonic::Sar => ">>",
                    Mnemonic::Imul => "*",
                    _ => "+",
                };
                if insn.op0_kind() == OpKind::Register {
                    let dr = insn.op0_register();
                    if matches!(dr, Register::SP | Register::ESP) {
                        i += 1;
                        continue;
                    }
                    let l = ctx.reg_expr(dr);
                    let r = ctx.op_expr(insn, 1);
                    ctx.set_reg(dr, format!("({l} {sym} {r})"));
                } else {
                    let l = ctx.op_expr(insn, 0);
                    let r = ctx.op_expr(insn, 1);
                    ctx.emit(format!("{l} {sym}= {r};"));
                }
            }
            Mnemonic::Inc => {
                if insn.op0_kind() == OpKind::Register {
                    let dr = insn.op0_register();
                    let v = ctx.reg_expr(dr);
                    ctx.set_reg(dr, format!("({v} + 1)"));
                }
            }
            Mnemonic::Dec => {
                if insn.op0_kind() == OpKind::Register {
                    let dr = insn.op0_register();
                    let v = ctx.reg_expr(dr);
                    ctx.set_reg(dr, format!("({v} - 1)"));
                }
            }
            Mnemonic::Neg | Mnemonic::Not => {
                if insn.op0_kind() == OpKind::Register {
                    let dr = insn.op0_register();
                    let v = ctx.reg_expr(dr);
                    let sym = if m == Mnemonic::Neg { "-" } else { "~" };
                    ctx.set_reg(dr, format!("{sym}({v})"));
                }
            }
            Mnemonic::Cmp => {
                ctx.last_cmp = Some((ctx.op_expr(insn, 0), ctx.op_expr(insn, 1)));
            }
            Mnemonic::Test => {
                let l = ctx.op_expr(insn, 0);
                let r = ctx.op_expr(insn, 1);
                let lhs = if l == r { l } else { format!("({l} & {r})") };
                ctx.last_cmp = Some((lhs, "0".to_owned()));
            }
            Mnemonic::Call => {
                let insn_off = insn.ip().saturating_sub(ctx.seg_base) as usize;
                let callee = ctx
                    .relocs
                    .get(&insn_off)
                    .or_else(|| ctx.relocs.get(&(insn_off + 1)))
                    .cloned()
                    .unwrap_or_else(|| {
                        let t = resolve_branch_va(ctx.bitness, ctx.seg_base, insn);
                        if t != 0 {
                            format!("sub_0x{t:x}")
                        } else {
                            "far_call".to_owned()
                        }
                    });
                let args: Vec<String> = ctx.arg_stack.drain(..).collect();
                let res_var = format!("call_res_{}", i);
                ctx.emit(format!(
                    "uint{}_t {res_var} = {callee}({});",
                    ctx.bitness,
                    args.join(", ")
                ));
                ctx.set_reg(Register::AX, res_var);
            }
            Mnemonic::Int => {
                ctx.emit(format!("__int(0x{:x});", insn.immediate8()));
            }
            Mnemonic::Ret | Mnemonic::Retf => {
                let ax = ctx.reg_expr(Register::AX);
                ctx.emit(format!("return {ax};"));
            }
            Mnemonic::Jmp => {
                let t = resolve_branch_va(ctx.bitness, ctx.seg_base, insn);
                ctx.emit(format!("goto loc_0x{t:x};"));
            }
            _ => {}
        }
        i += 1;
    }
}

pub fn decompile_bytes(bytes: &[u8], selector: Option<&str>) -> Result<LegacyDecompileReport> {
    ensure!(
        bytes.len() <= MAX_LEGACY_BYTES,
        "legacy executable exceeds 32 MiB limit"
    );
    ensure!(
        bytes.len() >= 64 && &bytes[0..2] == b"MZ",
        "missing MZ DOS stub"
    );
    let lfanew = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    let sig = bytes
        .get(lfanew..lfanew + 2)
        .context("e_lfanew out of bounds")?;

    let mut loaded = match sig {
        b"NE" => load_ne(bytes, lfanew)?,
        b"LE" => load_le_lx(bytes, lfanew, false)?,
        b"LX" => load_le_lx(bytes, lfanew, true)?,
        _ => bail!("input is not a 16/32-bit NE, LE, or LX executable"),
    };

    ensure!(
        !loaded.segments.is_empty(),
        "no non-empty executable code segments found in {} header",
        loaded.format
    );

    let known_vas: Vec<u64> = loaded.entries.iter().map(|e| e.0).collect();
    for seg in &loaded.segments {
        for (p_va, p_name) in find_prologue_starts(seg, &known_vas) {
            loaded.entries.push((p_va, p_name, None));
        }
    }
    if loaded.entries.is_empty() {
        let seg = &loaded.segments[0];
        loaded
            .entries
            .push((seg.base_va, "entry_0".to_owned(), None));
    }

    let mut functions = Vec::new();
    let mut c_code = format!(
        "// Decompiled from {} module '{}' by Cuts Anything\n#include <stdint.h>\n\n",
        loaded.format,
        loaded.module_name.as_deref().unwrap_or("unnamed")
    );

    for (va, name, ordinal) in loaded.entries {
        if let Some(flt) = selector {
            let addr_s = format!("0x{va:x}");
            if name != flt && !addr_s.eq_ignore_ascii_case(flt) {
                continue;
            }
        }
        let seg_num = ((va >> 16) as u16).max(1);
        let seg_opt = loaded
            .segments
            .iter()
            .find(|s| va >= s.base_va && va < s.base_va + (s.bytes.len() as u64))
            .or_else(|| loaded.segments.iter().find(|s| s.index_1 == seg_num))
            .or_else(|| loaded.segments.first());
        let Some(seg) = seg_opt else {
            continue;
        };
        let (size_bytes, fn_c) = decompile_legacy_function(seg, va, &name);
        functions.push(LegacyFunctionInfo {
            name,
            address: format!("0x{va:x}"),
            ordinal,
            bitness: seg.bitness,
            size_bytes,
        });
        c_code.push_str(&fn_c);
        c_code.push('\n');
    }

    ensure!(
        !functions.is_empty(),
        "no matching legacy functions decoded"
    );
    Ok(LegacyDecompileReport {
        status: "complete",
        format: loaded.format.to_owned(),
        module_name: loaded.module_name,
        imported_modules: loaded.imported_modules,
        segment_count: loaded.segments.len(),
        function_count: functions.len(),
        functions,
        c_code,
    })
}

#[cfg(test)]
pub(crate) fn build_sample_ne_dll() -> Vec<u8> {
    // 16-bit NE DLL "CALCDLL" exporting ordinal #1 "COMPUTE" (push bp; mov bp,sp; mov ax,[bp+6]; add ax,[bp+8]; cmp ax, 100; jle ok; push 1; call far USER.1; ok: pop bp; retf 4)
    let code: Vec<u8> = vec![
        0x55, // push bp
        0x8b, 0xec, // mov bp, sp
        0x8b, 0x46, 0x06, // mov ax, [bp+6]  -> arg_0
        0x03, 0x46, 0x08, // add ax, [bp+8]  -> arg_1
        0x3d, 0x64, 0x00, // cmp ax, 100
        0x7e, 0x08, // jle +8 -> pop bp
        0x6a, 0x01, // push 1
        0x9a, 0x00, 0x00, 0x00,
        0x00, // call far 0000:0000 (reloc @ 0x10 -> USER.1 MessageBox)
        0x5d, // pop bp
        0xca, 0x04, 0x00, // retf 4
    ];
    let lfanew = 0x80usize;
    let segtab_rel = 0x40usize;
    let restab_rel = 0x48usize;
    let modtab_rel = 0x5cusize;
    let imptab_rel = 0x5eusize;
    let enttab_rel = 0x64usize;
    let seg_sector = 1usize; // offset 0x200 with shift=9
    let seg_off = seg_sector << 9;
    let reloc_off = seg_off + code.len();
    let total = reloc_off + 2 + 8;

    let mut ne = vec![0u8; total];
    ne[0..2].copy_from_slice(b"MZ");
    ne[0x3c..0x40].copy_from_slice(&(lfanew as u32).to_le_bytes());

    ne[lfanew..lfanew + 2].copy_from_slice(b"NE");
    ne[lfanew + 0x04..lfanew + 0x06].copy_from_slice(&(enttab_rel as u16).to_le_bytes());
    ne[lfanew + 0x06..lfanew + 0x08].copy_from_slice(&6u16.to_le_bytes()); // enttab len
    ne[lfanew + 0x0c..lfanew + 0x0e].copy_from_slice(&0x8302u16.to_le_bytes()); // DLL flags
    ne[lfanew + 0x1c..lfanew + 0x1e].copy_from_slice(&1u16.to_le_bytes()); // cseg = 1
    ne[lfanew + 0x1e..lfanew + 0x20].copy_from_slice(&1u16.to_le_bytes()); // cmod = 1
    ne[lfanew + 0x22..lfanew + 0x24].copy_from_slice(&(segtab_rel as u16).to_le_bytes());
    ne[lfanew + 0x26..lfanew + 0x28].copy_from_slice(&(restab_rel as u16).to_le_bytes());
    ne[lfanew + 0x28..lfanew + 0x2a].copy_from_slice(&(modtab_rel as u16).to_le_bytes());
    ne[lfanew + 0x2a..lfanew + 0x2c].copy_from_slice(&(imptab_rel as u16).to_le_bytes());
    ne[lfanew + 0x32..lfanew + 0x34].copy_from_slice(&9u16.to_le_bytes()); // shift 9
    ne[lfanew + 0x36] = 2; // target_os windows

    // Segtab entry 0 (code, has relocs = 0x0100)
    let st = lfanew + segtab_rel;
    ne[st..st + 2].copy_from_slice(&(seg_sector as u16).to_le_bytes());
    ne[st + 2..st + 4].copy_from_slice(&(code.len() as u16).to_le_bytes());
    ne[st + 4..st + 6].copy_from_slice(&0x0100u16.to_le_bytes());

    // Restab: "CALCDLL" ord 0, "COMPUTE" ord 1, 0
    let rt = lfanew + restab_rel;
    let res_data = b"\x07CALCDLL\x00\x00\x07COMPUTE\x01\x00\x00";
    ne[rt..rt + res_data.len()].copy_from_slice(res_data);

    // Modtab + Imptab: module 1 = "USER"
    ne[lfanew + modtab_rel..lfanew + modtab_rel + 2].copy_from_slice(&0u16.to_le_bytes());
    ne[lfanew + imptab_rel..lfanew + imptab_rel + 5].copy_from_slice(b"\x04USER");

    // Enttab: 1 fixed entry in seg 1, flags=1, off=0
    let et = lfanew + enttab_rel;
    ne[et] = 1;
    ne[et + 1] = 1; // fixed seg 1
    ne[et + 2] = 1;
    ne[et + 3..et + 5].copy_from_slice(&0u16.to_le_bytes());
    ne[et + 5] = 0;

    // Code + 1 import-ordinal relocation at offset 17 (`9a <off16> <seg16>`, call starts at 16)
    ne[seg_off..seg_off + code.len()].copy_from_slice(&code);
    ne[reloc_off..reloc_off + 2].copy_from_slice(&1u16.to_le_bytes());
    ne[reloc_off + 2] = 3; // far pointer
    ne[reloc_off + 3] = 1; // IMPORTORDINAL
    ne[reloc_off + 4..reloc_off + 6].copy_from_slice(&17u16.to_le_bytes()); // target_off in insn
    ne[reloc_off + 6..reloc_off + 8].copy_from_slice(&1u16.to_le_bytes()); // mod 1 (USER)
    ne[reloc_off + 8..reloc_off + 10].copy_from_slice(&1u16.to_le_bytes()); // ord 1 (MessageBox)
    ne
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ne_16bit_decompiler_resolves_imports_args_and_control_flow() {
        let ne = build_sample_ne_dll();
        let rep = decompile_bytes(&ne, None).unwrap();
        assert_eq!(rep.module_name.as_deref(), Some("CALCDLL"));
        assert_eq!(rep.imported_modules, vec!["USER"]);
        assert!(rep.c_code.contains("uint16_t COMPUTE(void)"));
        assert!(rep.c_code.contains("(arg_0 + arg_1)"));
        assert!(rep.c_code.contains("USER_MessageBox(1)"));
        assert!(rep.c_code.contains("if (((arg_0 + arg_1) > 0x64)) {"));
        assert!(rep.c_code.contains("return"));
    }
}
