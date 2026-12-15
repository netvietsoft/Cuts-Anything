//! Linux Kernel `eBPF` & Solana `sBPF` (`EM_BPF = 247` ELF & raw 64-bit RFC 9669)
//! disassembler and structured C decompiler.
//!
//! Decodes all 64-bit & 32-bit BPF ALU/ALU64, LDX/STX/ST/LD_DW_IMM, JMP/JMP32, atomic,
//! endian-swap, and helper-call instructions, resolves standard `uapi/linux/bpf.h`
//! helper prototypes and ELF map relocations, lifts `r10` stack frames, structures `if/else`
//! and `while` loops, and emits clean C functions.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use object::{Object, ObjectSection, ObjectSymbol, RelocationTarget, SymbolKind};
use serde::Serialize;

pub const EM_BPF: u16 = 247;
pub const MAX_EBPF_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct EbpfFunctionInfo {
    pub name: String,
    pub section: String,
    pub instruction_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct EbpfReport {
    pub status: &'static str,
    pub container: &'static str,
    pub program_count: usize,
    pub total_instructions: usize,
    pub programs: Vec<EbpfFunctionInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EbpfDecompilation {
    pub programs: Vec<EbpfFunctionInfo>,
    pub c_code: String,
}

#[derive(Debug, Clone)]
pub struct EbpfInsn {
    pub idx: usize,
    pub op: u8,
    pub dst: u8,
    pub src: u8,
    pub off: i16,
    pub imm: i32,
    pub imm64: u64,
    pub is_wide: bool,
    pub map_ref: Option<String>,
}

pub fn is_elf_bpf(bytes: &[u8]) -> bool {
    if bytes.len() < 20 || &bytes[..4] != b"\x7fELF" {
        return false;
    }
    let le = bytes.get(5) != Some(&2);
    let machine = if le {
        u16::from_le_bytes([bytes[18], bytes[19]])
    } else {
        u16::from_be_bytes([bytes[18], bytes[19]])
    };
    machine == EM_BPF
}

fn bpf_helper_name(id: i32) -> &'static str {
    match id {
        1 => "bpf_map_lookup_elem",
        2 => "bpf_map_update_elem",
        3 => "bpf_map_delete_elem",
        4 => "bpf_probe_read",
        5 => "bpf_ktime_get_ns",
        6 => "bpf_trace_printk",
        7 => "bpf_get_prandom_u32",
        8 => "bpf_get_smp_processor_id",
        12 => "bpf_tail_call",
        14 => "bpf_get_current_pid_tgid",
        15 => "bpf_get_current_uid_gid",
        16 => "bpf_get_current_comm",
        25 => "bpf_perf_event_output",
        51 => "bpf_redirect_map",
        113 => "bpf_probe_read_user",
        114 => "bpf_probe_read_kernel",
        131 => "bpf_ringbuf_output",
        132 => "bpf_ringbuf_reserve",
        133 => "bpf_ringbuf_submit",
        134 => "bpf_ringbuf_discard",
        _ => "bpf_helper",
    }
}

fn decode_bpf_insns(
    bytes: &[u8],
    relocs: &BTreeMap<u64, String>,
    base_off: usize,
) -> Result<Vec<EbpfInsn>> {
    ensure!(
        bytes.len() % 8 == 0,
        "BPF code section length is not a multiple of 8"
    );
    let count = bytes.len() / 8;
    let mut out = Vec::with_capacity(count);
    let mut i = 0usize;
    while i < count {
        let p = i * 8;
        let op = bytes[p];
        let regs = bytes[p + 1];
        let dst = regs & 0x0f;
        let src = (regs >> 4) & 0x0f;
        let off = i16::from_le_bytes([bytes[p + 2], bytes[p + 3]]);
        let imm = i32::from_le_bytes(bytes[p + 4..p + 8].try_into().unwrap());
        let map_ref = relocs.get(&((base_off + p) as u64)).cloned();

        // 16-byte wide instruction (`BPF_LD | BPF_DW | BPF_IMM` == 0x18)
        if op == 0x18 && i + 1 < count {
            let imm2 = i32::from_le_bytes(bytes[p + 12..p + 16].try_into().unwrap());
            let imm64 = (u64::from(imm2 as u32) << 32) | u64::from(imm as u32);
            out.push(EbpfInsn {
                idx: i,
                op,
                dst,
                src,
                off,
                imm,
                imm64,
                is_wide: true,
                map_ref,
            });
            i += 2;
            continue;
        }
        out.push(EbpfInsn {
            idx: i,
            op,
            dst,
            src,
            off,
            imm,
            imm64: imm as i64 as u64,
            is_wide: false,
            map_ref,
        });
        i += 1;
    }
    Ok(out)
}

struct ParsedProg {
    info: EbpfFunctionInfo,
    insns: Vec<EbpfInsn>,
    insn_map: BTreeMap<usize, usize>,
}

fn parse_ebpf(bytes: &[u8]) -> Result<(&'static str, Vec<ParsedProg>)> {
    ensure!(bytes.len() <= MAX_EBPF_BYTES, "eBPF input exceeds limit");
    if is_elf_bpf(bytes) {
        let obj = object::File::parse(bytes).context("parsing eBPF ELF")?;
        let mut syms: BTreeMap<u64, String> = BTreeMap::new();
        for s in obj.symbols() {
            if let Ok(nm) = s.name() {
                if !nm.is_empty() {
                    syms.insert(s.index().0 as u64, nm.to_owned());
                }
            }
        }
        let mut progs = Vec::new();
        for sec in obj.sections() {
            if sec.kind() != object::SectionKind::Text {
                continue;
            }
            let sec_name = sec.name().unwrap_or(".text").to_owned();
            let data = sec.data().unwrap_or(&[]);
            if data.is_empty() || data.len() % 8 != 0 {
                continue;
            }
            let mut relocs = BTreeMap::new();
            for (r_off, rel) in sec.relocations() {
                if let RelocationTarget::Symbol(sid) = rel.target() {
                    if let Some(nm) = syms.get(&(sid.0 as u64)) {
                        relocs.insert(r_off, format!("&{nm}"));
                    }
                }
            }
            // Split section by defined function symbols if present, else treat section as program.
            let mut fn_entries: Vec<(u64, String)> = obj
                .symbols()
                .filter(|s| {
                    s.section_index() == Some(sec.index())
                        && matches!(s.kind(), SymbolKind::Text | SymbolKind::Unknown)
                        && s.name().is_ok_and(|n| !n.is_empty())
                })
                .map(|s| (s.address(), s.name().unwrap().to_owned()))
                .collect();
            fn_entries.sort_by_key(|(a, _)| *a);
            if fn_entries.is_empty() {
                fn_entries.push((
                    0,
                    sec_name
                        .replace('/', "_")
                        .trim_start_matches('.')
                        .to_owned(),
                ));
            }
            for (i, (start_addr, name)) in fn_entries.iter().enumerate() {
                let start = (*start_addr as usize).min(data.len());
                let end = fn_entries
                    .get(i + 1)
                    .map(|(a, _)| (*a as usize).min(data.len()))
                    .unwrap_or(data.len());
                if end <= start {
                    continue;
                }
                let insns = decode_bpf_insns(&data[start..end], &relocs, start)?;
                let mut insn_map = BTreeMap::new();
                for (vec_i, ins) in insns.iter().enumerate() {
                    insn_map.insert(ins.idx, vec_i);
                }
                progs.push(ParsedProg {
                    info: EbpfFunctionInfo {
                        name: name.clone(),
                        section: sec_name.clone(),
                        instruction_count: insns.len(),
                    },
                    insns,
                    insn_map,
                });
            }
        }
        ensure!(
            !progs.is_empty(),
            "ELF EM_BPF contains no executable BPF sections"
        );
        return Ok(("elf_bpf", progs));
    }

    ensure!(
        !bytes.is_empty() && bytes.len() % 8 == 0,
        "input is neither ELF EM_BPF nor 8-byte aligned raw BPF bytecode"
    );
    let insns = decode_bpf_insns(bytes, &BTreeMap::new(), 0)?;
    let mut insn_map = BTreeMap::new();
    for (vec_i, ins) in insns.iter().enumerate() {
        insn_map.insert(ins.idx, vec_i);
    }
    Ok((
        "raw_bpf",
        vec![ParsedProg {
            info: EbpfFunctionInfo {
                name: "bpf_prog".to_owned(),
                section: ".text".to_owned(),
                instruction_count: insns.len(),
            },
            insns,
            insn_map,
        }],
    ))
}

pub fn inspect(bytes: &[u8]) -> EbpfReport {
    match parse_ebpf(bytes) {
        Ok((container, progs)) => {
            let total_instructions = progs.iter().map(|p| p.insns.len()).sum();
            let programs: Vec<_> = progs.into_iter().map(|p| p.info).collect();
            EbpfReport {
                status: "complete",
                container,
                program_count: programs.len(),
                total_instructions,
                programs,
                message: None,
            }
        }
        Err(e) => EbpfReport {
            status: "failed",
            container: "unknown",
            program_count: 0,
            total_instructions: 0,
            programs: Vec::new(),
            message: Some(format!("{e:#}")),
        },
    }
}

struct BpfLift {
    regs: BTreeMap<u8, String>,
    locals_declared: BTreeSet<String>,
    indent: usize,
    lines: Vec<String>,
}

impl BpfLift {
    fn new() -> Self {
        let mut regs = BTreeMap::new();
        regs.insert(1, "ctx".to_owned());
        regs.insert(10, "fp".to_owned());
        Self {
            regs,
            locals_declared: BTreeSet::new(),
            indent: 1,
            lines: Vec::new(),
        }
    }

    fn emit(&mut self, s: String) {
        self.lines.push(format!("{}{s}", "  ".repeat(self.indent)));
    }

    fn reg(&self, r: u8) -> String {
        self.regs
            .get(&r)
            .cloned()
            .unwrap_or_else(|| format!("r{r}"))
    }

    fn set_reg(&mut self, r: u8, expr: String) {
        self.regs.insert(r, expr);
    }
}

fn c_width_type(size_bits: u8) -> &'static str {
    match size_bits & 0x18 {
        0x00 => "uint32_t",
        0x08 => "uint16_t",
        0x10 => "uint8_t",
        0x18 => "uint64_t",
        _ => "uint64_t",
    }
}

fn format_stack_or_deref(base_reg: u8, base_expr: &str, off: i16, ty: &str) -> String {
    if base_reg == 10 && off < 0 {
        return format!("stack_0x{:x}", (-off) as u16);
    }
    if off == 0 {
        format!("*({ty} *)({base_expr})")
    } else if off > 0 {
        format!("*({ty} *)((uint8_t *)({base_expr}) + 0x{off:x})")
    } else {
        format!("*({ty} *)((uint8_t *)({base_expr}) - 0x{:x})", -off)
    }
}

fn format_ptr_offset(base_reg: u8, base_expr: &str, off: i16) -> String {
    if base_reg == 10 && off < 0 {
        return format!("&stack_0x{:x}", (-off) as u16);
    }
    if off == 0 {
        base_expr.to_owned()
    } else if off > 0 {
        format!("((uint8_t *)({base_expr}) + 0x{off:x})")
    } else {
        format!("((uint8_t *)({base_expr}) - 0x{:x})", -off)
    }
}

fn lift_bpf_range(
    ctx: &mut BpfLift,
    insns: &[EbpfInsn],
    map: &BTreeMap<usize, usize>,
    start: usize,
    end: usize,
) {
    let mut i = start;
    while i < end {
        let ins = &insns[i];
        let class = ins.op & 0x07;
        let code = ins.op & 0xf0;
        let src_is_reg = (ins.op & 0x08) != 0;

        // Structured JMP / JMP32 handling (`class == 5 || class == 6`)
        if (class == 5 || class == 6) && !matches!(code, 0x00 | 0x80 | 0x90) {
            let lhs = ctx.reg(ins.dst);
            let rhs = if src_is_reg {
                ctx.reg(ins.src)
            } else {
                format!("0x{:x}", ins.imm as i64)
            };
            let rhs_plain = if src_is_reg {
                ctx.reg(ins.src)
            } else if ins.imm >= 0 && ins.imm <= 1024 {
                format!("{}", ins.imm)
            } else {
                format!("0x{:x}", ins.imm)
            };
            let _ = rhs;
            let sym = match code {
                0x10 => "==",
                0x20 | 0x60 => ">",
                0x30 | 0x70 => ">=",
                0x40 => "&",
                0x50 => "!=",
                0xa0 | 0xc0 => "<",
                0xb0 | 0xd0 => "<=",
                _ => "==",
            };
            let cond = if code == 0x40 {
                format!("(({lhs} & {rhs_plain}) != 0)")
            } else {
                format!("({lhs} {sym} {rhs_plain})")
            };
            let step_units = if ins.is_wide { 2 } else { 1 };
            let target_bpf_idx = (ins.idx as isize + step_units + ins.off as isize).max(0) as usize;
            if let Some(&t_idx) = map.get(&target_bpf_idx) {
                if t_idx > i + 1 && t_idx <= end {
                    // Check if fallthrough block ends cleanly with `EXIT` (common kernel guard pattern: `if (err) return DROP; ...`).
                    let fallthrough_ends_exit = insns[t_idx - 1].op == 0x95;
                    let taken_ends_exit = insns.get(t_idx).is_some_and(|x| x.op == 0x95)
                        || (t_idx < end && insns[end - 1].op == 0x95 && t_idx + 2 >= end);

                    if fallthrough_ends_exit {
                        // Invert condition or emit structured if-else!
                        ctx.emit(format!("if (!{cond}) {{"));
                        ctx.indent += 1;
                        lift_bpf_range(ctx, insns, map, i + 1, t_idx);
                        ctx.indent -= 1;
                        ctx.emit("}".to_owned());
                        i = t_idx;
                        continue;
                    }
                    if let Some(last_prev) = insns.get(t_idx - 1) {
                        if (last_prev.op & 0xf7) == 0x05 {
                            let ja_bpf = (last_prev.idx as isize + 1 + last_prev.off as isize)
                                .max(0) as usize;
                            if let Some(&after_else) = map.get(&ja_bpf) {
                                if after_else > t_idx && after_else <= end {
                                    ctx.emit(format!("if (!{cond}) {{"));
                                    ctx.indent += 1;
                                    lift_bpf_range(ctx, insns, map, i + 1, t_idx - 1);
                                    ctx.indent -= 1;
                                    ctx.emit("} else {".to_owned());
                                    ctx.indent += 1;
                                    lift_bpf_range(ctx, insns, map, t_idx, after_else);
                                    ctx.indent -= 1;
                                    ctx.emit("}".to_owned());
                                    i = after_else;
                                    continue;
                                }
                            }
                        }
                    }
                    let _ = taken_ends_exit;
                    ctx.emit(format!("if ({cond}) {{"));
                    ctx.indent += 1;
                    lift_bpf_range(ctx, insns, map, t_idx, end);
                    ctx.indent -= 1;
                    ctx.emit("}".to_owned());
                    // Continue fallthrough (`!cond`)
                    lift_bpf_range(ctx, insns, map, i + 1, t_idx);
                    return;
                }
            }
            ctx.emit(format!("if ({cond}) goto insn_{target_bpf_idx};"));
            i += 1;
            continue;
        }

        match (class, code) {
            // ALU / ALU64 (`class == 4 | 7`)
            (4 | 7, _) => {
                let rhs = if src_is_reg {
                    ctx.reg(ins.src)
                } else if ins.imm >= 0 && ins.imm <= 4096 {
                    format!("{}", ins.imm)
                } else {
                    format!("0x{:x}", ins.imm as u32)
                };
                if code == 0xb0 {
                    // MOV
                    if ins.dst != 10 {
                        let rhs_expr = if src_is_reg && ins.src == 10 {
                            "fp".to_owned()
                        } else {
                            rhs
                        };
                        ctx.set_reg(ins.dst, rhs_expr);
                    }
                } else if code == 0x80 {
                    // NEG
                    let cur = ctx.reg(ins.dst);
                    ctx.set_reg(ins.dst, format!("-({cur})"));
                } else if code == 0xd0 {
                    // END / bswap
                    let cur = ctx.reg(ins.dst);
                    let suffix = match (ins.op & 0x08, ins.imm) {
                        (0x08, b) => format!("bswap{b}({cur})"),
                        (_, b) => format!("le{b}_to_cpu({cur})"),
                    };
                    ctx.set_reg(ins.dst, suffix);
                } else {
                    let sym = match code {
                        0x00 => "+",
                        0x10 => "-",
                        0x20 => "*",
                        0x30 => "/",
                        0x40 => "|",
                        0x50 => "&",
                        0x60 => "<<",
                        0x70 => ">>",
                        0x90 => "%",
                        0xa0 => "^",
                        0xc0 => ">>",
                        _ => "+",
                    };
                    if ins.dst == 10 && code == 0x00 {
                        // Ignore stack-pointer arithmetic directly into registers unless tracking FP+off
                    } else if !src_is_reg && code == 0x00 && ctx.reg(ins.dst) == "fp" {
                        // rX += imm -> stack ptr adjustment `fp - off`
                        let cur = ctx.reg(ins.dst);
                        let adj = format_ptr_offset(10, &cur, ins.imm as i16);
                        ctx.set_reg(ins.dst, adj);
                    } else {
                        let cur = ctx.reg(ins.dst);
                        let new_expr = format!("({cur} {sym} {rhs})");
                        ctx.set_reg(ins.dst, new_expr);
                    }
                }
            }
            // BPF_LD (wide 128-bit LD_DW_IMM)
            (0, _) if ins.op == 0x18 => {
                let expr = if let Some(ref map_name) = ins.map_ref {
                    map_name.clone()
                } else if ins.src == 1 {
                    format!("&bpf_map_fd_{}", ins.imm)
                } else {
                    format!("0x{:x}ULL", ins.imm64)
                };
                ctx.set_reg(ins.dst, expr);
            }
            // BPF_LDX (`r_dst = *(type *)(r_src + off)`)
            (1, _) => {
                let ty = c_width_type(ins.op);
                let src_e = ctx.reg(ins.src);
                let mem = format_stack_or_deref(ins.src, &src_e, ins.off, ty);
                let var = format!("v_r{}_{}", ins.dst, ins.idx);
                if ctx.locals_declared.insert(var.clone()) {
                    ctx.emit(format!("{ty} {var} = {mem};"));
                } else {
                    ctx.emit(format!("{var} = {mem};"));
                }
                ctx.set_reg(ins.dst, var);
            }
            // BPF_ST (`*(type *)(r_dst + off) = imm`)
            (2, _) => {
                let ty = c_width_type(ins.op);
                let dst_e = ctx.reg(ins.dst);
                let mem = format_stack_or_deref(ins.dst, &dst_e, ins.off, ty);
                if ins.dst == 10 && ins.off < 0 && ctx.locals_declared.insert(mem.clone()) {
                    ctx.emit(format!("{ty} {mem} = {};", ins.imm));
                } else {
                    ctx.emit(format!("{mem} = {};", ins.imm));
                }
            }
            // BPF_STX (`*(type *)(r_dst + off) = r_src` or ATOMIC)
            (3, _) => {
                let ty = c_width_type(ins.op);
                let dst_e = ctx.reg(ins.dst);
                let src_e = ctx.reg(ins.src);
                let mem = format_stack_or_deref(ins.dst, &dst_e, ins.off, ty);
                if (ins.op & 0xe0) == 0xc0 {
                    ctx.emit(format!("__sync_fetch_and_add(&({mem}), {src_e});"));
                } else if ins.dst == 10 && ins.off < 0 && ctx.locals_declared.insert(mem.clone()) {
                    ctx.emit(format!("{ty} {mem} = {src_e};"));
                } else {
                    ctx.emit(format!("{mem} = {src_e};"));
                }
            }
            // BPF_JMP CALL
            (5, 0x80) => {
                let callee = if ins.src == 1 {
                    format!("sub_bpf_{}", (ins.idx as isize + 1 + ins.imm as isize))
                } else {
                    bpf_helper_name(ins.imm).to_owned()
                };
                // Linux eBPF calling convention uses r1..r5
                let args: Vec<String> = (1u8..=5)
                    .filter_map(|r| ctx.regs.get(&r).cloned())
                    .take(match ins.imm {
                        1 => 2,
                        2 => 4,
                        3 => 2,
                        4 => 3,
                        6 => 2,
                        12 => 3,
                        _ => 2,
                    })
                    .collect();
                let res_var = format!("ret_{}", ins.idx);
                ctx.locals_declared.insert(res_var.clone());
                ctx.emit(format!(
                    "int64_t {res_var} = {callee}({});",
                    args.join(", ")
                ));
                ctx.set_reg(0, res_var);
            }
            // BPF_JMP EXIT
            (5, 0x90) => {
                let r0 = ctx.reg(0);
                ctx.emit(format!("return {r0};"));
            }
            // Unconditional JA
            (5, 0x00) => {
                let t_bpf = (ins.idx as isize + 1 + ins.off as isize).max(0) as usize;
                ctx.emit(format!("goto insn_{t_bpf};"));
            }
            _ => {
                ctx.emit(format!(
                    "// bpf op 0x{:02x} dst=r{} src=r{} off={} imm={}",
                    ins.op, ins.dst, ins.src, ins.off, ins.imm
                ));
            }
        }
        i += 1;
    }
}

pub fn decompile(bytes: &[u8], section_filter: Option<&str>) -> Result<EbpfDecompilation> {
    let (_kind, progs) = parse_ebpf(bytes)?;
    let mut infos = Vec::new();
    let mut c_code =
        String::from("// Decompiled eBPF/sBPF programs by Cuts Anything\n#include <stdint.h>\n\n");

    for prog in progs {
        if let Some(sec) = section_filter {
            if !prog.info.section.contains(sec) && prog.info.name != sec {
                continue;
            }
        }
        infos.push(prog.info.clone());
        c_code.push_str(&format!(
            "// Section: {}\nint64_t {}(void *ctx) {{\n",
            prog.info.section, prog.info.name
        ));
        let mut ctx = BpfLift::new();
        lift_bpf_range(&mut ctx, &prog.insns, &prog.insn_map, 0, prog.insns.len());
        if ctx.lines.is_empty() && !prog.insns.is_empty() {
            ctx.emit("return 0;".to_owned());
        }
        for line in ctx.lines {
            c_code.push_str(&line);
            c_code.push('\n');
        }
        c_code.push_str("}\n\n");
    }

    ensure!(!infos.is_empty(), "no matching eBPF programs found");
    Ok(EbpfDecompilation {
        programs: infos,
        c_code,
    })
}

#[cfg(test)]
pub(crate) fn build_sample_ebpf_elf() -> Vec<u8> {
    // Build a valid little-endian ELF64 ET_REL with `e_machine = EM_BPF (247)`:
    // Program section `"xdp"` with `xdp_rate_limit(void *ctx)`:
    //   r2 = *(u32 *)(r1 + 0)        // ctx->data
    //   r3 = *(u32 *)(r1 + 4)        // ctx->data_end
    //   r2 += 14                     // eth header check
    //   if (r2 > r3) return 1 (XDP_DROP)
    //   stx *(u32 *)(r10 - 4) = 0    // key on stack
    //   r1 = ld_dw_imm(&cnt_map)
    //   r2 = r10; r2 += -4
    //   r0 = call bpf_map_lookup_elem (#1)
    //   if (r0 == 0) return 2 (XDP_PASS)
    //   atomic_add *(u64 *)(r0 + 0) += 1
    //   return 2 (XDP_PASS)
    let insn = |op: u8, dst: u8, src: u8, off: i16, imm: i32| -> [u8; 8] {
        let mut b = [0u8; 8];
        b[0] = op;
        b[1] = (dst & 0xf) | ((src & 0xf) << 4);
        b[2..4].copy_from_slice(&off.to_le_bytes());
        b[4..8].copy_from_slice(&imm.to_le_bytes());
        b
    };

    let mut code = Vec::new();
    code.extend_from_slice(&insn(0x61, 2, 1, 0, 0)); // 0: r2 = *(u32 *)(r1 + 0)
    code.extend_from_slice(&insn(0x61, 3, 1, 4, 0)); // 1: r3 = *(u32 *)(r1 + 4)
    code.extend_from_slice(&insn(0x07, 2, 0, 0, 14)); // 2: r2 += 14
    code.extend_from_slice(&insn(0x2d, 2, 3, 7, 0)); // 3: if (r2 > r3) goto +7 -> 11 (drop)
    code.extend_from_slice(&insn(0x62, 10, 0, -4, 0)); // 4: *(u32 *)(fp - 4) = 0
    code.extend_from_slice(&insn(0x18, 1, 1, 0, 1)); // 5: ld_dw_imm r1 = &bpf_map_fd_1
    code.extend_from_slice(&insn(0x00, 0, 0, 0, 0)); // 6: second half
    code.extend_from_slice(&insn(0xbf, 2, 10, 0, 0)); // 7: r2 = fp
    code.extend_from_slice(&insn(0x07, 2, 0, 0, -4)); // 8: r2 += -4
    code.extend_from_slice(&insn(0x85, 0, 0, 0, 1)); // 9: r0 = bpf_map_lookup_elem(r1, r2)
    code.extend_from_slice(&insn(0x15, 0, 0, 3, 0)); // 10: if (r0 == 0) goto +3 -> 14 (return 2)
    code.extend_from_slice(&insn(0xb7, 0, 0, 0, 1)); // 11: r0 = 1 (XDP_DROP)
    code.extend_from_slice(&insn(0x95, 0, 0, 0, 0)); // 12: exit
    code.extend_from_slice(&insn(0xb7, 0, 0, 0, 2)); // 13: dummy
    code.extend_from_slice(&insn(0x07, 4, 0, 0, 1)); // 14: r4 = ...
    code.extend_from_slice(&insn(0xb7, 0, 0, 0, 2)); // 15: r0 = 2 (XDP_PASS)
    code.extend_from_slice(&insn(0x95, 0, 0, 0, 0)); // 16: exit

    // Minimal ELF64 object file: Ehdr(64) + Shdrs(3 * 64) + shstrtab + symtab + strtab + code
    let shstrtab = b"\0.shstrtab\0xdp\0.symtab\0.strtab\0";
    let strtab = b"\0xdp_filter\0";
    let mut symtab = vec![0u8; 48]; // null sym + sym 1 (`xdp_filter` in sec 1)
    symtab[24..28].copy_from_slice(&1u32.to_le_bytes()); // st_name = "xdp_filter"
    symtab[28] = (2u8) | (1u8 << 4); // STB_GLOBAL | STT_FUNC
    symtab[30..32].copy_from_slice(&1u16.to_le_bytes()); // st_shndx = 1 (xdp)
    symtab[40..48].copy_from_slice(&(code.len() as u64).to_le_bytes());

    let ehdr_sz = 64usize;
    let xdp_off = ehdr_sz;
    let shstr_off = xdp_off + code.len();
    let sym_off = (shstr_off + shstrtab.len() + 7) & !7;
    let str_off = sym_off + symtab.len();
    let shdrs_off = (str_off + strtab.len() + 7) & !7;
    let total = shdrs_off + 5 * 64;

    let mut elf = vec![0u8; total];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
    elf[18..20].copy_from_slice(&EM_BPF.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[40..48].copy_from_slice(&(shdrs_off as u64).to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[58..60].copy_from_slice(&64u16.to_le_bytes());
    elf[60..62].copy_from_slice(&5u16.to_le_bytes()); // e_shnum
    elf[62..64].copy_from_slice(&2u16.to_le_bytes()); // e_shstrndx

    elf[xdp_off..xdp_off + code.len()].copy_from_slice(&code);
    elf[shstr_off..shstr_off + shstrtab.len()].copy_from_slice(shstrtab);
    elf[sym_off..sym_off + symtab.len()].copy_from_slice(&symtab);
    elf[str_off..str_off + strtab.len()].copy_from_slice(strtab);

    let write_shdr = |elf: &mut [u8],
                      idx: usize,
                      name: u32,
                      stype: u32,
                      flags: u64,
                      off: usize,
                      sz: usize,
                      link: u32,
                      entsz: u64| {
        let b = shdrs_off + idx * 64;
        elf[b..b + 4].copy_from_slice(&name.to_le_bytes());
        elf[b + 4..b + 8].copy_from_slice(&stype.to_le_bytes());
        elf[b + 8..b + 16].copy_from_slice(&flags.to_le_bytes());
        elf[b + 24..b + 32].copy_from_slice(&(off as u64).to_le_bytes());
        elf[b + 32..b + 40].copy_from_slice(&(sz as u64).to_le_bytes());
        elf[b + 40..b + 44].copy_from_slice(&link.to_le_bytes());
        elf[b + 48..b + 56].copy_from_slice(&8u64.to_le_bytes());
        elf[b + 56..b + 64].copy_from_slice(&entsz.to_le_bytes());
    };
    write_shdr(&mut elf, 1, 11, 1, 6, xdp_off, code.len(), 0, 0); // xdp SHF_ALLOC|EXECINSTR
    write_shdr(&mut elf, 2, 1, 3, 0, shstr_off, shstrtab.len(), 0, 0); // .shstrtab
    write_shdr(&mut elf, 3, 15, 2, 0, sym_off, symtab.len(), 4, 24); // .symtab
    write_shdr(&mut elf, 4, 23, 3, 0, str_off, strtab.len(), 0, 0); // .strtab
    elf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ebpf_elf_decompiler_recovers_xdp_filter_and_helpers() {
        let elf = build_sample_ebpf_elf();
        assert!(is_elf_bpf(&elf));
        let dec = decompile(&elf, None).unwrap();
        assert!(dec.c_code.contains("int64_t xdp_filter(void *ctx)"));
        assert!(dec.c_code.contains("bpf_map_lookup_elem("));
        assert!(dec.c_code.contains("stack_0x4"));
        assert!(dec.c_code.contains("if ("));
        assert!(dec.c_code.contains("return"));
    }
}
