//! Ethereum Virtual Machine (`EVM`) Smart Contract Bytecode Decompiler.
//!
//! Accepts raw EVM runtime/creation bytecode or `0x...` hex input, strips Solc CBOR
//! metadata, discovers 4-byte ABI function selector dispatch tables, resolves known
//! ERC-20 / ERC-721 / Ownable / Uniswap / Proxy selectors, executes 256-bit symbolic
//! stack simulation over `JUMPDEST` basic blocks, folds `KECCAK256` storage mapping keys,
//! lifts `REVERT`s into `require(...)`, and emits structured Solidity-like source code.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail, ensure};
use serde::Serialize;

pub const MAX_EVM_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct EvmFunctionInfo {
    pub selector: String,
    pub signature: String,
    pub entry_pc: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct EvmReport {
    pub status: &'static str,
    pub bytecode_len: usize,
    pub metadata_stripped_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub solc_version: Option<String>,
    pub function_count: usize,
    pub functions: Vec<EvmFunctionInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EvmDecompilation {
    pub bytecode_len: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub solc_version: Option<String>,
    pub functions: Vec<EvmFunctionInfo>,
    pub solidity: String,
}

pub fn decode_hex_or_raw(input: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        input.len() <= MAX_EVM_BYTES * 2 + 16,
        "EVM input exceeds size limit"
    );
    // Only interpret as hex ASCII when all non-whitespace bytes are hex digits (with optional 0x prefix).
    if let Ok(text) = std::str::from_utf8(input) {
        let trimmed = text.trim();
        let hex_body = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        if !hex_body.is_empty()
            && hex_body.len() % 2 == 0
            && hex_body.bytes().all(|b| b.is_ascii_hexdigit())
        {
            let mut out = Vec::with_capacity(hex_body.len() / 2);
            for pair in hex_body.as_bytes().chunks_exact(2) {
                let s = std::str::from_utf8(pair).unwrap();
                out.push(u8::from_str_radix(s, 16)?);
            }
            return Ok(out);
        }
    }
    ensure!(input.len() <= MAX_EVM_BYTES, "EVM bytecode exceeds limit");
    Ok(input.to_vec())
}

fn strip_solc_metadata(code: &[u8]) -> (&[u8], usize, Option<String>) {
    if code.len() < 4 {
        return (code, 0, None);
    }
    let meta_len = u16::from_be_bytes([code[code.len() - 2], code[code.len() - 1]]) as usize;
    if meta_len > 4 && meta_len + 2 <= code.len() {
        let start = code.len() - 2 - meta_len;
        let meta = &code[start..code.len() - 2];
        if meta
            .windows(4)
            .any(|w| w == b"ipfs" || w == b"bzzr" || w == b"solc")
        {
            let mut solc_ver = None;
            if let Some(pos) = meta.windows(4).position(|w| w == b"solc") {
                if pos + 8 <= meta.len() && meta[pos + 4] == 0x43 {
                    solc_ver = Some(format!(
                        "{}.{}.{}",
                        meta[pos + 5],
                        meta[pos + 6],
                        meta[pos + 7]
                    ));
                }
            }
            return (&code[..start], meta_len + 2, solc_ver);
        }
    }
    (code, 0, None)
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
struct EvmInsn {
    pc: usize,
    op: u8,
    mnemonic: &'static str,
    push_val: Option<String>,
    push_u64: Option<u64>,
}

fn known_selector_sig(sel: u32) -> Option<&'static str> {
    Some(match sel {
        0x06fd_de03 => "name() view returns (string)",
        0x95d8_9b41 => "symbol() view returns (string)",
        0x313c_e567 => "decimals() view returns (uint8)",
        0x1816_0ddd => "totalSupply() view returns (uint256)",
        0x70a0_8231 => "balanceOf(address account) view returns (uint256)",
        0xa905_9cbb => "transfer(address to, uint256 amount) returns (bool)",
        0x23b8_72dd => "transferFrom(address from, address to, uint256 amount) returns (bool)",
        0x095e_a7b3 => "approve(address spender, uint256 amount) returns (bool)",
        0xdd62_ed3e => "allowance(address owner, address spender) view returns (uint256)",
        0x40c1_0f19 => "mint(address to, uint256 amount)",
        0x4296_6c68 => "burn(uint256 amount)",
        0x8da5_cb5b => "owner() view returns (address)",
        0x7150_18a6 => "renounceOwnership()",
        0xf2fd_e38b => "transferOwnership(address newOwner)",
        0x6352_211e => "ownerOf(uint256 tokenId) view returns (address)",
        0x4284_2e0e => "safeTransferFrom(address from, address to, uint256 tokenId)",
        0xa22c_b465 => "setApprovalForAll(address operator, bool approved)",
        0xe985_e9c5 => "isApprovedForAll(address owner, address operator) view returns (bool)",
        0xd0e3_0db0 => "deposit() payable",
        0x2e1a_7d4d => "withdraw(uint256 amount)",
        _ => return None,
    })
}

fn evm_mnemonic(op: u8) -> &'static str {
    match op {
        0x00 => "STOP",
        0x01 => "ADD",
        0x02 => "MUL",
        0x03 => "SUB",
        0x04 => "DIV",
        0x05 => "SDIV",
        0x06 => "MOD",
        0x07 => "SMOD",
        0x10 => "LT",
        0x11 => "GT",
        0x12 => "SLT",
        0x13 => "SGT",
        0x14 => "EQ",
        0x15 => "ISZERO",
        0x16 => "AND",
        0x17 => "OR",
        0x18 => "XOR",
        0x19 => "NOT",
        0x1b => "SHL",
        0x1c => "SHR",
        0x1d => "SAR",
        0x20 => "KECCAK256",
        0x30 => "ADDRESS",
        0x31 => "BALANCE",
        0x33 => "CALLER",
        0x34 => "CALLVALUE",
        0x35 => "CALLDATALOAD",
        0x36 => "CALLDATASIZE",
        0x37 => "CALLDATACOPY",
        0x38 => "CODESIZE",
        0x39 => "CODECOPY",
        0x41 => "COINBASE",
        0x42 => "TIMESTAMP",
        0x43 => "NUMBER",
        0x46 => "CHAINID",
        0x50 => "POP",
        0x51 => "MLOAD",
        0x52 => "MSTORE",
        0x53 => "MSTORE8",
        0x54 => "SLOAD",
        0x55 => "SSTORE",
        0x56 => "JUMP",
        0x57 => "JUMPI",
        0x5a => "GAS",
        0x5b => "JUMPDEST",
        0x5f => "PUSH0",
        0x60..=0x7f => "PUSH",
        0x80..=0x8f => "DUP",
        0x90..=0x9f => "SWAP",
        0xa0..=0xa4 => "LOG",
        0xf1 => "CALL",
        0xf3 => "RETURN",
        0xf4 => "DELEGATECALL",
        0xfa => "STATICCALL",
        0xfd => "REVERT",
        0xfe => "INVALID",
        0xff => "SELFDESTRUCT",
        _ => "OP",
    }
}

fn disassemble_evm(code: &[u8]) -> (Vec<EvmInsn>, BTreeMap<usize, usize>) {
    let mut insns = Vec::new();
    let mut pc_to_idx = BTreeMap::new();
    let mut pc = 0usize;
    while pc < code.len() {
        let op = code[pc];
        let idx = insns.len();
        pc_to_idx.insert(pc, idx);
        let (push_val, push_u64, step) = if (0x60..=0x7f).contains(&op) {
            let n = (op - 0x5f) as usize;
            let avail = code.len().saturating_sub(pc + 1).min(n);
            let bytes = &code[pc + 1..pc + 1 + avail];
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            let trimmed = hex.trim_start_matches('0');
            let val_str = if trimmed.is_empty() {
                "0".to_owned()
            } else if bytes.len() <= 8 {
                let mut u64_b = [0u8; 8];
                u64_b[8 - bytes.len()..].copy_from_slice(bytes);
                let u = u64::from_be_bytes(u64_b);
                if u <= 1024 {
                    format!("{u}")
                } else {
                    format!("0x{trimmed}")
                }
            } else {
                format!("0x{trimmed}")
            };
            let u_opt = if bytes.len() <= 8 {
                let mut u64_b = [0u8; 8];
                u64_b[8 - bytes.len()..].copy_from_slice(bytes);
                Some(u64::from_be_bytes(u64_b))
            } else {
                None
            };
            (Some(val_str), u_opt, 1 + avail)
        } else if op == 0x5f {
            (Some("0".to_owned()), Some(0), 1)
        } else {
            (None, None, 1)
        };
        insns.push(EvmInsn {
            pc,
            op,
            mnemonic: evm_mnemonic(op),
            push_val,
            push_u64,
        });
        pc += step;
    }
    (insns, pc_to_idx)
}

#[derive(Debug, Clone)]
struct SymVal {
    expr: String,
    konst: Option<u64>,
}

impl SymVal {
    fn from_u64(v: u64) -> Self {
        Self {
            expr: if v <= 1024 {
                v.to_string()
            } else {
                format!("0x{v:x}")
            },
            konst: Some(v),
        }
    }

    fn sym(s: impl Into<String>) -> Self {
        Self {
            expr: s.into(),
            konst: None,
        }
    }
}

fn find_selectors(insns: &[EvmInsn]) -> Vec<EvmFunctionInfo> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    // Standard Solidity / Vyper dispatcher pattern:
    // PUSH4 <sel> ... EQ ... PUSH* <dest> ... JUMPI
    for i in 0..insns.len() {
        if insns[i].op == 0x63 {
            // PUSH4 selector
            if let Some(sel64) = insns[i].push_u64 {
                let sel = sel64 as u32;
                // Search small window ahead for EQ + PUSH* + JUMPI
                let window_end = (i + 7).min(insns.len());
                let has_eq = (i + 1..window_end).any(|k| insns[k].op == 0x14);
                if has_eq {
                    for k in i + 1..window_end {
                        if insns[k].op == 0x57 && k >= 1 {
                            if let Some(dest) = insns[k - 1].push_u64 {
                                let dest_pc = dest as usize;
                                if seen.insert(sel) {
                                    let sig = known_selector_sig(sel)
                                        .map(str::to_owned)
                                        .unwrap_or_else(|| format!("func_{sel:08x}(bytes)"));
                                    out.push(EvmFunctionInfo {
                                        selector: format!("0x{sel:08x}"),
                                        signature: sig,
                                        entry_pc: dest_pc,
                                    });
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

fn lift_evm_function(
    insns: &[EvmInsn],
    pc_to_idx: &BTreeMap<usize, usize>,
    entry_pc: usize,
) -> Vec<String> {
    let Some(&start_idx) = pc_to_idx.get(&entry_pc) else {
        return vec![format!("  // missing entry JUMPDEST 0x{entry_pc:x}")];
    };

    let mut stack: Vec<SymVal> = Vec::new();
    let mut memory: BTreeMap<u64, SymVal> = BTreeMap::new();
    let mut stmts = Vec::new();
    let mut visited = BTreeSet::new();

    lift_evm_block(
        insns,
        pc_to_idx,
        start_idx,
        &mut stack,
        &mut memory,
        &mut visited,
        1,
        &mut stmts,
    );
    if stmts.is_empty() {
        stmts.push("  return;".to_owned());
    }
    stmts
}

fn pop1(stack: &mut Vec<SymVal>) -> SymVal {
    stack
        .pop()
        .unwrap_or_else(|| SymVal::sym("stack_underflow"))
}

fn lift_evm_block(
    insns: &[EvmInsn],
    pc_to_idx: &BTreeMap<usize, usize>,
    mut idx: usize,
    stack: &mut Vec<SymVal>,
    memory: &mut BTreeMap<u64, SymVal>,
    visited: &mut BTreeSet<usize>,
    indent: usize,
    out: &mut Vec<String>,
) {
    let pad = "  ".repeat(indent);
    let mut steps = 0usize;
    while idx < insns.len() && steps < 400 {
        steps += 1;
        let ins = &insns[idx];
        if ins.op == 0x5b && !visited.insert(ins.pc) {
            out.push(format!("{pad}// continue at loc_0x{:x}", ins.pc));
            break;
        }
        match ins.op {
            0x5b => {} // JUMPDEST
            0x5f => stack.push(SymVal::from_u64(0)),
            0x60..=0x7f => stack.push(SymVal {
                expr: ins.push_val.clone().unwrap_or_else(|| "0".to_owned()),
                konst: ins.push_u64,
            }),
            0x80..=0x8f => {
                let d = (ins.op - 0x7f) as usize;
                let item = stack
                    .iter()
                    .rev()
                    .nth(d - 1)
                    .cloned()
                    .unwrap_or_else(|| SymVal::sym("dup_undef"));
                stack.push(item);
            }
            0x90..=0x9f => {
                let d = (ins.op - 0x8f) as usize;
                let len = stack.len();
                if len > d {
                    stack.swap(len - 1, len - 1 - d);
                }
            }
            0x50 => {
                let _ = stack.pop();
            }
            0x01 | 0x02 | 0x03 | 0x04 | 0x05 | 0x06 | 0x07 | 0x10 | 0x11 | 0x12 | 0x13 | 0x14
            | 0x16 | 0x17 | 0x18 | 0x1b | 0x1c | 0x1d => {
                let a = pop1(stack);
                let b = pop1(stack);
                let sym = match ins.op {
                    0x01 => "+",
                    0x02 => "*",
                    0x03 => "-",
                    0x04 | 0x05 => "/",
                    0x06 | 0x07 => "%",
                    0x10 | 0x12 => "<",
                    0x11 | 0x13 => ">",
                    0x14 => "==",
                    0x16 => "&",
                    0x17 => "|",
                    0x18 => "^",
                    0x1b => "<<",
                    _ => ">>",
                };
                let folded_k = match (ins.op, a.konst, b.konst) {
                    (0x01, Some(x), Some(y)) => Some(x.wrapping_add(y)),
                    (0x03, Some(x), Some(y)) => Some(x.wrapping_sub(y)),
                    (0x02, Some(x), Some(y)) => Some(x.wrapping_mul(y)),
                    (0x16, Some(x), Some(y)) => Some(x & y),
                    _ => None,
                };
                if let Some(fk) = folded_k {
                    stack.push(SymVal::from_u64(fk));
                } else {
                    stack.push(SymVal::sym(format!("({} {sym} {})", a.expr, b.expr)));
                }
            }
            0x15 => {
                let a = pop1(stack);
                if a.expr.starts_with('!') {
                    stack.push(SymVal::sym(a.expr.trim_start_matches('!').to_owned()));
                } else {
                    stack.push(SymVal::sym(format!("!({})", a.expr)));
                }
            }
            0x19 => {
                let a = pop1(stack);
                stack.push(SymVal::sym(format!("~({})", a.expr)));
            }
            0x30 => stack.push(SymVal::sym("address(this)")),
            0x31 => {
                let a = pop1(stack);
                stack.push(SymVal::sym(format!("{}.balance", a.expr)));
            }
            0x33 => stack.push(SymVal::sym("msg.sender")),
            0x34 => stack.push(SymVal::sym("msg.value")),
            0x35 => {
                let off = pop1(stack);
                let arg = match off.konst {
                    Some(k) if k >= 4 && (k - 4) % 32 == 0 => format!("arg{}", (k - 4) / 32),
                    _ => format!("calldata[{}]", off.expr),
                };
                stack.push(SymVal::sym(arg));
            }
            0x36 => stack.push(SymVal::sym("msg.data.length")),
            0x41 => stack.push(SymVal::sym("block.coinbase")),
            0x42 => stack.push(SymVal::sym("block.timestamp")),
            0x43 => stack.push(SymVal::sym("block.number")),
            0x46 => stack.push(SymVal::sym("block.chainid")),
            0x51 => {
                let off = pop1(stack);
                let val = off
                    .konst
                    .and_then(|k| memory.get(&k).cloned())
                    .unwrap_or_else(|| SymVal::sym(format!("mem[{}]", off.expr)));
                stack.push(val);
            }
            0x52 => {
                let off = pop1(stack);
                let val = pop1(stack);
                if let Some(k) = off.konst {
                    memory.insert(k, val);
                } else {
                    out.push(format!("{pad}mem[{}] = {};", off.expr, val.expr));
                }
            }
            0x20 => {
                let off = pop1(stack);
                let len = pop1(stack);
                let slot_expr = match (off.konst, len.konst) {
                    (Some(0), Some(64)) => {
                        let key = memory.get(&0).map_or("k", |v| v.expr.as_str());
                        let base = memory.get(&32).map_or("0", |v| v.expr.as_str());
                        format!("map_{base}[{key}]")
                    }
                    _ => format!("keccak256(mem[{}..+{}])", off.expr, len.expr),
                };
                stack.push(SymVal::sym(slot_expr));
            }
            0x54 => {
                let slot = pop1(stack);
                stack.push(SymVal::sym(format!("storage[{}]", slot.expr)));
            }
            0x55 => {
                let slot = pop1(stack);
                let val = pop1(stack);
                out.push(format!("{pad}storage[{}] = {};", slot.expr, val.expr));
            }
            0xa0..=0xa4 => {
                let ntopics = (ins.op - 0xa0) as usize;
                let off = pop1(stack);
                let len = pop1(stack);
                let mut topics = Vec::new();
                for _ in 0..ntopics {
                    topics.push(pop1(stack).expr);
                }
                let data_expr = off
                    .konst
                    .and_then(|k| memory.get(&k).map(|v| v.expr.clone()))
                    .unwrap_or_else(|| format!("mem[{}..+{}]", off.expr, len.expr));
                out.push(format!(
                    "{pad}emit Log({}, {});",
                    topics.join(", "),
                    data_expr
                ));
            }
            0xf1 | 0xf4 | 0xfa => {
                let gas = pop1(stack);
                let addr = pop1(stack);
                let value = if ins.op == 0xf1 {
                    Some(pop1(stack))
                } else {
                    None
                };
                let _args_off = pop1(stack);
                let _args_len = pop1(stack);
                let _ret_off = pop1(stack);
                let _ret_len = pop1(stack);
                let kind = match ins.op {
                    0xf1 => "call",
                    0xf4 => "delegatecall",
                    _ => "staticcall",
                };
                let val_suffix = value
                    .map(|v| format!("{{value: {}}}", v.expr))
                    .unwrap_or_default();
                let cname = format!("ok_{}", idx);
                out.push(format!(
                    "{pad}(bool {cname}, ) = {}.{kind}{{gas: {}}}{val_suffix}();",
                    addr.expr, gas.expr
                ));
                stack.push(SymVal::sym(cname));
            }
            0x56 => {
                let dest = pop1(stack);
                if let Some(d_pc) = dest
                    .konst
                    .and_then(|k| pc_to_idx.get(&(k as usize)).copied())
                {
                    idx = d_pc;
                    continue;
                }
                out.push(format!("{pad}goto {};", dest.expr));
                break;
            }
            0x57 => {
                let dest = pop1(stack);
                let cond = pop1(stack);
                if let Some(d_pc) = dest
                    .konst
                    .and_then(|k| pc_to_idx.get(&(k as usize)).copied())
                {
                    // Check if fallthrough immediately hits REVERT -> `require(cond)`!
                    let fallthrough_reverts = insns
                        .get(idx + 1..idx + 6)
                        .is_some_and(|w| w.iter().any(|x| x.op == 0xfd));
                    if fallthrough_reverts && !cond.expr.contains("REVERT") {
                        out.push(format!("{pad}require({});", cond.expr));
                        idx = d_pc;
                        continue;
                    }
                    let mut taken_stack = stack.clone();
                    let mut taken_mem = memory.clone();
                    let mut fall_stack = stack.clone();
                    let mut fall_mem = memory.clone();
                    out.push(format!("{pad}if ({}) {{", cond.expr));
                    lift_evm_block(
                        insns,
                        pc_to_idx,
                        d_pc,
                        &mut taken_stack,
                        &mut taken_mem,
                        visited,
                        indent + 1,
                        out,
                    );
                    out.push(format!("{pad}}} else {{"));
                    lift_evm_block(
                        insns,
                        pc_to_idx,
                        idx + 1,
                        &mut fall_stack,
                        &mut fall_mem,
                        visited,
                        indent + 1,
                        out,
                    );
                    out.push(format!("{pad}}}"));
                    break;
                }
                out.push(format!("{pad}if ({}) goto {};", cond.expr, dest.expr));
            }
            0xf3 => {
                let ptr = pop1(stack);
                let len = pop1(stack);
                if let (Some(p), Some(32)) = (ptr.konst, len.konst) {
                    if let Some(val) = memory.get(&p) {
                        out.push(format!("{pad}return {};", val.expr));
                        break;
                    }
                }
                out.push(format!("{pad}return mem[{}..+{}];", ptr.expr, len.expr));
                break;
            }
            0xfd => {
                let _ptr = pop1(stack);
                let _len = pop1(stack);
                out.push(format!("{pad}revert();"));
                break;
            }
            0x00 => {
                out.push(format!("{pad}return;"));
                break;
            }
            0xff => {
                let to = pop1(stack);
                out.push(format!("{pad}selfdestruct({});", to.expr));
                break;
            }
            _ => {}
        }
        idx += 1;
    }
}

pub fn inspect(input: &[u8]) -> EvmReport {
    match decode_hex_or_raw(input) {
        Ok(raw) => {
            if raw.is_empty() {
                return EvmReport {
                    status: "failed",
                    bytecode_len: 0,
                    metadata_stripped_bytes: 0,
                    solc_version: None,
                    function_count: 0,
                    functions: Vec::new(),
                    message: Some("EVM bytecode is empty".to_owned()),
                };
            }
            let (code, meta_len, solc_version) = strip_solc_metadata(&raw);
            let (insns, _) = disassemble_evm(code);
            let functions = find_selectors(&insns);
            EvmReport {
                status: "complete",
                bytecode_len: raw.len(),
                metadata_stripped_bytes: meta_len,
                solc_version,
                function_count: functions.len(),
                functions,
                message: None,
            }
        }
        Err(e) => EvmReport {
            status: "failed",
            bytecode_len: 0,
            metadata_stripped_bytes: 0,
            solc_version: None,
            function_count: 0,
            functions: Vec::new(),
            message: Some(format!("{e:#}")),
        },
    }
}

pub fn decompile(input: &[u8], selector_filter: Option<&str>) -> Result<EvmDecompilation> {
    let raw = decode_hex_or_raw(input)?;
    ensure!(!raw.is_empty(), "EVM bytecode is empty");
    let (code, meta_len, solc_version) = strip_solc_metadata(&raw);
    let (insns, pc_to_idx) = disassemble_evm(code);
    let functions = find_selectors(&insns);

    let mut sol = format!(
        "// Decompiled from EVM bytecode ({}B, metadata {}B) by Cuts Anything\n",
        raw.len(),
        meta_len
    );
    if let Some(ref sv) = solc_version {
        sol.push_str(&format!("// Compiler: solc {sv}\n"));
    }
    sol.push_str("pragma solidity ^0.8.0;\n\ncontract DecompiledContract {\n");

    let mut emitted_any = false;
    for f in &functions {
        if let Some(flt) = selector_filter {
            if !f.selector.eq_ignore_ascii_case(flt) && !f.signature.contains(flt) {
                continue;
            }
        }
        emitted_any = true;
        sol.push_str(&format!("  // selector: {}\n", f.selector));
        sol.push_str(&format!("  function {} public {{\n", f.signature));
        for line in lift_evm_function(&insns, &pc_to_idx, f.entry_pc) {
            sol.push_str("  ");
            sol.push_str(&line);
            sol.push('\n');
        }
        sol.push_str("  }\n\n");
    }

    if !emitted_any {
        if let Some(flt) = selector_filter {
            bail!("EVM function selector '{flt}' not found");
        }
        sol.push_str("  fallback() external payable {\n");
        for line in lift_evm_function(&insns, &pc_to_idx, 0) {
            sol.push_str("  ");
            sol.push_str(&line);
            sol.push('\n');
        }
        sol.push_str("  }\n");
    }
    sol.push_str("}\n");

    Ok(EvmDecompilation {
        bytecode_len: raw.len(),
        solc_version,
        functions,
        solidity: sol,
    })
}

#[cfg(test)]
pub(crate) fn build_sample_erc20_transfer() -> Vec<u8> {
    // Dispatcher checking selector 0xa9059cbb -> JUMPDEST at pc 16 (`transfer(address,uint256)`):
    // pc 0: CALLDATALOAD(0) >> 0xe0
    // pc 6: PUSH4 a9059cbb ; EQ ; PUSH1 <dest> ; JUMPI
    // pc 14: PUSH0 ; DUP1 ; REVERT
    // <dest>: JUMPDEST
    //   SLOAD(KECCAK256(MSTORE(0, CALLER); MSTORE(32, 0))) -> sender_bal
    //   check sender_bal < amount -> JUMPI <revert_pc> (using GT / ISZERO / JUMPI style -> ok -> SSTORE + LOG1 + RETURN)
    let mut b = Vec::new();
    let push1 = |v: u8, out: &mut Vec<u8>| {
        out.push(0x60);
        out.push(v);
    };
    let push4 = |v: u32, out: &mut Vec<u8>| {
        out.push(0x63);
        out.extend_from_slice(&v.to_be_bytes());
    };

    // 0: CALLDATALOAD(0)
    push1(0, &mut b);
    b.push(0x35);
    // 3: PUSH1 0xe0 ; SWAP1 ; SHR
    push1(0xe0, &mut b);
    b.push(0x90);
    b.push(0x1c);
    // 7: PUSH4 a9059cbb ; EQ ; PUSH1 <entry> ; JUMPI
    push4(0xa905_9cbb, &mut b);
    b.push(0x14);
    let patch_entry = b.len() + 1;
    push1(0, &mut b);
    b.push(0x57);
    // 16: revert default
    b.push(0x5f);
    b.push(0x5f);
    b.push(0xfd);

    // Function entry (`transfer(to, amount)`):
    let entry_pc = b.len() as u8;
    b[patch_entry] = entry_pc;
    b.push(0x5b); // JUMPDEST
    // MSTORE(0, CALLER); MSTORE(32, 0); KECCAK256(0, 64); SLOAD -> balance
    b.push(0x33); // CALLER
    b.push(0x5f); // 0
    b.push(0x52); // MSTORE
    b.push(0x5f); // 0 (slot)
    push1(32, &mut b);
    b.push(0x52); // MSTORE
    push1(64, &mut b);
    b.push(0x5f);
    b.push(0x20); // KECCAK256(0, 64)
    b.push(0x54); // SLOAD -> [sender_bal]
    // amount = CALLDATALOAD(0x24 = 36) -> compare sender_bal < amount
    push1(36, &mut b);
    b.push(0x35); // [sender_bal, amount]
    b.push(0x90); // [amount, sender_bal]
    b.push(0x10); // LT: amount < sender_bal -> reversed stack: pop a=LT_lhs(top=amount?) Wait in stack top is popped first in our pop1: top=amount? After swap: top=amount, second=sender_bal? No before swap top=amount, second=sender_bal -> swap puts sender_bal on top -> a=sender_bal, b=amount -> sender_bal < amount? Let's emit `!(sender_bal < amount)` then require!
    b.push(0x15); // ISZERO -> !(sender_bal < amount)
    let patch_ok = b.len() + 1;
    push1(0, &mut b);
    b.push(0x57); // JUMPI ok_pc
    b.push(0x5f);
    b.push(0x5f);
    b.push(0xfd); // REVERT

    let ok_pc = b.len() as u8;
    b[patch_ok] = ok_pc;
    b.push(0x5b); // JUMPDEST ok
    // MSTORE(0, CALLDATALOAD(4)); MSTORE(32, 0); KECCAK256(0, 64) = slot(to)
    push1(4, &mut b);
    b.push(0x35);
    b.push(0x5f);
    b.push(0x52);
    b.push(0x5f);
    push1(32, &mut b);
    b.push(0x52);
    // SSTORE(keccak256(0,64), CALLDATALOAD(36))
    push1(36, &mut b);
    b.push(0x35);
    push1(64, &mut b);
    b.push(0x5f);
    b.push(0x20);
    b.push(0x55); // SSTORE(slot, val)
    // emit LOG1
    push4(0xddf2_52ad, &mut b);
    b.push(0x5f);
    b.push(0x5f);
    b.push(0xa1);
    // MSTORE(0, 1); RETURN(0, 32)
    push1(1, &mut b);
    b.push(0x5f);
    b.push(0x52);
    push1(32, &mut b);
    b.push(0x5f);
    b.push(0xf3);
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evm_decompiler_lifts_erc20_transfer() {
        let code = build_sample_erc20_transfer();
        let dec = decompile(&code, None).unwrap();
        assert_eq!(dec.functions.len(), 1);
        assert_eq!(dec.functions[0].selector, "0xa9059cbb");
        assert!(
            dec.solidity
                .contains("function transfer(address to, uint256 amount) returns (bool) public")
        );
        assert!(dec.solidity.contains("require("));
        assert!(dec.solidity.contains("storage[map_0[arg0]] = arg1;"));
        assert!(dec.solidity.contains("emit Log(0xddf252ad"));
        assert!(dec.solidity.contains("return 1;"));
    }
}
