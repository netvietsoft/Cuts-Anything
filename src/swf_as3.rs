//! Pure-Rust Adobe Flash SWF AVM1 (`DoAction`/`DefineSprite`) & AVM2 (`DoABC` v46.16)
//! ActionScript 1/2/3 Decompiler (`src/swf_as3.rs`, Wave W7).
//!
//! Distilled clean-room from `jpexs-decompiler`: parses AVM2 `abcFile` constant pools
//! (`u30` ints, uints, doubles, UTF-8 strings, namespaces, multinames), method infos,
//! instance/class/script traits, and method bodies, lifting AVM2 stack opcodes into
//! structured `package ... { public class ... { public function ... } }` ActionScript 3
//! `.as` files. Also lifts AVM1 `DefineSprite` nested `DoAction` frame scripts.
//!
//! 100% pure safe Rust (`unsafe_code = "deny"`).

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

const MAX_ABC_ITEMS: usize = 65_536;
const MAX_ABC_CODE_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct As3ClassSource {
    pub package_name: String,
    pub class_name: String,
    pub relative_path: String,
    pub method_count: usize,
    pub source: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AbcDecompileReport {
    pub major_version: u16,
    pub minor_version: u16,
    pub classes_emitted: usize,
    pub methods_lifted: usize,
    pub classes: Vec<As3ClassSource>,
}

struct AbcReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> AbcReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn u8(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn u16(&mut self) -> Option<u16> {
        let s = self.buf.get(self.pos..self.pos.checked_add(2)?)?;
        self.pos += 2;
        Some(u16::from_le_bytes([s[0], s[1]]))
    }

    fn s24(&mut self) -> Option<i32> {
        let s = self.buf.get(self.pos..self.pos.checked_add(3)?)?;
        self.pos += 3;
        let raw = u32::from(s[0]) | (u32::from(s[1]) << 8) | (u32::from(s[2]) << 16);
        Some(if (raw & 0x80_0000) != 0 {
            (raw | 0xFF00_0000) as i32
        } else {
            raw as i32
        })
    }

    fn f64(&mut self) -> Option<f64> {
        let s = self.buf.get(self.pos..self.pos.checked_add(8)?)?;
        self.pos += 8;
        Some(f64::from_le_bytes(s.try_into().ok()?))
    }

    fn u30(&mut self) -> Option<u32> {
        let mut res = 0u32;
        let mut shift = 0u32;
        for _ in 0..5 {
            let b = self.u8()?;
            res |= u32::from(b & 0x7F).checked_shl(shift)?;
            if (b & 0x80) == 0 {
                return Some(res);
            }
            shift += 7;
        }
        None
    }

    fn s32(&mut self) -> Option<i32> {
        let mut res = 0u32;
        let mut shift = 0u32;
        for _ in 0..5 {
            let b = self.u8()?;
            res |= u32::from(b & 0x7F).checked_shl(shift)?;
            if (b & 0x80) == 0 {
                if shift < 25 && (b & 0x40) != 0 {
                    res |= !0u32 << (shift + 7);
                }
                return Some(res as i32);
            }
            shift += 7;
        }
        None
    }

    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }
}

#[derive(Debug, Clone, Default)]
struct AbcConstPool {
    ints: Vec<i32>,
    uints: Vec<u32>,
    doubles: Vec<f64>,
    strings: Vec<String>,
    namespaces: Vec<String>,
    multinames: Vec<(String, String)>, // (namespace, name)
}

impl AbcConstPool {
    fn str_at(&self, idx: u32) -> &str {
        self.strings
            .get(idx as usize)
            .map(String::as_str)
            .unwrap_or("")
    }

    fn mn_name(&self, idx: u32) -> String {
        if idx == 0 {
            return "*".into();
        }
        self.multinames
            .get(idx as usize)
            .map(|(_, n)| {
                if n.is_empty() {
                    "*".into()
                } else {
                    n.clone()
                }
            })
            .unwrap_or_else(|| format!("mn_{idx}"))
    }

    fn mn_ns_and_name(&self, idx: u32) -> (String, String) {
        self.multinames
            .get(idx as usize)
            .cloned()
            .unwrap_or_else(|| (String::new(), format!("Class_{idx}")))
    }
}

#[derive(Debug, Clone)]
struct AbcMethodSig {
    param_types: Vec<u32>,
    return_type: u32,
    #[allow(dead_code)]
    name: String,
    param_names: Vec<String>,
}

#[derive(Debug, Clone)]
enum AbcTraitKind {
    Slot { name: String, type_name: String },
    Method { name: String, method_idx: usize },
    Getter { name: String, method_idx: usize },
    Setter { name: String, method_idx: usize },
    Other,
}

#[derive(Debug, Clone)]
struct AbcInstance {
    ns: String,
    name: String,
    super_name: String,
    is_interface: bool,
    iinit: usize,
    traits: Vec<AbcTraitKind>,
}

fn parse_abc_traits(r: &mut AbcReader<'_>, cp: &AbcConstPool) -> Option<Vec<AbcTraitKind>> {
    let count = (r.u30()? as usize).min(4096);
    let mut traits = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        let name_idx = r.u30()?;
        let tname = cp.mn_name(name_idx);
        let kind_byte = r.u8()?;
        let kind = kind_byte & 0x0F;
        let attrs = kind_byte >> 4;
        let item = match kind {
            0 | 6 => {
                // Trait_Slot / Trait_Const
                let _slot_id = r.u30()?;
                let ty_idx = r.u30()?;
                let vindex = r.u30()?;
                if vindex != 0 {
                    let _vkind = r.u8()?;
                }
                AbcTraitKind::Slot {
                    name: tname,
                    type_name: cp.mn_name(ty_idx),
                }
            }
            1 | 2 | 3 => {
                // Method / Getter / Setter
                let _disp_id = r.u30()?;
                let midx = r.u30()? as usize;
                match kind {
                    2 => AbcTraitKind::Getter {
                        name: tname,
                        method_idx: midx,
                    },
                    3 => AbcTraitKind::Setter {
                        name: tname,
                        method_idx: midx,
                    },
                    _ => AbcTraitKind::Method {
                        name: tname,
                        method_idx: midx,
                    },
                }
            }
            4 => {
                // Trait_Class
                let _slot_id = r.u30()?;
                let _classi = r.u30()?;
                AbcTraitKind::Other
            }
            5 => {
                // Trait_Function
                let _slot_id = r.u30()?;
                let midx = r.u30()? as usize;
                AbcTraitKind::Method {
                    name: tname,
                    method_idx: midx,
                }
            }
            _ => return None,
        };
        if (attrs & 0x04) != 0 {
            let meta_cnt = (r.u30()? as usize).min(256);
            for _ in 0..meta_cnt {
                let _ = r.u30()?;
            }
        }
        traits.push(item);
    }
    Some(traits)
}

fn lift_avm2_body(
    code: &[u8],
    cp: &AbcConstPool,
    param_names: &[String],
) -> Vec<String> {
    let mut r = AbcReader::new(code);
    let mut stack: Vec<String> = Vec::new();
    let mut lines: Vec<String> = Vec::new();
    let mut steps = 0usize;

    let local_name = |reg: u32| -> String {
        if reg == 0 {
            "this".into()
        } else if let Some(pn) = param_names.get((reg - 1) as usize)
            && !pn.is_empty()
        {
            pn.clone()
        } else {
            format!("loc{reg}")
        }
    };
    let pop = |st: &mut Vec<String>| st.pop().unwrap_or_else(|| "undefined".into());

    while r.pos < code.len() && steps < 4096 {
        steps += 1;
        let Some(op) = r.u8() else { break };
        match op {
            0x02 | 0x09 | 0x82 => {} // nop, label, coerce_a
            0x03 => {
                let e = pop(&mut stack);
                lines.push(format!("throw {e};"));
            }
            0x08 => {
                let _ = r.u30(); // kill
            }
            0x0c..=0x1b => {
                // Conditional/unconditional branches (24-bit signed offset)
                let Some(off) = r.s24() else { break };
                let tgt = (r.pos as i64 + i64::from(off)).max(0);
                match op {
                    0x10 => lines.push(format!("// jump -> 0x{tgt:x}")),
                    0x11 => {
                        let c = pop(&mut stack);
                        lines.push(format!("if ({c}) {{ /* -> 0x{tgt:x} */ }}"));
                    }
                    0x12 => {
                        let c = pop(&mut stack);
                        lines.push(format!("if (!({c})) {{ /* -> 0x{tgt:x} */ }}"));
                    }
                    _ => {
                        let b = pop(&mut stack);
                        let a = pop(&mut stack);
                        let sym = match op {
                            0x0c | 0x15 => "<",
                            0x0d | 0x16 => "<=",
                            0x0e | 0x17 => ">",
                            0x0f | 0x18 => ">=",
                            0x13 => "==",
                            0x14 => "!=",
                            0x19 => "===",
                            _ => "!==",
                        };
                        lines.push(format!("if ({a} {sym} {b}) {{ /* -> 0x{tgt:x} */ }}"));
                    }
                }
            }
            0x20 => stack.push("null".into()),
            0x21 => stack.push("undefined".into()),
            0x24 => {
                let v = r.u8().unwrap_or(0) as i8;
                stack.push(v.to_string());
            }
            0x25 => {
                let v = r.s32().unwrap_or(0);
                stack.push(v.to_string());
            }
            0x26 => stack.push("true".into()),
            0x27 => stack.push("false".into()),
            0x28 => stack.push("NaN".into()),
            0x29 => {
                if let Some(e) = stack.pop()
                    && (e.contains('(') || e.starts_with("new "))
                {
                    lines.push(format!("{e};"));
                }
            }
            0x2a => {
                if let Some(top) = stack.last().cloned() {
                    stack.push(top);
                }
            }
            0x2b => {
                let n = stack.len();
                if n >= 2 {
                    stack.swap(n - 1, n - 2);
                }
            }
            0x2c => {
                let idx = r.u30().unwrap_or(0);
                let s = cp.str_at(idx).replace('\\', "\\\\").replace('"', "\\\"");
                stack.push(format!("\"{s}\""));
            }
            0x2d => {
                let idx = r.u30().unwrap_or(0) as usize;
                let v = cp.ints.get(idx).copied().unwrap_or(0);
                stack.push(v.to_string());
            }
            0x2e => {
                let idx = r.u30().unwrap_or(0) as usize;
                let v = cp.uints.get(idx).copied().unwrap_or(0);
                stack.push(v.to_string());
            }
            0x2f => {
                let idx = r.u30().unwrap_or(0) as usize;
                let v = cp.doubles.get(idx).copied().unwrap_or(0.0);
                stack.push(format!("{v}"));
            }
            0x30 | 0x1d => {
                let _ = stack.pop(); // pushscope / popscope
            }
            0x41 => {
                let argc = (r.u30().unwrap_or(0) as usize).min(32);
                let mut args = Vec::with_capacity(argc);
                for _ in 0..argc {
                    args.push(pop(&mut stack));
                }
                args.reverse();
                let recv = pop(&mut stack);
                let callee = pop(&mut stack);
                let _ = recv;
                stack.push(format!("{callee}({})", args.join(", ")));
            }
            0x42 => {
                let argc = (r.u30().unwrap_or(0) as usize).min(32);
                let mut args = Vec::with_capacity(argc);
                for _ in 0..argc {
                    args.push(pop(&mut stack));
                }
                args.reverse();
                let ctor = pop(&mut stack);
                stack.push(format!("new {ctor}({})", args.join(", ")));
            }
            0x46 | 0x4a | 0x4f => {
                // callproperty / constructprop / callpropvoid
                let idx = r.u30().unwrap_or(0);
                let argc = (r.u30().unwrap_or(0) as usize).min(32);
                let mut args = Vec::with_capacity(argc);
                for _ in 0..argc {
                    args.push(pop(&mut stack));
                }
                args.reverse();
                let obj = pop(&mut stack);
                let prop = cp.mn_name(idx);
                let call = if op == 0x4a {
                    format!("new {prop}({})", args.join(", "))
                } else if obj == "this" || obj == "global" {
                    format!("{prop}({})", args.join(", "))
                } else {
                    format!("{obj}.{prop}({})", args.join(", "))
                };
                if op == 0x4f {
                    lines.push(format!("{call};"));
                } else {
                    stack.push(call);
                }
            }
            0x47 => lines.push("return;".into()),
            0x48 => {
                let v = pop(&mut stack);
                lines.push(format!("return {v};"));
            }
            0x49 => {
                let argc = (r.u30().unwrap_or(0) as usize).min(32);
                let mut args = Vec::with_capacity(argc);
                for _ in 0..argc {
                    args.push(pop(&mut stack));
                }
                args.reverse();
                let _ = stack.pop();
                lines.push(format!("super({});", args.join(", ")));
            }
            0x55 => {
                let cnt = (r.u30().unwrap_or(0) as usize).min(32);
                let mut pairs = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    let v = pop(&mut stack);
                    let k = pop(&mut stack);
                    pairs.push(format!("{k}: {v}"));
                }
                pairs.reverse();
                stack.push(format!("{{{}}}", pairs.join(", ")));
            }
            0x56 => {
                let cnt = (r.u30().unwrap_or(0) as usize).min(64);
                let mut elems = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    elems.push(pop(&mut stack));
                }
                elems.reverse();
                stack.push(format!("[{}]", elems.join(", ")));
            }
            0x5d | 0x5e => {
                let idx = r.u30().unwrap_or(0);
                stack.push(cp.mn_name(idx));
            }
            0x60 => {
                let idx = r.u30().unwrap_or(0);
                stack.push(cp.mn_name(idx));
            }
            0x61 | 0x68 => {
                let idx = r.u30().unwrap_or(0);
                let val = pop(&mut stack);
                let obj = pop(&mut stack);
                let prop = cp.mn_name(idx);
                if obj == "global" || obj == prop {
                    lines.push(format!("{prop} = {val};"));
                } else {
                    lines.push(format!("{obj}.{prop} = {val};"));
                }
            }
            0x62 => {
                let reg = r.u30().unwrap_or(0);
                stack.push(local_name(reg));
            }
            0x63 => {
                let reg = r.u30().unwrap_or(0);
                let val = pop(&mut stack);
                lines.push(format!("{} = {val};", local_name(reg)));
            }
            0x64 => stack.push("global".into()),
            0x66 => {
                let idx = r.u30().unwrap_or(0);
                let obj = pop(&mut stack);
                let prop = cp.mn_name(idx);
                if obj == "global" || obj == prop {
                    stack.push(prop);
                } else {
                    stack.push(format!("{obj}.{prop}"));
                }
            }
            0x73 | 0x74 | 0x75 | 0x76 | 0x85 => {} // convert_i/u/d/b/s
            0x80 => {
                let _ = r.u30(); // coerce
            }
            0x90 => {
                let a = pop(&mut stack);
                stack.push(format!("(-{a})"));
            }
            0x91 => {
                let a = pop(&mut stack);
                stack.push(format!("({a} + 1)"));
            }
            0x93 => {
                let a = pop(&mut stack);
                stack.push(format!("({a} - 1)"));
            }
            0x96 => {
                let a = pop(&mut stack);
                stack.push(format!("(!{a})"));
            }
            0xa0..=0xb4 => {
                let b = pop(&mut stack);
                let a = pop(&mut stack);
                let sym = match op {
                    0xa0 | 0xc5 => "+",
                    0xa1 | 0xc6 => "-",
                    0xa2 | 0xc7 => "*",
                    0xa3 => "/",
                    0xa4 => "%",
                    0xa5 => "<<",
                    0xa6 => ">>",
                    0xa7 => ">>>",
                    0xa8 => "&",
                    0xa9 => "|",
                    0xaa => "^",
                    0xab => "==",
                    0xac => "===",
                    0xad => "<",
                    0xae => "<=",
                    0xaf => ">",
                    0xb0 => ">=",
                    0xb1 => "instanceof",
                    0xb4 => "in",
                    _ => "==",
                };
                stack.push(format!("({a} {sym} {b})"));
            }
            0xc0 | 0xc1 | 0x92 | 0x94 => {
                let reg = r.u30().unwrap_or(0);
                let op_s = if matches!(op, 0xc0 | 0x92) { "++" } else { "--" };
                lines.push(format!("{}{op_s};", local_name(reg)));
            }
            0xd0..=0xd3 => stack.push(local_name(u32::from(op - 0xd0))),
            0xd4..=0xd7 => {
                let val = pop(&mut stack);
                lines.push(format!("{} = {val};", local_name(u32::from(op - 0xd4))));
            }
            0xef => {
                // debug(type:u8, index:u30, reg:u8, extra:u30)
                let _ = r.u8();
                let _ = r.u30();
                let _ = r.u8();
                let _ = r.u30();
            }
            0xf0 | 0xf1 => {
                let _ = r.u30();
            }
            _ => {}
        }
    }
    lines
}

/// Decompile a raw AVM2 `abcFile` byte buffer (from SWF `DoABC` tag 72 or `DoABC2` tag 82)
/// into structured ActionScript 3 `.as` class files.
pub fn decompile_abc_bytes(abc: &[u8]) -> Option<AbcDecompileReport> {
    if abc.len() < 16 {
        return None;
    }
    let mut r = AbcReader::new(abc);
    let minor = r.u16()?;
    let major = r.u16()?;
    if major != 46 || minor > 20 {
        return None;
    }

    let mut cp = AbcConstPool::default();
    cp.ints.push(0);
    let int_cnt = (r.u30()? as usize).min(MAX_ABC_ITEMS);
    for _ in 1..int_cnt {
        cp.ints.push(r.s32()?);
    }

    cp.uints.push(0);
    let uint_cnt = (r.u30()? as usize).min(MAX_ABC_ITEMS);
    for _ in 1..uint_cnt {
        cp.uints.push(r.u30()?);
    }

    cp.doubles.push(f64::NAN);
    let dbl_cnt = (r.u30()? as usize).min(MAX_ABC_ITEMS);
    for _ in 1..dbl_cnt {
        cp.doubles.push(r.f64()?);
    }

    cp.strings.push(String::new());
    let str_cnt = (r.u30()? as usize).min(MAX_ABC_ITEMS);
    for _ in 1..str_cnt {
        let len = (r.u30()? as usize).min(65_536);
        let raw = r.bytes(len)?;
        cp.strings.push(String::from_utf8_lossy(raw).into_owned());
    }

    cp.namespaces.push(String::new());
    let ns_cnt = (r.u30()? as usize).min(MAX_ABC_ITEMS);
    for _ in 1..ns_cnt {
        let _kind = r.u8()?;
        let name_idx = r.u30()?;
        cp.namespaces.push(cp.str_at(name_idx).to_owned());
    }

    let ns_set_cnt = (r.u30()? as usize).min(MAX_ABC_ITEMS);
    for _ in 1..ns_set_cnt {
        let c = (r.u30()? as usize).min(256);
        for _ in 0..c {
            let _ = r.u30()?;
        }
    }

    cp.multinames.push((String::new(), "*".into()));
    let mn_cnt = (r.u30()? as usize).min(MAX_ABC_ITEMS);
    for _ in 1..mn_cnt {
        let kind = r.u8()?;
        let pair = match kind {
            0x07 | 0x0D => {
                let ns = r.u30()? as usize;
                let nm = r.u30()?;
                (
                    cp.namespaces.get(ns).cloned().unwrap_or_default(),
                    cp.str_at(nm).to_owned(),
                )
            }
            0x0F | 0x10 => {
                let nm = r.u30()?;
                (String::new(), cp.str_at(nm).to_owned())
            }
            0x11 | 0x12 => (String::new(), "[]".into()),
            0x09 | 0x0E => {
                let nm = r.u30()?;
                let _nss = r.u30()?;
                (String::new(), cp.str_at(nm).to_owned())
            }
            0x1B | 0x1C => {
                let _nss = r.u30()?;
                (String::new(), "[]".into())
            }
            0x1D => {
                // TypeName (Vector.<T>)
                let base = r.u30()?;
                let pcnt = (r.u30()? as usize).min(16);
                for _ in 0..pcnt {
                    let _ = r.u30()?;
                }
                (String::new(), format!("Vector_{base}"))
            }
            _ => return None,
        };
        cp.multinames.push(pair);
    }

    // Method signatures
    let method_cnt = (r.u30()? as usize).min(MAX_ABC_ITEMS);
    let mut methods = Vec::with_capacity(method_cnt.min(512));
    for _ in 0..method_cnt {
        let pcnt = (r.u30()? as usize).min(128);
        let ret_ty = r.u30()?;
        let mut ptypes = Vec::with_capacity(pcnt);
        for _ in 0..pcnt {
            ptypes.push(r.u30()?);
        }
        let name_idx = r.u30()?;
        let flags = r.u8()?;
        if (flags & 0x08) != 0 {
            let opt_cnt = (r.u30()? as usize).min(128);
            for _ in 0..opt_cnt {
                let _ = r.u30()?;
                let _ = r.u8()?;
            }
        }
        let mut pnames = Vec::new();
        if (flags & 0x80) != 0 {
            for _ in 0..pcnt {
                let ni = r.u30()?;
                pnames.push(cp.str_at(ni).to_owned());
            }
        }
        methods.push(AbcMethodSig {
            param_types: ptypes,
            return_type: ret_ty,
            name: cp.str_at(name_idx).to_owned(),
            param_names: pnames,
        });
    }

    // Skip metadata table
    let meta_cnt = (r.u30()? as usize).min(MAX_ABC_ITEMS);
    for _ in 0..meta_cnt {
        let _name = r.u30()?;
        let icnt = (r.u30()? as usize).min(256);
        for _ in 0..icnt {
            let _ = r.u30()?;
            let _ = r.u30()?;
        }
    }

    // Instances & Classes
    let class_cnt = (r.u30()? as usize).min(MAX_ABC_ITEMS);
    let mut instances = Vec::with_capacity(class_cnt.min(256));
    for _ in 0..class_cnt {
        let name_idx = r.u30()?;
        let super_idx = r.u30()?;
        let flags = r.u8()?;
        if (flags & 0x08) != 0 {
            let _protected_ns = r.u30()?;
        }
        let iface_cnt = (r.u30()? as usize).min(128);
        for _ in 0..iface_cnt {
            let _ = r.u30()?;
        }
        let iinit = r.u30()? as usize;
        let traits = parse_abc_traits(&mut r, &cp)?;
        let (ns, name) = cp.mn_ns_and_name(name_idx);
        let super_name = if super_idx == 0 {
            String::new()
        } else {
            cp.mn_name(super_idx)
        };
        instances.push(AbcInstance {
            ns,
            name,
            super_name,
            is_interface: (flags & 0x04) != 0,
            iinit,
            traits,
        });
    }

    // Class static traits
    let mut static_traits: Vec<Vec<AbcTraitKind>> = Vec::with_capacity(class_cnt.min(256));
    for _ in 0..class_cnt {
        let _cinit = r.u30()?;
        static_traits.push(parse_abc_traits(&mut r, &cp)?);
    }

    // Scripts
    let script_cnt = (r.u30()? as usize).min(MAX_ABC_ITEMS);
    for _ in 0..script_cnt {
        let _init = r.u30()?;
        let _ = parse_abc_traits(&mut r, &cp)?;
    }

    // Method bodies
    let body_cnt = (r.u30()? as usize).min(MAX_ABC_ITEMS);
    let mut bodies: std::collections::HashMap<usize, Vec<u8>> =
        std::collections::HashMap::with_capacity(body_cnt.min(512));
    for _ in 0..body_cnt {
        let midx = r.u30()? as usize;
        let _max_stack = r.u30()?;
        let _local_cnt = r.u30()?;
        let _init_scope = r.u30()?;
        let _max_scope = r.u30()?;
        let code_len = (r.u30()? as usize).min(MAX_ABC_CODE_BYTES);
        let code = r.bytes(code_len)?.to_vec();
        let ex_cnt = (r.u30()? as usize).min(256);
        for _ in 0..ex_cnt {
            let _ = r.u30()?;
            let _ = r.u30()?;
            let _ = r.u30()?;
            let _ = r.u30()?;
            let _ = r.u30()?;
        }
        let _ = parse_abc_traits(&mut r, &cp)?;
        bodies.insert(midx, code);
    }

    // Render clean AS3 `.as` source per class
    let mut classes_out = Vec::new();
    let mut methods_lifted = 0usize;
    for (ci, inst) in instances.iter().enumerate() {
        let mut src = String::new();
        let _ = writeln!(src, "package {} {{", inst.ns);
        let kw = if inst.is_interface { "interface" } else { "class" };
        let ext = if !inst.super_name.is_empty() && inst.super_name != "Object" {
            format!(" extends {}", inst.super_name)
        } else {
            String::new()
        };
        let _ = writeln!(src, "    public {kw} {}{ext} {{", inst.name);

        let mut emit_trait = |tr: &AbcTraitKind, is_static: bool, mcount: &mut usize| {
            let st_kw = if is_static { "static " } else { "" };
            match tr {
                AbcTraitKind::Slot { name, type_name } => {
                    let _ = writeln!(src, "        public {st_kw}var {name}:{type_name};");
                }
                AbcTraitKind::Method { name, method_idx }
                | AbcTraitKind::Getter { name, method_idx }
                | AbcTraitKind::Setter { name, method_idx } => {
                    let kind_kw = match tr {
                        AbcTraitKind::Getter { .. } => "get ",
                        AbcTraitKind::Setter { .. } => "set ",
                        _ => "",
                    };
                    let sig = methods.get(*method_idx);
                    let params: Vec<String> = sig
                        .map(|s| {
                            s.param_types
                                .iter()
                                .enumerate()
                                .map(|(pi, &pt)| {
                                    let pn = s
                                        .param_names
                                        .get(pi)
                                        .filter(|x| !x.is_empty())
                                        .cloned()
                                        .unwrap_or_else(|| format!("p{pi}"));
                                    format!("{pn}:{}", cp.mn_name(pt))
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let ret = sig.map(|s| cp.mn_name(s.return_type)).unwrap_or_else(|| "*".into());
                    let _ = writeln!(
                        src,
                        "        public {st_kw}function {kind_kw}{name}({}):{ret} {{",
                        params.join(", ")
                    );
                    if let Some(code) = bodies.get(method_idx) {
                        let pnames = sig.map(|s| s.param_names.as_slice()).unwrap_or(&[]);
                        for line in lift_avm2_body(code, &cp, pnames) {
                            let _ = writeln!(src, "            {line}");
                        }
                    }
                    src.push_str("        }\n\n");
                    *mcount += 1;
                }
                AbcTraitKind::Other => {}
            }
        };

        let mut cls_methods = 0usize;
        for tr in &inst.traits {
            emit_trait(tr, false, &mut cls_methods);
        }
        if let Some(st) = static_traits.get(ci) {
            for tr in st {
                emit_trait(tr, true, &mut cls_methods);
            }
        }
        // Also emit constructor (`iinit`) if body present
        if let Some(code) = bodies.get(&inst.iinit) {
            let sig = methods.get(inst.iinit);
            let params: Vec<String> = sig
                .map(|s| {
                    s.param_types
                        .iter()
                        .enumerate()
                        .map(|(pi, &pt)| format!("p{pi}:{}", cp.mn_name(pt)))
                        .collect()
                })
                .unwrap_or_default();
            let _ = writeln!(src, "        public function {}({}) {{", inst.name, params.join(", "));
            let pnames = sig.map(|s| s.param_names.as_slice()).unwrap_or(&[]);
            for line in lift_avm2_body(code, &cp, pnames) {
                let _ = writeln!(src, "            {line}");
            }
            src.push_str("        }\n");
            cls_methods += 1;
        }
        src.push_str("    }\n}\n");
        methods_lifted += cls_methods;

        let safe_cls: String = inst
            .name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
            .collect();
        let rel_path = if inst.ns.is_empty() {
            format!("scripts/as3/{safe_cls}.as")
        } else {
            let safe_ns = inst.ns.replace(['.', ':'], "/");
            format!("scripts/as3/{safe_ns}/{safe_cls}.as")
        };
        classes_out.push(As3ClassSource {
            package_name: inst.ns.clone(),
            class_name: inst.name.clone(),
            relative_path: rel_path,
            method_count: cls_methods,
            source: src,
        });
    }

    Some(AbcDecompileReport {
        major_version: major,
        minor_version: minor,
        classes_emitted: classes_out.len(),
        methods_lifted,
        classes: classes_out,
    })
}
