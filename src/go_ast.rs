//! Go (Golang) Native Binary AST Reconstructor -> `.go` packages + `go.mod`.
//!
//! Uses `crate::function_index` (which reads `gopclntab` / `moduledata`), parses
//! Go build info (`\xff Go buildinf:`), groups `pkg/sub.(*Type).Method` into packages
//! and struct receivers, skips Go stdlib/runtime under `OssPolicy::Auto`/`Skip`,
//! strips stack-growth prologue checks (`morestack`), infers `string`/`[]byte`/struct
//! fields, and lifts Go runtime calls (`makeslice`, `growslice`, `concatstring*`,
//! `makemap`, `mapaccess*`, `mapassign*`, `makechan`, `chansend1`, `chanrecv*`,
//! `newproc` -> `go`, `deferproc` -> `defer`, `gopanic` -> `panic`) into clean,
//! human-readable Go source code.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;
use object::{Object, ObjectSection, ObjectSymbol};
use serde::{Deserialize, Serialize};

use crate::dev_polish::{ClassNode, LineageGraph};
use crate::onecall::{self, Budget, DecompileOptions, IndexCache, Session, Subject};
use crate::oss_resolver::OssPolicy;
use crate::store;

#[derive(Debug, Clone)]
pub struct GoAstOptions {
    pub max_functions: usize,
    pub package_filter: Option<String>,
    pub oss_policy: OssPolicy,
}

impl Default for GoAstOptions {
    fn default() -> Self {
        Self {
            max_functions: 0,
            package_filter: None,
            oss_policy: OssPolicy::Auto,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedGoFile {
    pub relative_path: String,
    pub package_name: String,
    pub function_count: usize,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoAstReport {
    pub status: String,
    pub go_version: Option<String>,
    pub module_path: String,
    pub packages_recovered: usize,
    pub functions_lifted: usize,
    pub stdlib_skipped: usize,
    pub files: Vec<GeneratedGoFile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub go_mod: Option<String>,
    pub lineage: LineageGraph,
}

const GO_STDLIB_PREFIXES: &[&str] = &[
    "runtime",
    "internal/",
    "syscall",
    "sync",
    "reflect",
    "fmt",
    "os",
    "io",
    "net",
    "crypto/",
    "encoding/",
    "strconv",
    "unicode",
    "math",
    "time",
    "sort",
    "strings",
    "bytes",
    "errors",
    "context",
    "bufio",
    "path",
    "regexp",
    "log",
    "flag",
    "type:",
    "go:",
];

pub fn is_go_binary_bytes(bytes: &[u8]) -> bool {
    if bytes.windows(14).any(|w| w == b"\xff Go buildinf:") {
        return true;
    }
    if let Ok(obj) = object::File::parse(bytes) {
        if obj.sections().any(|s| {
            matches!(
                s.name().unwrap_or(""),
                ".gopclntab" | "__gopclntab" | ".go.buildinfo" | "__go_buildinfo"
            )
        }) {
            return true;
        }
        return obj.symbols().any(|sym| {
            matches!(
                sym.name().unwrap_or(""),
                "runtime.main" | "runtime.goexit" | "main.main" | "runtime.newproc"
            )
        });
    }
    false
}

pub fn parse_go_build_info(bytes: &[u8]) -> (Option<String>, Option<String>) {
    let Some(pos) = bytes.windows(14).position(|w| w == b"\xff Go buildinf:") else {
        return (None, None);
    };
    let tail = &bytes[pos..bytes.len().min(pos + 2048)];
    let txt = String::from_utf8_lossy(tail);
    let version = txt.find("go1.").map(|i| {
        txt[i..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '.')
            .collect::<String>()
    });
    let mod_path = txt.lines().find_map(|ln| {
        ln.strip_prefix("path\t")
            .or_else(|| ln.strip_prefix("mod\t"))
            .map(|rest| rest.split('\t').next().unwrap_or(rest).trim().to_owned())
            .filter(|s| !s.is_empty())
    });
    (version, mod_path)
}

fn is_go_stdlib(sym: &str) -> bool {
    GO_STDLIB_PREFIXES
        .iter()
        .any(|p| sym.starts_with(p) || sym == p.trim_end_matches('/'))
}

#[derive(Debug, Clone)]
pub struct ParsedGoSym {
    pub package_path: String,
    pub package_name: String,
    pub receiver_type: Option<String>,
    pub receiver_ptr: bool,
    pub func_name: String,
}

pub fn parse_go_symbol(sym: &str) -> ParsedGoSym {
    let clean = sym.trim();
    // Handle `pkg/sub.(*Type).Method` or `pkg/sub.Type.Method` or `pkg/sub.Func`
    if let Some(paren_start) = clean.find(".(")
        && let Some(paren_end_rel) = clean[paren_start + 2..].find(").")
    {
        let pkg_path = &clean[..paren_start];
        let recv_raw = &clean[paren_start + 2..paren_start + 2 + paren_end_rel];
        let method = &clean[paren_start + 2 + paren_end_rel + 2..];
        let (recv_ptr, recv_ty) = if let Some(stripped) = recv_raw.strip_prefix('*') {
            (true, stripped)
        } else {
            (false, recv_raw)
        };
        let pkg_name = pkg_path.rsplit('/').next().unwrap_or(pkg_path);
        return ParsedGoSym {
            package_path: pkg_path.to_owned(),
            package_name: sanitize_go_ident(pkg_name),
            receiver_type: Some(sanitize_go_ident(recv_ty)),
            receiver_ptr: recv_ptr,
            func_name: sanitize_go_ident(method),
        };
    }
    if let Some(dot) = clean.rfind('.') {
        let left = &clean[..dot];
        let right = &clean[dot + 1..];
        // Handle `pkg/sub.Func`
        let pkg_name = left.rsplit('/').next().unwrap_or(left);
        return ParsedGoSym {
            package_path: left.to_owned(),
            package_name: sanitize_go_ident(pkg_name),
            receiver_type: None,
            receiver_ptr: false,
            func_name: sanitize_go_ident(right),
        };
    }
    ParsedGoSym {
        package_path: "main".to_owned(),
        package_name: "main".to_owned(),
        receiver_type: None,
        receiver_ptr: false,
        func_name: sanitize_go_ident(clean),
    }
}

fn sanitize_go_ident(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        return "fn_unnamed".to_owned();
    }
    if out.as_bytes()[0].is_ascii_digit() {
        out.insert_str(0, "fn_");
    }
    out
}

fn replace_c_types_go(line: &str) -> String {
    line.replace("uint64_t", "uint64")
        .replace("int64_t", "int64")
        .replace("uint32_t", "uint32")
        .replace("int32_t", "int32")
        .replace("uint16_t", "uint16")
        .replace("int16_t", "int16")
        .replace("uint8_t", "byte")
        .replace("int8_t", "int8")
        .replace("uintptr_t", "uintptr")
        .replace("size_t", "int")
        .replace("NULL", "nil")
}

/// Transform C-like decompiler pseudocode into idiomatic Go syntax.
pub fn lift_c_to_go_body(c_text: &str, receiver_type: Option<&str>) -> (String, BTreeSet<u64>) {
    let mut out = String::new();
    let mut struct_offsets = BTreeSet::new();
    let mut skip_morestack = false;

    for raw in c_text.lines() {
        let t = raw.trim();
        if t.is_empty()
            || t.starts_with("uint64_t sub_")
            || t.starts_with("void sub_")
            || t.starts_with("int64_t sub_")
        {
            continue;
        }
        // Strip Go stack-split prologue noise (`if (rsp <= *(g + 0x10)) { runtime.morestack... }`).
        if t.contains("runtime.morestack") || t.contains("morestack_noctxt") {
            skip_morestack = false;
            continue;
        }
        if t.contains("g + 0x10") || t.contains("g + 16") {
            skip_morestack = true;
            continue;
        }
        if skip_morestack {
            if t == "}" {
                skip_morestack = false;
            }
            continue;
        }
        if t.contains("runtime.deferreturn") {
            continue;
        }
        // Track receiver struct field offsets.
        if receiver_type.is_some()
            && let Some(pos) = t.find("+ 0x")
        {
            let hex: String = t[pos + 4..]
                .chars()
                .take_while(|c| c.is_ascii_hexdigit())
                .collect();
            if let Ok(off) = u64::from_str_radix(&hex, 16)
                && off < 0x1000
            {
                struct_offsets.insert(off);
            }
        }

        let mut line = replace_c_types_go(raw);
        // Lift Go runtime helpers to native Go syntax.
        for (needle, replacement) in [
            ("runtime.newproc(", "go "),
            ("runtime_newproc(", "go "),
            ("runtime.deferprocStack(", "defer "),
            ("runtime.deferproc(", "defer "),
            ("runtime_deferproc(", "defer "),
            ("runtime.gopanic(", "panic("),
            ("runtime.closechan(", "close("),
            ("runtime.makeslice(", "make([]byte, "),
            ("runtime.growslice(", "append("),
            ("runtime.makemap_small(", "make(map[any]any"),
            ("runtime.makemap(", "make(map[any]any, "),
            ("runtime.makechan(", "make(chan any, "),
            ("runtime.chansend1(", "/* chan<- */ chSend("),
            ("runtime.chanrecv1(", "/* <-chan */ chRecv("),
            ("runtime.chanrecv2(", "/* v, ok := <-chan */ chRecv2("),
            ("runtime.mapaccess1(", "/* map[k] */ mapGet("),
            ("runtime.mapaccess2(", "/* v, ok := map[k] */ mapGet2("),
            ("runtime.mapassign(", "/* map[k] = v */ mapSet("),
            ("runtime.slicebytetostring(", "string("),
            ("runtime.stringtoslicebyte(", "[]byte("),
            ("runtime.concatstring2(", "strConcat("),
            ("runtime.concatstring3(", "strConcat("),
            ("runtime.newobject(", "new("),
        ] {
            if line.contains(needle) {
                line = line.replace(needle, replacement);
            }
        }
        // Rewrite `while (cond)` -> `for cond`, `if (cond)` -> `if cond`.
        let indent_len = line.len() - line.trim_start().len();
        let pad = line[..indent_len].to_owned();
        let trimmed = line.trim();
        let rewritten = if let Some(rest) = trimmed.strip_prefix("while (")
            && let Some(end_p) = rest.rfind(") {")
        {
            format!("{pad}for {} {{", &rest[..end_p])
        } else if let Some(rest) = trimmed.strip_prefix("if (")
            && let Some(end_p) = rest.rfind(") {")
        {
            format!("{pad}if {} {{", &rest[..end_p])
        } else if trimmed == "} else if (" || trimmed.starts_with("} else if (") {
            if let Some(end_p) = trimmed.rfind(") {") {
                let cond = &trimmed["} else if (".len()..end_p];
                format!("{pad}}} else if {cond} {{")
            } else {
                line.clone()
            }
        } else {
            line.clone()
        };
        let rewritten = if rewritten.contains("runtime.duffzero(") {
            format!("{pad}var zeroVal any // runtime.duffzero")
        } else if rewritten.contains("runtime.typedmemmove(") {
            rewritten.replace(
                "runtime.typedmemmove(",
                "*dst = /* typedmemmove */ *src // ",
            )
        } else if rewritten.contains("runtime.selectgo(") {
            format!("{pad}select {{ /* runtime.selectgo */ default: }}")
        } else if rewritten.contains("err_itab != nil") || rewritten.contains("err != 0") {
            rewritten
                .replace("err_itab != nil", "err != nil")
                .replace("err != 0", "err != nil")
        } else {
            rewritten
        };
        let cleaned = rewritten.trim_end_matches(';');
        out.push_str(cleaned);
        out.push('\n');
    }
    (out, struct_offsets)
}

/// Coalesce multi-register Go `ABIInternal` `(ptr, len)` string pairs and `(ptr, len, cap)` slices.
pub fn coalesce_go_abi_params(
    raw_params: &[(String, crate::decompile::lang_emit::LangType)],
) -> Vec<(String, crate::decompile::lang_emit::LangType)> {
    use crate::decompile::lang_emit::LangType;
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < raw_params.len() {
        let (n, t) = &raw_params[i];
        if (n.ends_with("_ptr") || n == "ptr")
            && i + 2 < raw_params.len()
            && raw_params[i + 1].0.ends_with("len")
            && raw_params[i + 2].0.ends_with("cap")
        {
            out.push((
                n.trim_end_matches("_ptr").to_owned(),
                LangType::Slice {
                    elem: Box::new(LangType::Int {
                        bits: 8,
                        signed: false,
                    }),
                    has_cap: true,
                },
            ));
            i += 3;
        } else if (n.ends_with("_ptr") || n == "str_ptr")
            && i + 1 < raw_params.len()
            && raw_params[i + 1].0.ends_with("len")
        {
            out.push((
                n.trim_end_matches("_ptr").to_owned(),
                LangType::Str { owned: false },
            ));
            i += 2;
        } else {
            out.push((n.clone(), t.clone()));
            i += 1;
        }
    }
    out
}

pub fn decompile_go_path(
    binary_path: &Path,
    store_root: Option<&Path>,
    opts: &GoAstOptions,
) -> Result<GoAstReport> {
    let raw = fs::read(binary_path)?;
    let (go_version, mod_opt) = parse_go_build_info(&raw);
    let module_path = mod_opt.unwrap_or_else(|| {
        binary_path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "recovered_app".to_owned())
    });

    let owned_store;
    let st_root = if let Some(sr) = store_root {
        sr
    } else {
        owned_store = binary_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(".cuts");
        &owned_store
    };
    let snap = store::snapshot_input(binary_path, st_root, store::default_max_input_bytes())?;
    let binary_id = snap.binary_id.clone();
    let open = || {
        let p = store::open_snapshot(st_root, &binary_id)?;
        let opened = crate::lookup::open_image_in_store(st_root, &binary_id)?;
        Ok((p, opened))
    };
    let index_cache = IndexCache::default();
    let mut session = Session::new(st_root, &binary_id, &open);
    session.cache = Some(&index_cache);
    session.budget = Budget::unbounded();
    let idx = match session.functions(0, 1)? {
        Ok(idx) => idx,
        Err(_) => {
            return Ok(GoAstReport {
                status: "partial".to_owned(),
                go_version,
                module_path,
                packages_recovered: 0,
                functions_lifted: 0,
                stdlib_skipped: 0,
                files: Vec::new(),
                go_mod: None,
                lineage: LineageGraph::new_empty(),
            });
        }
    };

    let go_1_19_plus = go_version
        .as_deref()
        .and_then(|v| v.strip_prefix("go1."))
        .and_then(|rest| rest.split('.').next())
        .and_then(|minor| minor.parse::<u32>().ok())
        .is_none_or(|m| m >= 19);
    let recovered_types = crate::go_moduledata::extract_go_types(&raw, go_1_19_plus);
    let mut type_catalog = crate::decompile::lang_emit::TypeCatalog::default();
    let mut recovered_type_map: BTreeMap<String, &crate::go_moduledata::RecoveredGoType> =
        BTreeMap::new();
    for rt in &recovered_types {
        if rt.kind == "struct" {
            let entry = type_catalog
                .struct_fields
                .entry(rt.name.clone())
                .or_default();
            for fld in &rt.fields {
                entry.insert(
                    fld.offset,
                    (
                        fld.name.clone(),
                        crate::decompile::lang_emit::LangType::Named(fld.type_name.clone()),
                    ),
                );
            }
        }
        recovered_type_map.insert(rt.name.clone(), rt);
    }

    type GoFuncEntry = (
        ParsedGoSym,
        String,
        Vec<(String, crate::decompile::lang_emit::LangType)>,
        Option<crate::decompile::lang_emit::LangType>,
        BTreeSet<u64>,
    );
    let mut pkg_map: BTreeMap<String, Vec<GoFuncEntry>> = BTreeMap::new();
    let mut type_fields: BTreeMap<(String, String), BTreeSet<u64>> = BTreeMap::new();
    let mut stdlib_skipped = 0usize;
    let mut functions_lifted = 0usize;
    let mut lineage = LineageGraph::new_empty();
    let limit = if opts.max_functions == 0 {
        512
    } else {
        opts.max_functions
    };

    for ord in 0..idx.len() {
        if functions_lifted >= limit {
            break;
        }
        let f = idx.function(ord);
        let raw_name = idx.function_name(&f).map(|n| n.name).unwrap_or("");
        if raw_name.is_empty() {
            continue;
        }
        if !matches!(opts.oss_policy, OssPolicy::Decompile) && is_go_stdlib(raw_name) {
            stdlib_skipped += 1;
            continue;
        }
        if crate::decompile::lang_emit::is_crt_or_import_name(raw_name) {
            stdlib_skipped += 1;
            continue;
        }
        let parsed = parse_go_symbol(raw_name);
        if let Some(ref pf) = opts.package_filter
            && !parsed.package_path.contains(pf)
        {
            continue;
        }
        let c_text = onecall::decompile(
            &session,
            &Subject::Address(f.address),
            DecompileOptions {
                offset: 0,
                max_bytes: onecall::MAX_DECOMPILE_BYTES,
                with_evidence: false,
                compact_evidence: false,
                assume_entry: false,
                tables_first: false,
            },
        )
        .ok()
        .and_then(|v| v["pseudocode"].as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("// Unable to lift function at 0x{:x}\n", f.address));
        if crate::decompile::lang_emit::is_rendered_import_stub(&c_text, raw_name) {
            stdlib_skipped += 1;
            continue;
        }
        let (raw_params, ret_ty, unwrapped_lines) =
            crate::decompile::lang_emit::unwrap_c_pseudocode(
                &c_text,
                crate::decompile::lang_emit::TargetLang::Go,
            );
        let go_params = coalesce_go_abi_params(&raw_params);
        let substituted = unwrapped_lines
            .into_iter()
            .map(|l| {
                crate::decompile::lang_emit::apply_catalog_substitutions(
                    &l,
                    parsed.receiver_type.as_deref(),
                    "r",
                    &type_catalog,
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        let (go_body, offsets) = lift_c_to_go_body(&substituted, parsed.receiver_type.as_deref());
        if let Some(ref rt) = parsed.receiver_type {
            type_fields
                .entry((parsed.package_path.clone(), rt.clone()))
                .or_default()
                .extend(offsets.iter().copied());
            lineage.register_class(ClassNode {
                fqn: format!("{}.{rt}", parsed.package_path),
                simple_name: rt.clone(),
                language: "go".to_owned(),
                super_fqn: None,
                interfaces: Vec::new(),
                direct_subclasses: Vec::new(),
                vtable_va: None,
                estimated_size: recovered_type_map.get(rt).map(|t| t.size),
                methods: Vec::new(),
                oss_deps: Vec::new(),
            });
        }
        pkg_map
            .entry(parsed.package_path.clone())
            .or_default()
            .push((parsed, go_body, go_params, ret_ty, offsets));
        functions_lifted += 1;
    }

    let mut files = Vec::new();
    for (pkg_path, funcs) in &pkg_map {
        let pkg_name = funcs
            .first()
            .map(|(p, _, _, _, _)| p.package_name.as_str())
            .unwrap_or("main");
        let mut src = String::new();
        let _ = writeln!(src, "// Reconstructed by Cuts Anything Go AST Lifter");
        if let Some(ref gv) = go_version {
            let _ = writeln!(src, "// Toolchain: {gv}");
        }
        let _ = writeln!(src, "package {pkg_name}\n");

        // Emit recovered struct/interface definitions (preferring `runtime._type`).
        let mut emitted_types = BTreeSet::new();
        for (p, _, _, _, _) in funcs {
            if let Some(ref rt) = p.receiver_type
                && emitted_types.insert(rt.clone())
            {
                if let Some(info) = recovered_type_map.get(rt) {
                    if info.kind == "interface" {
                        let _ = writeln!(src, "type {rt} interface {{");
                        for m in &info.methods {
                            let _ = writeln!(src, "\t{m}()");
                        }
                        let _ = writeln!(src, "}}\n");
                    } else {
                        let _ = writeln!(
                            src,
                            "type {rt} struct {{ // size = {} bytes (typelinks)",
                            info.size
                        );
                        for fld in &info.fields {
                            let _ = writeln!(
                                src,
                                "\t{} {} // offset +0x{:x}",
                                fld.name, fld.type_name, fld.offset
                            );
                        }
                        let _ = writeln!(src, "}}\n");
                    }
                } else {
                    let _ = writeln!(src, "type {rt} struct {{");
                    if let Some(offs) = type_fields.get(&(pkg_path.clone(), rt.clone())) {
                        for &off in offs {
                            let _ = writeln!(src, "\tfield_{off:x} any // offset +0x{off:x}");
                        }
                    }
                    let _ = writeln!(src, "}}\n");
                }
            }
        }
        for (p, body, params, ret_ty, _) in funcs {
            let sig = crate::decompile::lang_emit::TypedLangSignature {
                name: p.func_name.clone(),
                receiver: p
                    .receiver_type
                    .as_ref()
                    .map(|rt| ("r".to_owned(), rt.clone(), p.receiver_ptr)),
                params: params.clone(),
                returns: ret_ty.clone().into_iter().collect(),
            };
            let _ = writeln!(
                src,
                "{}",
                crate::decompile::lang_emit::format_signature(
                    &sig,
                    crate::decompile::lang_emit::TargetLang::Go
                )
            );
            for ln in body.lines() {
                if !ln.trim().is_empty() {
                    let _ = writeln!(src, "\t{ln}");
                }
            }
            let _ = writeln!(src, "}}\n");
        }
        let rel_dir = pkg_path.replace(['\\', ':', '*'], "_");
        files.push(GeneratedGoFile {
            relative_path: format!("go/src/{rel_dir}/{pkg_name}.go"),
            package_name: pkg_name.to_owned(),
            function_count: funcs.len(),
            source: src,
        });
    }

    let go_mod = Some(format!(
        "module {module_path}\n\ngo {}\n",
        go_version
            .as_deref()
            .and_then(|v| v.strip_prefix("go"))
            .unwrap_or("1.22")
    ));

    Ok(GoAstReport {
        status: if functions_lifted == 0 {
            "partial"
        } else {
            "complete"
        }
        .to_owned(),
        go_version,
        module_path,
        packages_recovered: pkg_map.len(),
        functions_lifted,
        stdlib_skipped,
        files,
        go_mod,
        lineage,
    })
}

pub fn write_go_project(rep: &GoAstReport, output_dir: &Path) -> Result<Vec<PathBuf>> {
    let mut written = Vec::new();
    if let Some(ref gomod) = rep.go_mod {
        let p = output_dir.join("go/go.mod");
        if let Some(par) = p.parent() {
            fs::create_dir_all(par)?;
        }
        fs::write(&p, gomod)?;
        written.push(p);
    }
    for f in &rep.files {
        let dest = output_dir.join(&f.relative_path);
        if let Some(par) = dest.parent() {
            fs::create_dir_all(par)?;
        }
        fs::write(&dest, &f.source)?;
        written.push(dest);
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_symbol_parser_and_runtime_lifter_emit_idiomatic_go() {
        let p = parse_go_symbol("github.com/acme/svc.(*Worker).Handle");
        assert_eq!(p.package_path, "github.com/acme/svc");
        assert_eq!(p.package_name, "svc");
        assert_eq!(p.receiver_type.as_deref(), Some("Worker"));
        assert!(p.receiver_ptr);
        assert_eq!(p.func_name, "Handle");

        let c_body = r#"
  if (rsp <= *(uint64_t *)(g + 0x10)) {
    runtime.morestack_noctxt();
  }
  uint64_t buf = runtime.makeslice(t, 16, 32);
  runtime.newproc(workerFn);
  runtime.deferproc(cleanupFn);
  runtime.closechan(ch);
  while (x > 0) {
    x = x - 1;
  }
  runtime.deferreturn();
"#;
        let (go_code, _) = lift_c_to_go_body(c_body, Some("Worker"));
        assert!(!go_code.contains("morestack"), "{go_code}");
        assert!(go_code.contains("make([]byte, "), "{go_code}");
        assert!(go_code.contains("go workerFn"), "{go_code}");
        assert!(go_code.contains("defer cleanupFn"), "{go_code}");
        assert!(go_code.contains("close(ch)"), "{go_code}");
        assert!(go_code.contains("for x > 0 {"), "{go_code}");
        assert!(!go_code.contains("deferreturn"), "{go_code}");
    }
}
