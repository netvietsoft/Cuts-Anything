//! Instrumentation Hook Script Generator (`src/hook_gen.rs`, Wave W10).
//!
//! Clean-room distillation of `frida`, `objection`, and `x64dbg` workflows (`cuts hook-gen`):
//! generates ready-to-run **Frida JS**, **GDB**, and **x64dbg** trace/hook scripts directly
//! from static analysis discoveries (native ELF/PE/Mach-O exports & function VAs, Android
//! DEX classes/methods, JNI bridges, and Unity IL2CPP method VAs) for authorized local
//! debugging and dynamic verification.
//!
//! 100% pure safe Rust (`unsafe_code = "deny"`). Pure static script generation; executes nothing.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::Result;
use object::{Object, ObjectSymbol};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookBackend {
    Frida,
    Gdb,
    X64dbg,
}

impl HookBackend {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "frida" | "js" => Ok(Self::Frida),
            "gdb" => Ok(Self::Gdb),
            "x64dbg" | "x32dbg" => Ok(Self::X64dbg),
            other => anyhow::bail!("unsupported hook backend '{other}' (expected frida, gdb, or x64dbg)"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookTarget {
    pub kind: String, // "native_export" | "native_va" | "java_method"
    pub module: String,
    pub symbol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookGenReport {
    pub status: &'static str,
    pub backend: HookBackend,
    pub targets_generated: usize,
    pub targets: Vec<HookTarget>,
    pub script: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
}

pub fn generate_hooks_for_path(
    input_path: &Path,
    backend: HookBackend,
    symbol_filter: Option<&str>,
    max_targets: usize,
    output_path: Option<&Path>,
) -> Result<HookGenReport> {
    let cap = max_targets.clamp(1, 256);
    let mod_name = input_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "target.bin".into());
    let mut targets = Vec::new();
    let bytes = fs::read(input_path)?;

    if let Ok(obj) = object::File::parse(bytes.as_slice()) {
        if let Ok(exports) = obj.exports() {
            for exp in exports.flatten() {
                if targets.len() >= cap {
                    break;
                }
                let object::NameOrOrdinal::Name(raw_nm) = exp.name() else {
                    continue;
                };
                let Ok(name) = std::str::from_utf8(raw_nm) else {
                    continue;
                };
                if name.is_empty() {
                    continue;
                }
                if let Some(flt) = symbol_filter
                    && !name.to_ascii_lowercase().contains(&flt.to_ascii_lowercase())
                {
                    continue;
                }
                if targets.iter().any(|t: &HookTarget| t.symbol == name) {
                    continue;
                }
                let addr = match exp.target() {
                    object::ExportTarget::Address { address } => Some(format!("0x{address:x}")),
                    object::ExportTarget::Resolver { stub, .. } => {
                        stub.map(|a| format!("0x{a:x}"))
                    }
                    _ => None,
                };
                targets.push(HookTarget {
                    kind: if name.starts_with("Java_") {
                        "jni_export".into()
                    } else {
                        "native_export".into()
                    },
                    module: mod_name.clone(),
                    symbol: name.to_owned(),
                    address: addr,
                });
            }
        }
        for sym in obj.dynamic_symbols().chain(obj.symbols()) {
            if targets.len() >= cap {
                break;
            }
            let Ok(name) = sym.name() else { continue };
            if name.is_empty() || sym.address() == 0 {
                continue;
            }
            if let Some(flt) = symbol_filter
                && !name.to_ascii_lowercase().contains(&flt.to_ascii_lowercase())
            {
                continue;
            }
            if targets.iter().any(|t: &HookTarget| t.symbol == name) {
                continue;
            }
            targets.push(HookTarget {
                kind: if name.starts_with("Java_") {
                    "jni_export".into()
                } else {
                    "native_export".into()
                },
                module: mod_name.clone(),
                symbol: name.to_owned(),
                address: Some(format!("0x{:x}", sym.address())),
            });
        }
    } else if crate::dex::recognizes(&bytes)
        && let Ok(refs) = crate::dex::DalvikReferences::parse(&bytes)
    {
        for ci in 0..refs.class_count().min(1024) {
            if targets.len() >= cap {
                break;
            }
            let Ok(cls) = refs.class_def(ci) else { continue };
            let fqn = cls
                .descriptor
                .value
                .trim_start_matches('L')
                .trim_end_matches(';')
                .replace('/', ".");
            if let Some(flt) = symbol_filter
                && !fqn.to_ascii_lowercase().contains(&flt.to_ascii_lowercase())
            {
                continue;
            }
            if let Some(mp) = crate::dex::class_methods(&bytes, cls.index, 0, 16).methods {
                for m in mp.items {
                    if targets.len() >= cap {
                        break;
                    }
                    if m.method.name.value == "<init>" || m.method.name.value == "<clinit>" {
                        continue;
                    }
                    targets.push(HookTarget {
                        kind: "java_method".into(),
                        module: fqn.clone(),
                        symbol: m.method.name.value,
                        address: None,
                    });
                }
            }
        }
    }

    let script = render_hook_script(backend, &mod_name, &targets);
    let out_str = if let Some(out_p) = output_path {
        if let Some(p) = out_p.parent()
            && !p.as_os_str().is_empty()
        {
            fs::create_dir_all(p)?;
        }
        fs::write(out_p, &script)?;
        Some(out_p.display().to_string())
    } else {
        None
    };

    Ok(HookGenReport {
        status: "ok",
        backend,
        targets_generated: targets.len(),
        targets,
        script,
        output_path: out_str,
    })
}

fn render_hook_script(backend: HookBackend, module: &str, targets: &[HookTarget]) -> String {
    let mut out = String::new();
    match backend {
        HookBackend::Frida => {
            let _ = writeln!(
                out,
                "// Auto-generated by Cuts Anything v2.0 Hook Generator (Frida JS)\n\
                 // Target module: {module}\n'use strict';\n"
            );
            let native_targets: Vec<&HookTarget> = targets
                .iter()
                .filter(|t| t.kind != "java_method")
                .collect();
            let java_targets: Vec<&HookTarget> = targets
                .iter()
                .filter(|t| t.kind == "java_method")
                .collect();

            if !native_targets.is_empty() {
                let _ = writeln!(out, "const modBase = Module.findBaseAddress('{module}');");
                for t in native_targets {
                    let sym_esc = t.symbol.replace('\'', "\\'");
                    let addr_fallback = t.address.as_deref().unwrap_or("0x0");
                    let _ = writeln!(
                        out,
                        "(() => {{\n\
                         \x20\x20const ptrAddr = Module.findExportByName('{module}', '{sym_esc}') || (modBase ? modBase.add({addr_fallback}) : null);\n\
                         \x20\x20if (!ptrAddr) return;\n\
                         \x20\x20Interceptor.attach(ptrAddr, {{\n\
                         \x20\x20\x20\x20onEnter(args) {{ console.log('[ENTER] {sym_esc}', args[0], args[1], args[2]); }},\n\
                         \x20\x20\x20\x20onLeave(retval) {{ console.log('[LEAVE] {sym_esc} =>', retval); }}\n\
                         \x20\x20}});\n\
                         }})();"
                    );
                }
            }
            if !java_targets.is_empty() {
                out.push_str("\nif (typeof Java !== 'undefined' && Java.available) {\n  Java.perform(() => {\n");
                for t in java_targets {
                    let cls = t.module.replace('\'', "\\'");
                    let m = t.symbol.replace('\'', "\\'");
                    let _ = writeln!(
                        out,
                        "    try {{\n\
                         \x20\x20\x20\x20\x20\x20const C = Java.use('{cls}');\n\
                         \x20\x20\x20\x20\x20\x20C['{m}'].overloads.forEach(ov => {{\n\
                         \x20\x20\x20\x20\x20\x20\x20\x20ov.implementation = function(...a) {{ console.log('[JAVA] {cls}.{m}', a); return ov.apply(this, a); }};\n\
                         \x20\x20\x20\x20\x20\x20}});\n\
                         \x20\x20\x20\x20}} catch (e) {{}}"
                    );
                }
                out.push_str("  });\n}\n");
            }
        }
        HookBackend::Gdb => {
            let _ = writeln!(
                out,
                "# Auto-generated by Cuts Anything v2.0 Hook Generator (GDB)\nset pagination off\n"
            );
            for t in targets {
                if let Some(ref va) = t.address {
                    let _ = writeln!(
                        out,
                        "break *{va}\ncommands\n  silent\n  printf \"[GDB] {} @ {va}\\n\"\n  continue\nend\n",
                        t.symbol
                    );
                }
            }
        }
        HookBackend::X64dbg => {
            let _ = writeln!(
                out,
                "// Auto-generated by Cuts Anything v2.0 Hook Generator (x64dbg script)\n"
            );
            for t in targets {
                if let Some(ref va) = t.address {
                    let _ = writeln!(out, "bp {va}\nSetBreakpointName {va}, \"{}\"", t.symbol);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_frida_gdb_and_x64dbg_hook_scripts() {
        let targets = vec![HookTarget {
            kind: "native_export".into(),
            module: "libcrypto.so".into(),
            symbol: "Java_com_demo_Auth_sign".into(),
            address: Some("0x1234".into()),
        }];
        let frida = render_hook_script(HookBackend::Frida, "libcrypto.so", &targets);
        assert!(frida.contains("Interceptor.attach"));
        assert!(frida.contains("Java_com_demo_Auth_sign"));
        let gdb = render_hook_script(HookBackend::Gdb, "libcrypto.so", &targets);
        assert!(gdb.contains("break *0x1234"));
        let x64 = render_hook_script(HookBackend::X64dbg, "libcrypto.so", &targets);
        assert!(x64.contains("bp 0x1234"));
    }
}
