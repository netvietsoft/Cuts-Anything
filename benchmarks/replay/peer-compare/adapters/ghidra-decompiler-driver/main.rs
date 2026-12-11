//! Benchmark driver for koute/ghidra-decompiler (a library with no CLI of its own).
//!
//! Written for cuts's peer comparison. It contains no peer code: it only calls the crate's public
//! `Program` API (`open`, `discover_functions`, `functions`, `decompile`, `call_graph`).
//! The build script copies it to /root/cuts-bench/peers/ghidra-decompiler/out/driver, and it is built
//! and run only inside the offline bubblewrap sandbox.
//!
//! Usage (every command opens the binary from scratch; nothing is persisted):
//!   gd-driver list FILE                 one JSON object per function
//!   gd-driver decompile FILE ADDR       C text on stdout (exit 3 on a decompiler error)
//!   gd-driver all FILE                  decompiles every function; one JSON status line each
//!   gd-driver grep FILE TEXT            decompiles every function; prints those whose C contains TEXT
//!   gd-driver find-name FILE NAME       functions whose name or symbol equals NAME
//!   gd-driver callgraph FILE            one JSON object per direct call edge
//!   gd-driver callers FILE ADDR         call edges whose callee is ADDR
//!
//! The first stdout line of every command is a JSON header with the language id, the load time and the
//! function count after `discover_functions`.

use std::io::Write;
use std::path::Path;
use std::time::Instant;

use ghidra_decompiler::program::{FunctionSource, Program};

fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn source(source: FunctionSource) -> &'static str {
    match source {
        FunctionSource::SymbolTable => "symtab",
        FunctionSource::DynamicSymbol => "dynsym",
        FunctionSource::ImportStub => "import_stub",
        FunctionSource::Discovered => "discovered",
        FunctionSource::Requested => "requested",
    }
}

fn parse_addr(text: &str) -> u64 {
    let t = text.trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(t, 16).unwrap_or_else(|_| {
        eprintln!("bad address {text}");
        std::process::exit(2)
    })
}

fn run() -> i32 {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: gd-driver <list|decompile|all|grep|find-name|callgraph|callers> FILE [ARG]");
        return 2;
    }
    let (cmd, file) = (args[1].as_str(), args[2].as_str());
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    let t0 = Instant::now();
    let mut program = match Program::open(Path::new(file), None) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(out, "{{\"header\":true,\"status\":\"failed\",\"error\":{}}}", esc(&format!("{e:?}")));
            return 4;
        }
    };
    let load_s = t0.elapsed().as_secs_f64();
    let t1 = Instant::now();
    let discovery = program.discover_functions().err().map(|e| format!("{e:?}"));
    let discover_s = t1.elapsed().as_secs_f64();
    let functions = match program.functions() {
        Ok(f) => f,
        Err(e) => {
            let _ = writeln!(out, "{{\"header\":true,\"status\":\"failed\",\"error\":{}}}", esc(&format!("{e:?}")));
            return 4;
        }
    };
    let _ = writeln!(
        out,
        "{{\"header\":true,\"status\":\"ok\",\"language\":{},\"load_s\":{load_s:.4},\"discover_s\":{discover_s:.4},\"functions\":{},\"discovery_error\":{}}}",
        esc(program.language_id()),
        functions.len(),
        discovery.map(|e| esc(&e)).unwrap_or_else(|| "null".into())
    );
    let _ = out.flush();
    match cmd {
        "list" => {
            for f in &functions {
                let _ = writeln!(
                    out,
                    "{{\"address\":\"{:#x}\",\"name\":{},\"source\":\"{}\"}}",
                    f.address,
                    esc(&f.name),
                    source(f.source)
                );
            }
            0
        }
        "decompile" => {
            let Some(addr) = args.get(3).map(|a| parse_addr(a)) else { return 2 };
            let _ = out.flush();
            match program.decompile(addr) {
                Ok(text) => {
                    let _ = out.write_all(text.as_bytes());
                    0
                }
                Err(e) => {
                    eprintln!("decompile error: {e:?}");
                    3
                }
            }
        }
        "all" | "grep" => {
            let needle = args.get(3).cloned().unwrap_or_default();
            let (mut ok, mut err) = (0usize, 0usize);
            for f in &functions {
                let t = Instant::now();
                let res = program.decompile(f.address);
                let secs = t.elapsed().as_secs_f64();
                match res {
                    Ok(text) => {
                        ok += 1;
                        if cmd == "all" {
                            let _ = writeln!(
                                out,
                                "{{\"address\":\"{:#x}\",\"status\":\"ok\",\"bytes\":{},\"secs\":{secs:.4}}}",
                                f.address,
                                text.len()
                            );
                        } else if text.contains(needle.as_str()) {
                            let _ = writeln!(out, "{{\"address\":\"{:#x}\",\"name\":{}}}", f.address, esc(&f.name));
                        }
                    }
                    Err(e) => {
                        err += 1;
                        if cmd == "all" {
                            let mut msg = format!("{e:?}");
                            msg.truncate(200);
                            let _ = writeln!(
                                out,
                                "{{\"address\":\"{:#x}\",\"status\":\"error\",\"secs\":{secs:.4},\"error\":{}}}",
                                f.address,
                                esc(&msg)
                            );
                        }
                    }
                }
                let _ = out.flush();
            }
            let _ = writeln!(out, "{{\"done\":true,\"ok\":{ok},\"error\":{err}}}");
            0
        }
        "find-name" => {
            let Some(name) = args.get(3) else { return 2 };
            for f in functions.iter().filter(|f| &f.name == name || f.symbol.as_deref() == Some(name.as_str())) {
                let _ = writeln!(out, "{{\"address\":\"{:#x}\",\"name\":{}}}", f.address, esc(&f.name));
            }
            0
        }
        "callgraph" | "callers" => {
            let target = args.get(3).map(|a| parse_addr(a));
            match program.call_graph() {
                Ok(edges) => {
                    for e in edges.iter().filter(|e| target.is_none_or(|t| e.callee == t)) {
                        let _ = writeln!(
                            out,
                            "{{\"caller\":\"{:#x}\",\"callee\":\"{:#x}\",\"site\":\"{:#x}\"}}",
                            e.caller, e.callee, e.call_site
                        );
                    }
                    0
                }
                Err(e) => {
                    eprintln!("call graph error: {e:?}");
                    3
                }
            }
        }
        _ => 2,
    }
}

fn main() {
    // Decompilation recurses deeply on large functions; run on a thread with a large stack.
    let code = std::thread::Builder::new()
        .stack_size(512 << 20)
        .spawn(run)
        .expect("spawn")
        .join()
        .unwrap_or(5);
    std::process::exit(code);
}
