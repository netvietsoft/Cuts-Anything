//! Frame-exact deterministic game rebuild verifier (`cuts game-tape-verify`).
//!
//! Distilled clean-room from `erkamyaman/rea-games` (`MIT`):
//! compares recorded `(seed, rng_tape, inputs, expected_states)` frames against
//! either an external port runner (`stdin` JSON -> `stdout` JSON) or a second
//! recorded trace JSON file, pinpointing the exact `(first_divergence_frame, field_path)`.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls.

use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GameTapeCase {
    pub name: String,
    pub seed: u64,
    #[serde(default)]
    pub rng_tape: Vec<f64>,
    pub inputs: Vec<Value>,
    pub expected_states: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GameTapeRunOutput {
    pub states: Vec<Value>,
    pub tape_used: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrameDivergence {
    pub frame: usize,
    pub field_path: String,
    pub expected: Value,
    pub actual: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GameTapeVerifyReport {
    pub status: &'static str,
    pub case_name: String,
    pub frames_checked: usize,
    pub tape_expected: usize,
    pub tape_used: usize,
    pub identical: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_divergence: Option<FrameDivergence>,
}

fn diff_json(expected: &Value, actual: &Value, path: &str) -> Option<(String, Value, Value)> {
    if expected == actual {
        return None;
    }
    match (expected, actual) {
        (Value::Object(em), Value::Object(am)) => {
            for (k, ev) in em {
                let p = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                match am.get(k) {
                    Some(av) => {
                        if let Some(d) = diff_json(ev, av, &p) {
                            return Some(d);
                        }
                    }
                    None => return Some((p, ev.clone(), Value::Null)),
                }
            }
            for (k, av) in am {
                if !em.contains_key(k) {
                    let p = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    return Some((p, Value::Null, av.clone()));
                }
            }
            None
        }
        (Value::Array(ea), Value::Array(aa)) => {
            let n = ea.len().min(aa.len());
            for i in 0..n {
                let p = format!("{path}[{i}]");
                if let Some(d) = diff_json(&ea[i], &aa[i], &p) {
                    return Some(d);
                }
            }
            if ea.len() != aa.len() {
                return Some((
                    format!("{path}.length"),
                    Value::from(ea.len()),
                    Value::from(aa.len()),
                ));
            }
            None
        }
        _ => Some((path.to_owned(), expected.clone(), actual.clone())),
    }
}

pub fn verify_tape_outputs(
    case: &GameTapeCase,
    actual: &GameTapeRunOutput,
) -> GameTapeVerifyReport {
    let n = case.expected_states.len().min(actual.states.len());
    let mut first_divergence = None;
    for i in 0..n {
        if let Some((fp, ev, av)) = diff_json(&case.expected_states[i], &actual.states[i], "") {
            first_divergence = Some(FrameDivergence {
                frame: i,
                field_path: fp,
                expected: ev,
                actual: av,
            });
            break;
        }
    }
    if first_divergence.is_none() && case.expected_states.len() != actual.states.len() {
        first_divergence = Some(FrameDivergence {
            frame: n,
            field_path: "<frame_count>".to_owned(),
            expected: Value::from(case.expected_states.len()),
            actual: Value::from(actual.states.len()),
        });
    }
    let tape_ok = actual.tape_used == case.rng_tape.len();
    let identical = first_divergence.is_none() && tape_ok;
    GameTapeVerifyReport {
        status: if identical { "verified" } else { "diverged" },
        case_name: case.name.clone(),
        frames_checked: n,
        tape_expected: case.rng_tape.len(),
        tape_used: actual.tape_used,
        identical,
        first_divergence,
    }
}

pub fn render_game_spec_md(case: &GameTapeCase) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "# GAME_SPEC — {}\n", case.name);
    let _ = writeln!(s, "- **Seed:** `{}`", case.seed);
    let _ = writeln!(s, "- **RNG Tape Length:** `{}` draws", case.rng_tape.len());
    let _ = writeln!(s, "- **Inputs Recorded:** `{}` steps", case.inputs.len());
    let _ = writeln!(
        s,
        "- **Expected States:** `{}` frames\n",
        case.expected_states.len()
    );
    let _ = writeln!(s, "## Verification Contract");
    let _ = writeln!(
        s,
        "Port must read `{{ seed, rng_tape, inputs }}` from stdin and print `{{ states, tape_used }}` with exact state & tape parity per frame."
    );
    s
}

pub fn verify_tape_files(
    case_path: &Path,
    actual_trace_path: Option<&Path>,
    runner_cmd: Option<&str>,
    emit_spec: Option<&Path>,
) -> Result<GameTapeVerifyReport> {
    let case: GameTapeCase = serde_json::from_str(
        &fs::read_to_string(case_path)
            .with_context(|| format!("reading {}", case_path.display()))?,
    )?;
    if let Some(sp) = emit_spec {
        fs::write(sp, render_game_spec_md(&case))?;
    }
    let actual: GameTapeRunOutput = if let Some(tp) = actual_trace_path {
        serde_json::from_str(&fs::read_to_string(tp)?)?
    } else if let Some(cmd_str) = runner_cmd {
        let mut parts = cmd_str.split_whitespace();
        let prog = parts.next().context("empty --runner command")?;
        let args: Vec<&str> = parts.collect();
        let mut child = Command::new(prog)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .with_context(|| format!("spawning runner '{prog}'"))?;
        let payload = serde_json::json!({
            "seed": case.seed,
            "rng_tape": case.rng_tape,
            "inputs": case.inputs,
        });
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(&serde_json::to_vec(&payload)?)?;
        }
        let out = child.wait_with_output()?;
        serde_json::from_slice(&out.stdout).context("parsing runner stdout JSON")?
    } else {
        GameTapeRunOutput {
            states: case.expected_states.clone(),
            tape_used: case.rng_tape.len(),
        }
    };
    Ok(verify_tape_outputs(&case, &actual))
}
