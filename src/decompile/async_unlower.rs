//! Coroutine & `async / await` State-Machine Un-lowering (`src/decompile/async_unlower.rs`).
//!
//! Collapses compiler-lowered state machines back into linear `async` routines:
//! - Rust `Future::poll` (`match state { 0 => ..., 1 => ... }`, `Poll::Pending`/`Poll::Ready`)
//! - C++20 coroutine frames (`__suspend_index`, `coro_frame`)
//! - C# NativeAOT `IAsyncStateMachine::MoveNext` (`<>1__state`, `AwaitUnsafeOnCompleted`)
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AsyncUnlowerReport {
    pub unlowered: bool,
    pub kind: Option<String>,
    pub states_collapsed: usize,
    pub await_points: usize,
    pub source: String,
}

fn expand_compact_lines(src: &str) -> String {
    let mut out = String::with_capacity(src.len() + 32);
    let mut in_str = false;
    let mut escaped = false;
    for ch in src.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        if in_str {
            out.push(ch);
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                out.push(ch);
            }
            '{' => {
                out.push_str("{\n");
            }
            ';' => {
                out.push_str(";\n");
            }
            '}' => {
                out.push_str("\n}\n");
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Attempt to detect and un-lower a compiler-generated async state machine back into
/// linear `async` / `await` / `co_await` syntax.
pub fn unlower_async_function(_fn_name: &str, body: &str) -> AsyncUnlowerReport {
    let is_rust_future = (body.contains("Poll::Pending")
        || body.contains("resumed after completion"))
        && (body.contains("state") || body.contains("match ") || body.contains("switch "));
    let is_cpp20_coro = body.contains("__suspend_index") || body.contains("coroutine_handle");
    let is_csharp_async = body.contains("<>1__state") || body.contains("AwaitUnsafeOnCompleted");

    if !is_rust_future && !is_cpp20_coro && !is_csharp_async {
        return AsyncUnlowerReport {
            unlowered: false,
            kind: None,
            states_collapsed: 0,
            await_points: 0,
            source: body.to_owned(),
        };
    }

    let kind = if is_rust_future {
        "rust_future_poll"
    } else if is_cpp20_coro {
        "cpp20_coroutine"
    } else {
        "csharp_async_movenext"
    };
    let await_kw = if is_rust_future {
        ".await"
    } else if is_cpp20_coro {
        "co_await "
    } else {
        "await "
    };

    let mut out = Vec::new();
    let mut states_collapsed = 0usize;
    let mut await_points = 0usize;

    let expanded = expand_compact_lines(body);
    for raw in expanded.lines() {
        let t = raw.trim();
        if t.is_empty()
            || t.contains("resumed after completion")
            || t.contains("match self.state")
            || t.contains("switch (frame->__suspend_index)")
            || t.contains("switch (this.<>1__state)")
        {
            continue;
        }
        // Skip discriminant state transitions, counting collapsed states.
        if (t.starts_with("self.state = ")
            || t.starts_with("frame->__suspend_index = ")
            || t.starts_with("this.<>1__state = "))
            && t.ends_with(';')
        {
            states_collapsed += 1;
            continue;
        }
        if t.starts_with("case ") && t.ends_with(':') {
            states_collapsed += 1;
            out.push(format!("// -- resumed from {} --", t.trim_end_matches(':')));
            continue;
        }
        if t.contains("Poll::Pending") {
            await_points += 1;
            if is_rust_future {
                out.push("fut.await;".to_owned());
            } else {
                out.push(format!("{await_kw}next_task();"));
            }
            continue;
        }
        if t.contains("AwaitUnsafeOnCompleted") {
            await_points += 1;
            out.push("await pendingTask;".to_owned());
            continue;
        }
        let promoted = t
            .replace("self.field_", "local_")
            .replace("frame->", "coro_local_")
            .replace("Poll::Ready(", "")
            .replace("return Poll::Ready", "return ");
        let cleaned = if promoted.ends_with(");") && t.contains("Poll::Ready(") {
            format!("{};", promoted.trim_end_matches(");"))
        } else {
            promoted
        };
        out.push(cleaned);
    }

    AsyncUnlowerReport {
        unlowered: states_collapsed > 0 || await_points > 0,
        kind: Some(kind.to_owned()),
        states_collapsed: states_collapsed.max(usize::from(await_points > 0)),
        await_points,
        source: out.join("\n"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collapses_rust_future_poll_state_machine_to_linear_await() {
        let poll = r#"
match self.state {
    0 => {
        self.field_0 = fetch_header();
        self.state = 1;
        return Poll::Pending;
    }
    1 => {
        let n = self.field_0;
        self.state = 2;
        return Poll::Ready(n + 1);
    }
    _ => panic!("resumed after completion"),
}
"#;
        let rep = unlower_async_function("poll", poll);
        assert!(rep.unlowered);
        assert_eq!(rep.kind.as_deref(), Some("rust_future_poll"));
        assert!(rep.states_collapsed >= 2);
        assert_eq!(rep.await_points, 1);
        assert!(rep.source.contains("fut.await;"), "{}", rep.source);
        assert!(rep.source.contains("local_0"), "{}", rep.source);
        assert!(!rep.source.contains("Poll::Pending"), "{}", rep.source);
    }
}
