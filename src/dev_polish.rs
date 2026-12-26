//! Developer-Grade Lineage Graph, Contextual Semantic Naming & Doc-Comment Synthesizer.
//!
//! Shared across Java (`dalvik_java`, `jvm_java_ast`), Kotlin (`kotlin_ast`),
//! C++ (`cpp_ast`), C# (`csharp_ast`), and Dart (`dart_ast`) so every reconstructed
//! module exhibits:
//! - Transparent inheritance chains, interfaces, direct subclasses, and vtable/override
//!   provenance (`LineageGraph`).
//! - Meaningful, context-derived variable and parameter identifiers (`SemanticNamer`)
//!   plus role suggestions for ProGuard/minified symbols (`symbol-suggestions.json`).
//! - Factual behavioral Doc-Comments formatted natively in Javadoc, KDoc, Doxygen,
//!   C# XML `<summary>`, or Dart `///` comments.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocStyle {
    Javadoc,
    KDoc,
    Doxygen,
    CSharpXml,
    DartDoc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarRole {
    Param,
    Local,
    LoopIndex,
    Accumulator,
    BoolFlag,
    CaughtEx,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MethodSigNode {
    pub name: String,
    pub arity: usize,
    pub vtable_slot: Option<usize>,
    pub is_abstract: bool,
    pub is_static: bool,
    pub param_names: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassNode {
    pub fqn: String,
    pub simple_name: String,
    pub language: String,
    pub super_fqn: Option<String>,
    pub interfaces: Vec<String>,
    pub direct_subclasses: Vec<String>,
    pub vtable_va: Option<String>,
    pub estimated_size: Option<u64>,
    pub methods: Vec<MethodSigNode>,
    pub oss_deps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverrideProvenance {
    pub base_fqn: String,
    pub base_method: String,
    pub vtable_slot: Option<usize>,
    pub canonical_param_names: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolSuggestion {
    pub original_fqn: String,
    pub suggested_role: String,
    pub confidence: String,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LineageGraph {
    pub classes: BTreeMap<String, ClassNode>,
    pub caller_map: BTreeMap<String, Vec<String>>,
    #[serde(skip)]
    callers_mut: BTreeMap<String, BTreeSet<String>>,
}

impl Default for LineageGraph {
    fn default() -> Self {
        Self::new()
    }
}

impl LineageGraph {
    pub fn new() -> Self {
        let mut g = Self::new_empty();
        g.seed_standard_sdks();
        g
    }

    /// Empty lineage graph without seeding C#/.NET `System.Object` BCL nodes.
    /// Used by non-.NET reconstructors (`go_ast`, `rust_ast`, `systems_func_ast`).
    pub fn new_empty() -> Self {
        Self {
            classes: BTreeMap::new(),
            caller_map: BTreeMap::new(),
            callers_mut: BTreeMap::new(),
        }
    }

    fn seed_standard_sdks(&mut self) {
        let mut reg =
            |fqn: &str, sup: Option<&str>, lang: &str, methods: &[(&str, usize, &[&str])]| {
                let simple = fqn.rsplit('.').next().unwrap_or(fqn).to_owned();
                self.classes.insert(
                    fqn.to_owned(),
                    ClassNode {
                        fqn: fqn.to_owned(),
                        simple_name: simple,
                        language: lang.to_owned(),
                        super_fqn: sup.map(str::to_owned),
                        interfaces: Vec::new(),
                        direct_subclasses: Vec::new(),
                        vtable_va: None,
                        estimated_size: None,
                        methods: methods
                            .iter()
                            .map(|(n, ar, p)| MethodSigNode {
                                name: (*n).to_owned(),
                                arity: *ar,
                                vtable_slot: None,
                                is_abstract: false,
                                is_static: false,
                                param_names: p.iter().map(|s| (*s).to_owned()).collect(),
                            })
                            .collect(),
                        oss_deps: Vec::new(),
                    },
                );
            };

        reg(
            "java.lang.Object",
            None,
            "java",
            &[
                ("equals", 1, &["other"]),
                ("hashCode", 0, &[]),
                ("toString", 0, &[]),
            ],
        );
        reg(
            "android.app.Activity",
            Some("java.lang.Object"),
            "java",
            &[
                ("onCreate", 1, &["savedInstanceState"]),
                ("onStart", 0, &[]),
                ("onResume", 0, &[]),
                ("onPause", 0, &[]),
                ("onStop", 0, &[]),
                ("onDestroy", 0, &[]),
                (
                    "onActivityResult",
                    3,
                    &["requestCode", "resultCode", "data"],
                ),
            ],
        );
        reg(
            "androidx.appcompat.app.AppCompatActivity",
            Some("android.app.Activity"),
            "java",
            &[],
        );
        reg(
            "android.app.Service",
            Some("java.lang.Object"),
            "java",
            &[
                ("onCreate", 0, &[]),
                ("onStartCommand", 3, &["intent", "flags", "startId"]),
                ("onBind", 1, &["intent"]),
                ("onDestroy", 0, &[]),
            ],
        );
        reg(
            "android.view.View.OnClickListener",
            Some("java.lang.Object"),
            "java",
            &[("onClick", 1, &["view"])],
        );
        reg(
            "java.lang.Runnable",
            Some("java.lang.Object"),
            "java",
            &[("run", 0, &[])],
        );
        reg(
            "java.util.concurrent.Callable",
            Some("java.lang.Object"),
            "java",
            &[("call", 0, &[])],
        );
        reg(
            "okhttp3.Interceptor",
            Some("java.lang.Object"),
            "java",
            &[("intercept", 1, &["chain"])],
        );
        reg(
            "UnityEngine.MonoBehaviour",
            Some("System.Object"),
            "csharp",
            &[
                ("Awake", 0, &[]),
                ("Start", 0, &[]),
                ("Update", 0, &[]),
                ("FixedUpdate", 0, &[]),
                ("LateUpdate", 0, &[]),
                ("OnEnable", 0, &[]),
                ("OnDisable", 0, &[]),
                ("OnDestroy", 0, &[]),
            ],
        );
        reg(
            "System.Object",
            None,
            "csharp",
            &[
                ("Equals", 1, &["obj"]),
                ("GetHashCode", 0, &[]),
                ("ToString", 0, &[]),
            ],
        );
        reg(
            "flutter.State",
            Some("dart.core.Object"),
            "dart",
            &[
                ("initState", 0, &[]),
                ("build", 1, &["context"]),
                ("dispose", 0, &[]),
            ],
        );
    }

    pub fn register_class(&mut self, node: ClassNode) {
        self.classes
            .entry(node.fqn.clone())
            .and_modify(|existing| {
                if existing.super_fqn.is_none() {
                    existing.super_fqn = node.super_fqn.clone();
                }
                for iface in &node.interfaces {
                    if !existing.interfaces.contains(iface) {
                        existing.interfaces.push(iface.clone());
                    }
                }
                for m in &node.methods {
                    if !existing.methods.iter().any(|em| {
                        em.name == m.name && em.arity == m.arity && em.vtable_slot == m.vtable_slot
                    }) {
                        existing.methods.push(m.clone());
                    }
                }
                if existing.vtable_va.is_none() {
                    existing.vtable_va = node.vtable_va.clone();
                }
                if existing.estimated_size.is_none() {
                    existing.estimated_size = node.estimated_size;
                }
                for dep in &node.oss_deps {
                    if !existing.oss_deps.contains(dep) {
                        existing.oss_deps.push(dep.clone());
                    }
                }
            })
            .or_insert(node);
    }

    pub fn record_call(&mut self, caller: &str, callee: &str) {
        if caller.is_empty() || callee.is_empty() || caller == callee {
            return;
        }
        let set = self.callers_mut.entry(callee.to_owned()).or_default();
        if set.len() < 16 {
            set.insert(caller.to_owned());
        }
    }

    pub fn finalize(&mut self) {
        let mut children: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (fqn, cls) in &self.classes {
            if let Some(ref sup) = cls.super_fqn {
                children.entry(sup.clone()).or_default().insert(fqn.clone());
            }
            for iface in &cls.interfaces {
                children
                    .entry(iface.clone())
                    .or_default()
                    .insert(fqn.clone());
            }
        }
        for (fqn, cls) in &mut self.classes {
            if let Some(subs) = children.get(fqn) {
                cls.direct_subclasses = subs.iter().cloned().collect();
            }
        }
        self.caller_map = self
            .callers_mut
            .iter()
            .map(|(k, v)| (k.clone(), v.iter().cloned().collect()))
            .collect();
    }

    pub fn ancestor_chain(&self, fqn: &str) -> Vec<String> {
        let mut chain = vec![fqn.to_owned()];
        let mut seen = BTreeSet::new();
        seen.insert(fqn.to_owned());
        let mut cur = fqn.to_owned();
        for _ in 0..16 {
            let Some(cls) = self.classes.get(&cur) else {
                break;
            };
            let Some(ref sup) = cls.super_fqn else {
                break;
            };
            if sup.is_empty() || !seen.insert(sup.clone()) {
                break;
            }
            chain.push(sup.clone());
            cur = sup.clone();
        }
        chain.reverse();
        chain
    }

    pub fn resolve_override(
        &self,
        fqn: &str,
        method_name: &str,
        arity: usize,
        vtable_slot: Option<usize>,
    ) -> Option<OverrideProvenance> {
        let start = self.classes.get(fqn)?;
        let mut queue = Vec::new();
        if let Some(ref sup) = start.super_fqn {
            queue.push(sup.clone());
        }
        for iface in &start.interfaces {
            queue.push(iface.clone());
        }
        let mut seen = BTreeSet::new();
        seen.insert(fqn.to_owned());
        let mut idx = 0usize;
        while idx < queue.len() && idx < 48 {
            let base_name = queue[idx].clone();
            idx += 1;
            if !seen.insert(base_name.clone()) {
                continue;
            }
            if let Some(base_cls) = self.classes.get(&base_name) {
                for m in &base_cls.methods {
                    let name_hit = m.name == method_name && m.arity == arity && !m.is_static;
                    let slot_hit = vtable_slot.is_some() && m.vtable_slot == vtable_slot;
                    if (name_hit || slot_hit)
                        && base_name != "java.lang.Object"
                        && base_name != "System.Object"
                    {
                        return Some(OverrideProvenance {
                            base_fqn: base_name,
                            base_method: m.name.clone(),
                            vtable_slot: m.vtable_slot.or(vtable_slot),
                            canonical_param_names: m.param_names.clone(),
                        });
                    }
                }
                if let Some(ref sup) = base_cls.super_fqn {
                    queue.push(sup.clone());
                }
                for iface in &base_cls.interfaces {
                    queue.push(iface.clone());
                }
            }
        }
        None
    }

    pub fn callers_of(&self, callee_key: &str) -> Vec<String> {
        self.caller_map.get(callee_key).cloned().unwrap_or_default()
    }
}

pub fn sanitize_ident_for_style(raw: &str, style: DocStyle) -> String {
    let mut clean = String::with_capacity(raw.len());
    for (i, ch) in raw.chars().enumerate() {
        if i == 0 && ch.is_ascii_digit() {
            clean.push('_');
        }
        if ch.is_ascii_alphanumeric() || ch == '_' {
            clean.push(ch);
        } else {
            clean.push('_');
        }
    }
    if clean.is_empty() {
        clean.push_str("var");
    }
    let is_kw = match style {
        DocStyle::KDoc => matches!(
            clean.as_str(),
            "as" | "break"
                | "class"
                | "continue"
                | "do"
                | "else"
                | "false"
                | "for"
                | "fun"
                | "if"
                | "in"
                | "interface"
                | "is"
                | "null"
                | "object"
                | "package"
                | "return"
                | "super"
                | "this"
                | "throw"
                | "true"
                | "try"
                | "typealias"
                | "typeof"
                | "val"
                | "var"
                | "when"
                | "while"
        ),
        DocStyle::Doxygen => matches!(
            clean.as_str(),
            "alignas"
                | "alignof"
                | "auto"
                | "bool"
                | "break"
                | "case"
                | "catch"
                | "char"
                | "class"
                | "const"
                | "continue"
                | "default"
                | "delete"
                | "do"
                | "double"
                | "else"
                | "enum"
                | "explicit"
                | "export"
                | "extern"
                | "false"
                | "float"
                | "for"
                | "friend"
                | "goto"
                | "if"
                | "inline"
                | "int"
                | "long"
                | "mutable"
                | "namespace"
                | "new"
                | "noexcept"
                | "nullptr"
                | "operator"
                | "private"
                | "protected"
                | "public"
                | "register"
                | "return"
                | "short"
                | "signed"
                | "sizeof"
                | "static"
                | "struct"
                | "switch"
                | "template"
                | "this"
                | "throw"
                | "true"
                | "try"
                | "typedef"
                | "typeid"
                | "typename"
                | "union"
                | "unsigned"
                | "using"
                | "virtual"
                | "void"
                | "volatile"
                | "while"
        ),
        DocStyle::CSharpXml => matches!(
            clean.as_str(),
            "abstract"
                | "as"
                | "base"
                | "bool"
                | "break"
                | "byte"
                | "case"
                | "catch"
                | "char"
                | "checked"
                | "class"
                | "const"
                | "continue"
                | "decimal"
                | "default"
                | "delegate"
                | "do"
                | "double"
                | "else"
                | "enum"
                | "event"
                | "explicit"
                | "extern"
                | "false"
                | "finally"
                | "fixed"
                | "float"
                | "for"
                | "foreach"
                | "goto"
                | "if"
                | "implicit"
                | "in"
                | "int"
                | "interface"
                | "internal"
                | "is"
                | "lock"
                | "long"
                | "namespace"
                | "new"
                | "null"
                | "object"
                | "operator"
                | "out"
                | "override"
                | "params"
                | "private"
                | "protected"
                | "public"
                | "readonly"
                | "ref"
                | "return"
                | "sbyte"
                | "sealed"
                | "short"
                | "sizeof"
                | "stackalloc"
                | "static"
                | "string"
                | "struct"
                | "switch"
                | "this"
                | "throw"
                | "true"
                | "try"
                | "typeof"
                | "uint"
                | "ulong"
                | "unchecked"
                | "unsafe"
                | "ushort"
                | "using"
                | "virtual"
                | "void"
                | "volatile"
                | "while"
        ),
        DocStyle::DartDoc => matches!(
            clean.as_str(),
            "abstract"
                | "as"
                | "assert"
                | "async"
                | "await"
                | "break"
                | "case"
                | "catch"
                | "class"
                | "const"
                | "continue"
                | "default"
                | "deferred"
                | "do"
                | "dynamic"
                | "else"
                | "enum"
                | "export"
                | "extends"
                | "extension"
                | "external"
                | "factory"
                | "false"
                | "final"
                | "finally"
                | "for"
                | "get"
                | "if"
                | "implements"
                | "import"
                | "in"
                | "interface"
                | "is"
                | "late"
                | "library"
                | "mixin"
                | "new"
                | "null"
                | "operator"
                | "part"
                | "required"
                | "rethrow"
                | "return"
                | "sealed"
                | "set"
                | "show"
                | "static"
                | "super"
                | "switch"
                | "this"
                | "throw"
                | "true"
                | "try"
                | "typedef"
                | "var"
                | "void"
                | "when"
                | "while"
                | "with"
                | "yield"
        ),
        DocStyle::Javadoc => matches!(
            clean.as_str(),
            "abstract"
                | "assert"
                | "boolean"
                | "break"
                | "byte"
                | "case"
                | "catch"
                | "char"
                | "class"
                | "const"
                | "continue"
                | "default"
                | "do"
                | "double"
                | "else"
                | "enum"
                | "extends"
                | "false"
                | "final"
                | "finally"
                | "float"
                | "for"
                | "goto"
                | "if"
                | "implements"
                | "import"
                | "instanceof"
                | "int"
                | "interface"
                | "long"
                | "native"
                | "new"
                | "null"
                | "package"
                | "private"
                | "protected"
                | "public"
                | "return"
                | "short"
                | "static"
                | "strictfp"
                | "super"
                | "switch"
                | "synchronized"
                | "this"
                | "throw"
                | "throws"
                | "transient"
                | "true"
                | "try"
                | "void"
                | "volatile"
                | "while"
                | "record"
                | "var"
        ),
    };
    if is_kw { format!("{clean}_var") } else { clean }
}

fn lower_camel(s: &str) -> String {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut out = String::with_capacity(s.len());
    out.push(first.to_ascii_lowercase());
    out.extend(chars);
    out
}

fn extract_noun_from_call(call_name: &str) -> Option<String> {
    let bare = call_name
        .rsplit(['.', ':'])
        .next()
        .unwrap_or(call_name)
        .trim();
    for prefix in [
        "get", "opt", "find", "obtain", "create", "build", "load", "read", "parse",
    ] {
        if let Some(rest) = bare.strip_prefix(prefix)
            && let Some(c) = rest.chars().next()
            && c.is_ascii_uppercase()
            && rest.len() >= 2
        {
            return Some(lower_camel(rest));
        }
    }
    None
}

pub fn suggest_identifier(
    type_hint: &str,
    producer_hint: Option<&str>,
    consumer_hint: Option<&str>,
    role: VarRole,
    idx: usize,
    style: DocStyle,
    used: &mut BTreeSet<String>,
) -> String {
    let mut base: Option<String> = match role {
        VarRole::CaughtEx => Some("ex".to_owned()),
        VarRole::LoopIndex => Some(if !used.contains("idx") {
            "idx".to_owned()
        } else {
            "loopIdx".to_owned()
        }),
        VarRole::Accumulator => Some("total".to_owned()),
        VarRole::BoolFlag => None,
        VarRole::Param | VarRole::Local => None,
    };

    if base.is_none()
        && let Some(prod) = producer_hint
        && let Some(noun) = extract_noun_from_call(prod)
    {
        base = Some(noun);
    }

    if base.is_none()
        && let Some(cons) = consumer_hint
        && let Some(noun) = extract_noun_from_call(cons)
    {
        base = Some(noun);
    }

    if base.is_none() {
        let norm = type_hint
            .trim()
            .replace('/', ".")
            .trim_start_matches('L')
            .trim_end_matches(';')
            .to_owned();
        let simple = norm
            .rsplit(['.', ':'])
            .next()
            .unwrap_or(&norm)
            .split('<')
            .next()
            .unwrap_or(&norm);
        let mapped = match simple {
            "Context" | "ContextImpl" => "context",
            "Bundle" => "savedInstanceState",
            "Intent" => "intent",
            "View" => "view",
            "ViewGroup" => "container",
            "LayoutInflater" => "inflater",
            "SharedPreferences" | "Editor" => "prefs",
            "MessageDigest" => "digest",
            "Cipher" => "cipher",
            "SecretKey" | "SecretKeySpec" | "Key" | "PublicKey" | "PrivateKey" => "secretKey",
            "OkHttpClient" | "HttpClient" => "httpClient",
            "Request" => "request",
            "Response" => "response",
            "Continuation" => "continuation",
            "TypedArray" => "typedArray",
            "Handler" => "handler",
            "Message" => "msg",
            "Drawable" => "drawable",
            "Button" => "button",
            "TextView" => "textView",
            "ImageView" => "imageView",
            "LinearLayout" | "FrameLayout" | "RelativeLayout" => "layout",
            "JNIEnv" | "JNIEnv*" => "env",
            "String" | "string" | "std::string" => {
                if role == VarRole::Param {
                    "text"
                } else {
                    "str"
                }
            }
            "StringBuilder" => "builder",
            "byte[]" | "ByteArray" | "uint8_t*" => "bytes",
            "int[]" | "IntArray" => "values",
            "List" | "ArrayList" | "vector" | "std::vector" => "items",
            "Map" | "HashMap" | "Dictionary" => "entries",
            "Throwable" | "Exception" | "RuntimeException" => "ex",
            "boolean" | "Boolean" | "bool" | "Z" => {
                if role == VarRole::BoolFlag {
                    "isMatched"
                } else {
                    "flag"
                }
            }
            "byte" | "sbyte" | "uint8_t" | "int8_t" => "byteVal",
            "short" | "ushort" | "int16_t" | "uint16_t" => "shortVal",
            "char" => "ch",
            "int" | "uint" | "int32_t" | "uint32_t" => "val",
            "long" | "ulong" | "int64_t" | "uint64_t" | "size_t" => "len",
            "float" => "floatVal",
            "double" => "doubleVal",
            s if s.ends_with("[]") => "arr",
            s if s.chars().next().is_some_and(|c| c.is_ascii_uppercase()) && s.len() > 2 => {
                let lc = lower_camel(s);
                return ensure_unique_ident(&lc, idx, style, used);
            }
            _ => "obj",
        };
        base = Some(mapped.to_owned());
    }

    let raw_name = base.unwrap_or_else(|| "v".to_owned());
    ensure_unique_ident(&raw_name, idx, style, used)
}

fn ensure_unique_ident(
    base: &str,
    idx: usize,
    style: DocStyle,
    used: &mut BTreeSet<String>,
) -> String {
    let clean_base = sanitize_ident_for_style(base, style);
    if used.insert(clean_base.clone()) {
        return clean_base;
    }
    let mut n = idx.max(1);
    loop {
        let cand = sanitize_ident_for_style(&format!("{clean_base}{n}"), style);
        if used.insert(cand.clone()) {
            return cand;
        }
        n += 1;
    }
}

pub fn is_likely_obfuscated_fqn(fqn: &str) -> bool {
    if fqn.starts_with("X.") || fqn.starts_with("X/") {
        return true;
    }
    let parts: Vec<&str> = fqn.split(['.', '/']).collect();
    let short_segs = parts.iter().filter(|s| s.len() <= 2).count();
    short_segs >= 2 || (parts.len() <= 2 && parts.last().is_some_and(|s| s.len() <= 2))
}

pub fn suggest_obfuscated_role(
    fqn: &str,
    super_fqn: Option<&str>,
    interfaces: &[String],
    strings: &[String],
    apis_called: &[String],
    crypto_tags: &[String],
) -> Option<SymbolSuggestion> {
    if !is_likely_obfuscated_fqn(fqn) {
        return None;
    }
    let mut ev = Vec::new();
    let mut role_parts = Vec::new();

    if !crypto_tags.is_empty() {
        role_parts.push(format!("CryptoHelper_{}", crypto_tags.join("_")));
        ev.push(format!("crypto: {}", crypto_tags.join(", ")));
    }
    if super_fqn.is_some_and(|s| s.contains("Activity")) {
        role_parts.push("GameOrAppActivity".to_owned());
        ev.push(format!("extends {}", super_fqn.unwrap_or("")));
    } else if super_fqn.is_some_and(|s| s.contains("Service")) {
        role_parts.push("BackgroundService".to_owned());
        ev.push(format!("extends {}", super_fqn.unwrap_or("")));
    }
    if apis_called
        .iter()
        .any(|a| a.contains("http") || a.contains("OkHttp") || a.contains("URLConnection"))
    {
        role_parts.push("NetworkClient".to_owned());
        ev.push("calls HTTP/networking APIs".to_owned());
    }
    if apis_called
        .iter()
        .any(|a| a.contains("SharedPreferences") || a.contains("SQLite"))
    {
        role_parts.push("LocalPrefsStore".to_owned());
        ev.push("accesses SharedPreferences/SQLite".to_owned());
    }
    if apis_called
        .iter()
        .any(|a| a.contains("kotlin.jvm.internal") || a.contains("Continuation"))
    {
        role_parts.push("KotlinComponent".to_owned());
        ev.push("uses Kotlin runtime/coroutines".to_owned());
    }
    if interfaces
        .iter()
        .any(|i| i.contains("OnClickListener") || i.contains("Serializable"))
    {
        role_parts.push("UiOrDataModel".to_owned());
        ev.push(format!("implements {}", interfaces.join(", ")));
    }
    if role_parts.is_empty() && !strings.is_empty() {
        let sample = strings[0].chars().take(24).collect::<String>();
        ev.push(format!("string clue: {sample:?}"));
    }
    if role_parts.is_empty() {
        return None;
    }
    Some(SymbolSuggestion {
        original_fqn: fqn.to_owned(),
        suggested_role: role_parts.join("_"),
        confidence: if ev.len() >= 2 { "high" } else { "medium" }.to_owned(),
        evidence: ev,
    })
}

pub struct MethodDocContext<'a> {
    pub summary: Option<&'a str>,
    pub overrides: Option<&'a OverrideProvenance>,
    pub callers: &'a [String],
    pub resource_refs: &'a [String],
    pub jni_library: Option<&'a str>,
    pub jni_va: Option<u64>,
    pub jni_symbol: Option<&'a str>,
    pub jni_c_file: Option<&'a str>,
    pub native_crypto: &'a [String],
    pub managed_crypto: &'a [String],
    pub channel_links: &'a [String],
}

pub fn render_class_doc(
    style: DocStyle,
    node: &ClassNode,
    graph: &LineageGraph,
    suggestion: Option<&SymbolSuggestion>,
) -> String {
    let mut lines = Vec::new();
    let behavior = if !node.interfaces.is_empty() {
        format!(
            "{} implementing {}.",
            node.simple_name,
            node.interfaces.join(", ")
        )
    } else if let Some(ref sup) = node.super_fqn {
        format!("{} extending {sup}.", node.simple_name)
    } else {
        format!("Class {}.", node.simple_name)
    };
    lines.push(behavior);

    let chain = graph.ancestor_chain(&node.fqn);
    if chain.len() > 1 {
        lines.push(format!("Inheritance lineage: {}", chain.join(" -> ")));
    } else if let Some(ref sup) = node.super_fqn {
        lines.push(format!("Inheritance lineage: {sup} -> {}", node.fqn));
    }
    if !node.interfaces.is_empty() {
        lines.push(format!("Implements: {}", node.interfaces.join(", ")));
    }
    if !node.direct_subclasses.is_empty() {
        let shown: Vec<&str> = node
            .direct_subclasses
            .iter()
            .take(8)
            .map(String::as_str)
            .collect();
        lines.push(format!("Direct subclasses: {}", shown.join(", ")));
    }
    if let Some(ref vt) = node.vtable_va {
        if let Some(sz) = node.estimated_size {
            lines.push(format!("Native RTTI: vtable @ {vt}, min_size=0x{sz:x}"));
        } else {
            lines.push(format!("Native RTTI: vtable @ {vt}"));
        }
    }
    if !node.oss_deps.is_empty() {
        lines.push(format!("OSS dependencies: {}", node.oss_deps.join(", ")));
    }
    if let Some(sug) = suggestion {
        lines.push(format!(
            "Suggested role (obfuscated): {} ({})",
            sug.suggested_role,
            sug.evidence.join("; ")
        ));
    }

    format_doc_block(style, 0, &lines)
}

pub fn render_method_doc(style: DocStyle, indent: usize, ctx: &MethodDocContext<'_>) -> String {
    let mut lines = Vec::new();
    if let Some(sum) = ctx.summary
        && !sum.is_empty()
    {
        lines.push(sum.to_owned());
    }
    if let Some(ov) = ctx.overrides {
        let slot_txt = ov
            .vtable_slot
            .map(|s| format!(" (vtable slot #{s})"))
            .unwrap_or_default();
        lines.push(format!(
            "@overrides {}.{}{slot_txt}",
            ov.base_fqn, ov.base_method
        ));
    }
    if !ctx.callers.is_empty() {
        let shown: Vec<&str> = ctx.callers.iter().take(6).map(String::as_str).collect();
        lines.push(format!("@called_by {}", shown.join(", ")));
    }
    if !ctx.resource_refs.is_empty() {
        let shown: Vec<&str> = ctx
            .resource_refs
            .iter()
            .take(6)
            .map(String::as_str)
            .collect();
        lines.push(format!("@resources {}", shown.join(", ")));
    }
    if let (Some(lib), Some(va), Some(sym)) = (ctx.jni_library, ctx.jni_va, ctx.jni_symbol) {
        let c_part = ctx
            .jni_c_file
            .map(|c| format!(" c_file=\"{c}\""))
            .unwrap_or_default();
        lines.push(format!(
            "@cuts_jni_bridge library=\"{lib}\" va=0x{va:x} symbol=\"{sym}\"{c_part}"
        ));
    }
    if !ctx.native_crypto.is_empty() {
        lines.push(format!(
            "@cuts_native_crypto [{}]",
            ctx.native_crypto.join(", ")
        ));
    }
    if !ctx.managed_crypto.is_empty() {
        lines.push(format!(
            "@cuts_java_crypto [{}]",
            ctx.managed_crypto.join(", ")
        ));
    }
    if !ctx.channel_links.is_empty() {
        lines.push(format!("@flutter_channel {}", ctx.channel_links.join(", ")));
    }

    if lines.is_empty() {
        return String::new();
    }
    format_doc_block(style, indent, &lines)
}

// ============================================================================
// v2 Additions (Delta-2): Win32/POSIX Flag Symbolizer & C Role Namer
// ============================================================================

/// Format a bitmask integer using symbolic Win32/POSIX constants.
pub fn format_symbolic_flags(val: u64, table: &[(u64, &str)]) -> Option<String> {
    if val == 0 {
        return None;
    }
    let mut rem = val;
    let mut parts = Vec::new();
    for &(bit, name) in table {
        if bit != 0 && (rem & bit) == bit {
            parts.push(name);
            rem &= !bit;
        }
    }
    if rem == 0 && !parts.is_empty() {
        Some(parts.join(" | "))
    } else {
        None
    }
}

const WIN32_MEM_ALLOC_FLAGS: &[(u64, &str)] = &[
    (0x0010_0000, "MEM_WRITE_WATCH"),
    (0x0008_0000, "MEM_RESET"),
    (0x0000_2000, "MEM_RESERVE"),
    (0x0000_1000, "MEM_COMMIT"),
];

const WIN32_PAGE_PROTECT_FLAGS: &[(u64, &str)] = &[
    (0x0400, "PAGE_TARGETS_INVALID"),
    (0x0200, "PAGE_NOCACHE"),
    (0x0100, "PAGE_GUARD"),
    (0x0080, "PAGE_EXECUTE_WRITECOPY"),
    (0x0040, "PAGE_EXECUTE_READWRITE"),
    (0x0020, "PAGE_EXECUTE_READ"),
    (0x0010, "PAGE_EXECUTE"),
    (0x0008, "PAGE_WRITECOPY"),
    (0x0004, "PAGE_READWRITE"),
    (0x0002, "PAGE_READONLY"),
    (0x0001, "PAGE_NOACCESS"),
];

const WIN32_ACCESS_FLAGS: &[(u64, &str)] = &[
    (0x8000_0000, "GENERIC_READ"),
    (0x4000_0000, "GENERIC_WRITE"),
    (0x2000_0000, "GENERIC_EXECUTE"),
    (0x1000_0000, "GENERIC_ALL"),
];

const POSIX_PROT_FLAGS: &[(u64, &str)] = &[
    (0x04, "PROT_EXEC"),
    (0x02, "PROT_WRITE"),
    (0x01, "PROT_READ"),
];

const POSIX_MAP_FLAGS: &[(u64, &str)] = &[
    (0x20, "MAP_ANONYMOUS"),
    (0x10, "MAP_FIXED"),
    (0x02, "MAP_PRIVATE"),
    (0x01, "MAP_SHARED"),
];

/// Replace known numeric Win32/POSIX allocation/protection/access flag literals
/// in a C call line and return `(updated_line, count_symbolized)`.
pub fn symbolize_c_line_flags(line: &str) -> (String, usize) {
    let mut out = line.to_owned();
    let mut count = 0usize;
    let lower = line.to_ascii_lowercase();
    let has_win32_alloc_pair =
        (line.contains("0x3000") || line.contains("0x1000") || line.contains("0x2000"))
            && (line.contains("0x40)")
                || line.contains("0x20)")
                || line.contains("0x04)")
                || line.contains("0x02)"));
    let is_alloc = lower.contains("alloc")
        || lower.contains("virtualprotect")
        || lower.contains("mapview")
        || lower.contains("mmap")
        || lower.contains("mprotect")
        || has_win32_alloc_pair;
    let is_file =
        lower.contains("createfile") || lower.contains("openfile") || lower.contains("openprocess");

    if is_alloc {
        for (lit, sym) in [
            ("0x3000", "MEM_COMMIT | MEM_RESERVE"),
            ("0x1000", "MEM_COMMIT"),
            ("0x2000", "MEM_RESERVE"),
            ("0x40", "PAGE_EXECUTE_READWRITE"),
            ("0x20", "PAGE_EXECUTE_READ"),
            ("0x04", "PAGE_READWRITE"),
            ("0x02", "PAGE_READONLY"),
        ] {
            if let Some(pos) = out.find(lit) {
                let after = out.as_bytes().get(pos + lit.len()).copied();
                if after.is_none_or(|b| !b.is_ascii_hexdigit()) {
                    // Use POSIX names specifically for mmap/mprotect calls.
                    let chosen = if lower.contains("mprotect") || lower.contains("mmap") {
                        match lit {
                            "0x07" => "PROT_READ | PROT_WRITE | PROT_EXEC",
                            "0x22" => "MAP_PRIVATE | MAP_ANONYMOUS",
                            _ => sym,
                        }
                    } else {
                        sym
                    };
                    out.replace_range(pos..pos + lit.len(), chosen);
                    count += 1;
                }
            }
        }
        if (lower.contains("mmap") || lower.contains("mprotect")) && out.contains(", 7,") {
            out = out.replacen(", 7,", ", PROT_READ | PROT_WRITE | PROT_EXEC,", 1);
            count += 1;
        }
    }

    if is_file {
        for (lit, table) in [
            ("0xc0000000", WIN32_ACCESS_FLAGS),
            ("0x80000000", WIN32_ACCESS_FLAGS),
            ("0x40000000", WIN32_ACCESS_FLAGS),
            ("0x10000000", WIN32_ACCESS_FLAGS),
        ] {
            if let Some(pos) = out.to_ascii_lowercase().find(lit)
                && let Ok(v) = u64::from_str_radix(&lit[2..], 16)
                && let Some(sym) = format_symbolic_flags(v, table)
            {
                out.replace_range(pos..pos + lit.len(), &sym);
                count += 1;
            }
        }
    }
    let _ = (
        WIN32_MEM_ALLOC_FLAGS,
        WIN32_PAGE_PROTECT_FLAGS,
        POSIX_PROT_FLAGS,
        POSIX_MAP_FLAGS,
    );
    (out, count)
}

/// Infer idiomatic human-readable C variable names from usage context in a function body.
pub fn infer_c_role_renames(body: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    // Standard parameter roles when used as struct base / source buffer.
    if body.contains("(a1 + ") || body.contains("a1->") {
        map.insert("a1".to_owned(), "ctx".to_owned());
    }
    if body.contains("(a2 + ") || body.contains("a2[") {
        map.insert("a2".to_owned(), "encoded_src".to_owned());
    }
    // Check loop indices & alloc buffers.
    for line in body.lines() {
        let t = line.trim();
        for cand in ["v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8"] {
            if map.contains_key(cand) {
                continue;
            }
            if t.contains(&format!("{cand}++")) || t.starts_with(&format!("{cand} = {cand} + 1;")) {
                map.insert(cand.to_owned(), "i".to_owned());
            } else if t.contains(&format!("{cand} = "))
                && (t.contains("alloc")
                    || t.contains("Alloc")
                    || t.contains("mmap")
                    || t.contains("MEM_COMMIT")
                    || t.contains("0x3000"))
            {
                map.insert(cand.to_owned(), "exec_buf".to_owned());
            } else if (t.contains(&format!("{cand} = "))
                && (t.contains(" & 0x1") || t.contains(" & 1") || t.contains("->is_enabled")))
                || body.contains(&format!("({cand} & 0x1)"))
                || body.contains(&format!("({cand} & 1)"))
            {
                map.insert(cand.to_owned(), "is_enabled".to_owned());
            } else if t.contains(&format!("{cand} = "))
                && (t.contains("strlen") || t.contains("size"))
            {
                map.insert(cand.to_owned(), "len".to_owned());
            } else if t.contains(&format!("{cand} = ")) && t.contains("GetLastError") {
                map.insert(cand.to_owned(), "status".to_owned());
            }
        }
    }
    // Avoid collisions when two distinct raw vars map to the same semantic name.
    let mut used = BTreeSet::new();
    let keys: Vec<String> = map.keys().cloned().collect();
    for k in keys {
        let desired = map[&k].clone();
        if !used.insert(desired.clone()) {
            let mut n = 2usize;
            while !used.insert(format!("{desired}_{n}")) {
                n += 1;
            }
            map.insert(k, format!("{desired}_{n}"));
        }
    }
    map
}

fn format_doc_block(style: DocStyle, indent: usize, lines: &[String]) -> String {
    let pad = "    ".repeat(indent);
    let mut out = String::new();
    match style {
        DocStyle::Javadoc | DocStyle::KDoc | DocStyle::Doxygen => {
            let _ = writeln!(out, "{pad}/**");
            for l in lines {
                let _ = writeln!(out, "{pad} * {l}");
            }
            let _ = writeln!(out, "{pad} */");
        }
        DocStyle::CSharpXml => {
            let _ = writeln!(out, "{pad}/// <summary>");
            for l in lines {
                let escaped = l
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;");
                let _ = writeln!(out, "{pad}/// {escaped}");
            }
            let _ = writeln!(out, "{pad}/// </summary>");
        }
        DocStyle::DartDoc => {
            for l in lines {
                let _ = writeln!(out, "{pad}/// {l}");
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lineage_graph_tracks_inheritance_overrides_and_semantic_names() {
        let mut g = LineageGraph::new();
        g.register_class(ClassNode {
            fqn: "demo.BaseActivity".to_owned(),
            simple_name: "BaseActivity".to_owned(),
            language: "java".to_owned(),
            super_fqn: Some("androidx.appcompat.app.AppCompatActivity".to_owned()),
            interfaces: vec!["android.view.View.OnClickListener".to_owned()],
            direct_subclasses: Vec::new(),
            vtable_va: None,
            estimated_size: None,
            methods: vec![MethodSigNode {
                name: "signPayload".to_owned(),
                arity: 1,
                vtable_slot: None,
                is_abstract: false,
                is_static: false,
                param_names: vec!["payload".to_owned()],
            }],
            oss_deps: vec!["androidx.appcompat:appcompat:1.6.1".to_owned()],
        });
        g.register_class(ClassNode {
            fqn: "demo.LoginActivity".to_owned(),
            simple_name: "LoginActivity".to_owned(),
            language: "java".to_owned(),
            super_fqn: Some("demo.BaseActivity".to_owned()),
            interfaces: Vec::new(),
            direct_subclasses: Vec::new(),
            vtable_va: None,
            estimated_size: None,
            methods: Vec::new(),
            oss_deps: Vec::new(),
        });
        g.record_call(
            "demo.LoginActivity.onCreate",
            "demo.BaseActivity.signPayload",
        );
        g.finalize();

        let chain = g.ancestor_chain("demo.LoginActivity");
        assert!(chain.join(" -> ").contains("Activity -> androidx.appcompat.app.AppCompatActivity -> demo.BaseActivity -> demo.LoginActivity"));
        assert_eq!(
            g.classes["demo.BaseActivity"].direct_subclasses,
            vec!["demo.LoginActivity"]
        );
        let ov = g
            .resolve_override("demo.LoginActivity", "onCreate", 1, None)
            .unwrap();
        assert_eq!(ov.base_fqn, "android.app.Activity");
        assert_eq!(ov.canonical_param_names, vec!["savedInstanceState"]);

        let mut used = BTreeSet::new();
        assert_eq!(
            suggest_identifier(
                "android/content/Context",
                None,
                None,
                VarRole::Param,
                1,
                DocStyle::Javadoc,
                &mut used
            ),
            "context"
        );
        assert_eq!(
            suggest_identifier(
                "java/lang/String",
                Some("user.getAccessToken"),
                None,
                VarRole::Local,
                2,
                DocStyle::KDoc,
                &mut used
            ),
            "accessToken"
        );
    }
}
