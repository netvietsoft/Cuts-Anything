//! OS/SDK Struct Fingerprinting & Inline Standard Container Recovery (`src/decompile/container_recovery.rs`).
//!
//! Replaces raw magic constants and pointer arithmetic (`0x5a4d`, `0x4550`, `+ 0x3c`,
//! `+ 0x08`, `+ 0x10`) with idiomatic OS/SDK struct types (`IMAGE_DOS_HEADER`,
//! `IMAGE_NT_HEADERS64`, `PEB`, `sockaddr_in`) and inline standard container descriptors
//! (`Vec<T>`, `String`, `std::vector`, `std::string` SSO, Go `[]T`).
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerHint {
    pub language: String,
    pub container_type: String,
    pub confidence: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FingerprintResult {
    pub text: String,
    pub os_headers_needed: Vec<String>,
    pub symbols_applied: usize,
    pub containers: Vec<ContainerHint>,
}

/// Apply OS/SDK magic constant & struct-offset fingerprints to lifted C pseudocode.
pub fn apply_os_struct_fingerprints(c_text: &str) -> FingerprintResult {
    let mut text = c_text.to_owned();
    let mut os_headers_needed = Vec::new();
    let mut symbols_applied = 0usize;
    let low = c_text.to_ascii_lowercase();

    // PE DOS / NT header fingerprint.
    let is_pe_probe = low.contains("0x5a4d") && low.contains("0x4550");
    if is_pe_probe {
        os_headers_needed.push("pe_headers".to_owned());
        for (hex, sym) in [
            ("0x5a4d", "IMAGE_DOS_SIGNATURE"),
            ("0x5A4D", "IMAGE_DOS_SIGNATURE"),
            ("0x4550", "IMAGE_NT_SIGNATURE"),
            ("0x20b", "IMAGE_NT_OPTIONAL_HDR64_MAGIC"),
            ("0x20B", "IMAGE_NT_OPTIONAL_HDR64_MAGIC"),
            ("0x10b", "IMAGE_NT_OPTIONAL_HDR32_MAGIC"),
            ("0x10B", "IMAGE_NT_OPTIONAL_HDR32_MAGIC"),
        ] {
            if text.contains(hex) {
                text = text.replace(hex, sym);
                symbols_applied += 1;
            }
        }
        if text.contains("+ 0x3c)") {
            text = text.replace("+ 0x3c)", "+ 0x3c /* e_lfanew */)");
            symbols_applied += 1;
        }
        if text.contains("->field_0 == IMAGE_NT_SIGNATURE") {
            text = text.replace(
                "->field_0 == IMAGE_NT_SIGNATURE",
                "->field_0 /* Signature */ == IMAGE_NT_SIGNATURE",
            );
            symbols_applied += 1;
        }
        if text.contains("->field_18 == IMAGE_NT_OPTIONAL_HDR") {
            text = text.replace("->field_18", "->field_18 /* OptionalHeader.Magic */");
            symbols_applied += 1;
        }
    }

    // Windows PEB/TEB access fingerprint.
    if low.contains("gs:[0x60]") || low.contains("fs:[0x30]") || c_text.contains("BeingDebugged") {
        os_headers_needed.push("win_peb".to_owned());
        symbols_applied += 1;
    }

    // POSIX sockaddr_in fingerprint.
    if c_text.contains("htons(") && (c_text.contains("connect(") || c_text.contains("bind(")) {
        os_headers_needed.push("sockaddr_in".to_owned());
        symbols_applied += 1;
    }

    let containers = recover_inline_containers(&text);
    FingerprintResult {
        text,
        os_headers_needed,
        symbols_applied,
        containers,
    }
}

/// Detect compiler-inlined container layouts (Rust `Vec<T>`/`String`, C++ `std::vector`/
/// `std::string` SSO, Go `[]T`/`map`) from field access patterns and nearby API calls.
pub fn recover_inline_containers(text: &str) -> Vec<ContainerHint> {
    let mut out = Vec::new();
    let has_off_8 =
        text.contains("+ 0x8)") || text.contains("+ 0x08)") || text.contains("->field_8");
    let has_off_10 = text.contains("+ 0x10)") || text.contains("->field_10");

    if (text.contains("raw_vec")
        || text.contains("grow_amortized")
        || text.contains("__rust_alloc"))
        && has_off_8
        && has_off_10
    {
        out.push(ContainerHint {
            language: "rust".to_owned(),
            container_type: "Vec<T>".to_owned(),
            confidence: "high".to_owned(),
        });
    } else if text.contains("from_utf8") && has_off_8 {
        out.push(ContainerHint {
            language: "rust".to_owned(),
            container_type: "&str".to_owned(),
            confidence: "medium".to_owned(),
        });
    }

    if (text.contains("_Myres") || text.contains("std::basic_string"))
        || (has_off_10
            && (text.contains(">= 0x10") || text.contains(">= 16"))
            && text.contains("memcpy"))
    {
        out.push(ContainerHint {
            language: "cpp".to_owned(),
            container_type: "std::string (SSO)".to_owned(),
            confidence: "medium".to_owned(),
        });
    }
    if text.contains("std::vector")
        || (has_off_8 && has_off_10 && (text.contains("_Mylast") || text.contains("operator new")))
    {
        out.push(ContainerHint {
            language: "cpp".to_owned(),
            container_type: "std::vector<T>".to_owned(),
            confidence: "medium".to_owned(),
        });
    }

    if text.contains("runtime.growslice") || text.contains("runtime_growslice") {
        out.push(ContainerHint {
            language: "go".to_owned(),
            container_type: "[]T".to_owned(),
            confidence: "high".to_owned(),
        });
    }
    if text.contains("runtime.makemap") || text.contains("runtime.mapaccess") {
        out.push(ContainerHint {
            language: "go".to_owned(),
            container_type: "map[K]V".to_owned(),
            confidence: "high".to_owned(),
        });
    }

    // Wave 10.3: Complex C++ STL container layout recovery (`shared_ptr`/`weak_ptr`,
    // `unique_ptr`, `optional`, `variant`, `unordered_map`, `function`, `span`/`string_view`).
    if text.contains("_Ref_count")
        || text.contains("_Sp_counted")
        || (text.contains("std::shared_ptr")
            || text.contains("lock_xadd") && text.contains("_Delete_this"))
    {
        out.push(ContainerHint {
            language: "cpp".to_owned(),
            container_type: "std::shared_ptr<T>".to_owned(),
            confidence: "high".to_owned(),
        });
    }
    if text.contains("std::weak_ptr") || text.contains("_Weak_count") {
        out.push(ContainerHint {
            language: "cpp".to_owned(),
            container_type: "std::weak_ptr<T>".to_owned(),
            confidence: "high".to_owned(),
        });
    }
    if text.contains("std::unique_ptr") || text.contains("default_delete") {
        out.push(ContainerHint {
            language: "cpp".to_owned(),
            container_type: "std::unique_ptr<T>".to_owned(),
            confidence: "high".to_owned(),
        });
    }
    if text.contains("std::optional")
        || text.contains("_Has_value")
        || (text.contains("engaged") && text.contains("has_value"))
    {
        out.push(ContainerHint {
            language: "cpp".to_owned(),
            container_type: "std::optional<T>".to_owned(),
            confidence: "medium".to_owned(),
        });
    }
    if text.contains("std::variant")
        || text.contains("bad_variant_access")
        || text.contains("_Which")
    {
        out.push(ContainerHint {
            language: "cpp".to_owned(),
            container_type: "std::variant<Ts...>".to_owned(),
            confidence: "medium".to_owned(),
        });
    }
    if text.contains("std::unordered_map")
        || text.contains("_Hash_node")
        || (text.contains("bucket_count") && text.contains("rehash"))
    {
        out.push(ContainerHint {
            language: "cpp".to_owned(),
            container_type: "std::unordered_map<K, V>".to_owned(),
            confidence: "high".to_owned(),
        });
    }
    if text.contains("std::function") || text.contains("_Func_impl") || text.contains("_M_manager")
    {
        out.push(ContainerHint {
            language: "cpp".to_owned(),
            container_type: "std::function<Sig>".to_owned(),
            confidence: "high".to_owned(),
        });
    }
    if text.contains("std::span")
        || text.contains("std::string_view")
        || text.contains("basic_string_view")
    {
        out.push(ContainerHint {
            language: "cpp".to_owned(),
            container_type: "std::span<T> / std::string_view".to_owned(),
            confidence: "medium".to_owned(),
        });
    }

    out
}

/// Emit standard C99 struct & constant definitions referenced by OS/SDK fingerprints.
pub fn emit_os_fingerprint_c_defs(headers: &[&str]) -> String {
    let mut out = String::new();
    if headers.contains(&"pe_headers") {
        out.push_str(
            "#define IMAGE_DOS_SIGNATURE 0x5A4Du\n\
             #define IMAGE_NT_SIGNATURE 0x00004550u\n\
             #define IMAGE_NT_OPTIONAL_HDR32_MAGIC 0x010Bu\n\
             #define IMAGE_NT_OPTIONAL_HDR64_MAGIC 0x020Bu\n\
             typedef struct _CUTS_IMAGE_DOS_HEADER {\n\
                 uint16_t e_magic;\n\
                 uint8_t _pad_dos[0x3a];\n\
                 int32_t e_lfanew;\n\
             } IMAGE_DOS_HEADER;\n\n",
        );
    }
    if headers.contains(&"win_peb") {
        out.push_str(
            "typedef struct _CUTS_PEB {\n\
                 uint8_t InheritedAddressSpace;\n\
                 uint8_t ReadImageFileExecOptions;\n\
                 uint8_t BeingDebugged;\n\
                 uint8_t BitField;\n\
                 uint8_t _pad_peb[0x14];\n\
                 void *Ldr;\n\
             } CUTS_PEB;\n\n",
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_pe_headers_and_inline_containers() {
        let pe_c = "if (*(uint16_t*)(base) == 0x5a4d && *(uint32_t*)(base + 0x3c) && nt->field_0 == 0x4550 && nt->field_18 == 0x20b) {}";
        let fp = apply_os_struct_fingerprints(pe_c);
        assert!(fp.os_headers_needed.iter().any(|h| h == "pe_headers"));
        assert!(fp.text.contains("IMAGE_DOS_SIGNATURE"));
        assert!(fp.text.contains("IMAGE_NT_SIGNATURE"));
        assert!(fp.text.contains("IMAGE_NT_OPTIONAL_HDR64_MAGIC"));
        assert!(fp.text.contains("e_lfanew"));

        let vec_c = "ptr = __rust_alloc(cap); *(uint64_t*)(v + 0x08) = cap; *(uint64_t*)(v + 0x10) = len; raw_vec_grow();";
        let conts = recover_inline_containers(vec_c);
        assert!(
            conts
                .iter()
                .any(|c| c.language == "rust" && c.container_type == "Vec<T>")
        );
    }

    #[test]
    fn wave10_3_recovers_all_complex_cpp_stl_layouts() {
        let src = "std::shared_ptr<Node> sp; _Ref_count_base; std::weak_ptr<Node> wp; \
                   std::unique_ptr<Buf> up; std::optional<int> op; _Has_value; \
                   std::variant<int, float> va; std::unordered_map<int, int> um; \
                   std::function<void()> fn; std::string_view sv;";
        let hints = recover_inline_containers(src);
        let names: Vec<&str> = hints.iter().map(|h| h.container_type.as_str()).collect();
        for want in [
            "std::shared_ptr<T>",
            "std::weak_ptr<T>",
            "std::unique_ptr<T>",
            "std::optional<T>",
            "std::variant<Ts...>",
            "std::unordered_map<K, V>",
            "std::function<Sig>",
            "std::span<T> / std::string_view",
        ] {
            assert!(names.contains(&want), "missing {want} in {names:?}");
        }
    }
}
