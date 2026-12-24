# Đặc Tả Chuyên Sâu Phần Bổ Sung (Delta v2.3) — Binary Builder (`LIEF`-Grade) & 7-Pass Clean Hand-Written Code Emitter

> **Tài liệu:** `docs/CUTS_PRO_DISTILLATION_SPEC.md` (Companion Spec cho **Mục 7** của [DEEP_LANGUAGE_RECONSTRUCTION_SPEC.md](DEEP_LANGUAGE_RECONSTRUCTION_SPEC.md))  
> **Phạm vi:** **CHỈ chứa phần bổ sung (Delta)** chưa nằm trong 6 Sprint DFIR/CTI & 3 Đợt ngôn ngữ sâu đang triển khai tại [DEV_HANDOFF_CTI_AND_MALWARE_SUITE.md](DEV_HANDOFF_CTI_AND_MALWARE_SUITE.md) và [MALWARE_ANALYSIS_TIER1_SPEC.md](MALWARE_ANALYSIS_TIER1_SPEC.md). *(Nâng cấp tiếp nối lên HIR-native whole-program clean code & kiểm chứng compiler thật đặt tại [TIER0_PRO_AND_HANDWRITTEN_FIDELITY_SPEC.md](TIER0_PRO_AND_HANDWRITTEN_FIDELITY_SPEC.md).)*  
> **Ràng buộc cứng:** `Apache-2.0` · Rust `edition = "2024"` · `#![forbid(unsafe_code)]` · **0 C/OpenSSL / 0 kết nối mạng** (`deny.toml`).

---

## Phần 1 · Ma trận Chưng cất Trọng tâm (Chỉ cho Phần Delta A & B)

| Đối thủ | Tinh hoa chưng cất vào Delta A & B | Phần bỏ qua | Hiện thực sạch trong `cuts` |
|---|---|---|---|
| **LIEF** (`Apache-2.0`) | PE/ELF/Mach-O Builder: thêm section, chèn import mới, rebuild IAT, **Authenticode digest + PKCS#7 parse/verify/sign**, checksum & DataDirectory chính xác. | Binding C++ `lief-ffi`. | `src/pe_builder.rs`, `src/authenticode.rs`, `src/elf_macho_builder.rs` (kế thừa `src/patch/layout.rs`, RustCrypto thuần). |
| **Binary Ninja** (Commercial) | Tư duy `HLIL`: ẩn nhiễu thanh ghi/stack, vòng lặp **no-goto**, lan truyền kiểu struct liên hàm, constant/enum folding. | GUI Qt nặng & phí headless. | `src/decompile/clean_code.rs` (trên `condense.rs`, `dom.rs`, `inferred_types.rs`). |
| **Ghidra / `rz-ghidra`** (`Apache-2.0`) | Tên hằng Win32/POSIX enum flags, `switch/case` phức tạp, gom struct từ offset con trỏ, gợi ý chữ ký hàm. | JVM Java / code C LGPL. | Mở rộng `src/decompile/library_types.rs` + `src/dev_polish.rs` v2. |
| **Triton / `triton-bn`** (`Apache-2.0`) | Pass DSE *(đã giao ở Sprint 2: `src/deobfuscate_dse.rs`)*; sidecar Bitwuzla rời *(đã giao ở Sprint 5)*. | Không lặp lại ở tài liệu này. | Pass 1 gọi trực tiếp `deobfuscate_dse.rs` sẵn có. |

---

## Phần 2 · Trụ cột A — Safe-Rust Binary Builder & Authenticode

Tái sử dụng `src/patch/layout.rs` (header/checksum/certificate ranges) và cơ chế inject `.cuts_tx` cave của `src/reconstruct.rs`.

### A1. Thêm & Mở rộng Section (`cuts pe-add-section`)
- **File:** `src/pe_builder.rs`
- **CLI:** `cuts pe-add-section <in.exe> --name .cuts --data <blob.bin> --perms rwx|rx|rw|r [--shift-headers] --out <out.exe>`
- **Chuẩn toán học PE32 / PE32+:**
  1. Kiểm tra chặt `DOS_HEADER` → `NT_HEADERS` (`PE\0\0`) → `OptionalHeader` (`0x10B` PE32 / `0x20B` PE32+).
  2. Kiểm tra slack bảng section: `headers_end = section_table_offset + (NumberOfSections + 1) * 40`. Nếu `headers_end > SizeOfHeaders`: lỗi rõ hoặc bật `--shift-headers` (dịch `PointerToRawData` của mọi section + Debug/Symbol raw pointers + `DataDirectory[4]` theo bội `FileAlignment`).
  3. Bảo toàn **PE Overlay** (dời dữ liệu sau section cuối xuống sau section mới; cảnh báo nếu có chữ ký cũ).
  4. Căn chỉnh `VirtualAddress`, `PointerToRawData`, `SizeOfRawData`, `VirtualSize`, `SizeOfImage`, `NumberOfSections += 1`, gán đúng cờ `Characteristics`.
  5. Tính lại `OptionalHeader.CheckSum` qua `patch::layout::pe_checksum()`.

### A2. Chèn Import mới không phá hủy (`cuts pe-add-import`)
- **File:** `src/pe_builder.rs`
- **CLI:** `cuts pe-add-import <in.exe> --dll custom_hook.dll --func InitHook [--func "#12"] --out <out.exe>`
- **Out-of-place trong section `.cuts_imp`:**
  1. Sao chép mảng `IMAGE_IMPORT_DESCRIPTOR` cũ từ `DataDirectory[1]`, nối descriptor mới + terminator 20 byte `0`.
  2. Ghi chuỗi DLL + `IMAGE_IMPORT_BY_NAME` (`hint = 0` + tên hàm, padding chẵn) hoặc Ordinal (`0x80000000` / `0x8000000000000000`).
  3. Dựng song song `ILT` (`OriginalFirstThunk`) & `IAT` (`FirstThunk`).
  4. Cập nhật `DataDirectory[1]`, **xóa `DataDirectory[11]` (`BOUND_IMPORT`) về `(0, 0)`**, giữ nguyên `DataDirectory[12]` cũ; sinh trampoline cho `@cuts_override` trong `reconstruct.rs`.

### A3. Rebuild IAT toàn phần (`cuts pe-rebuild-iat`)
- **File:** `src/pe_builder.rs` (nối thẳng với đầu ra `src/auto_unpack.rs` ở Sprint 4)
- **CLI:** `cuts pe-rebuild-iat <dumped.bin> --iat-map <iat_map.json> --oep <0xva> [--disable-aslr] --out <fixed.exe>`
- **2 bước sửa ảnh dump RAM:**
  1. Unmapping fix: `PointerToRawData = VirtualAddress`, `SizeOfRawData = align_up(VirtualSize, FileAlignment)`.
  2. Dựng lại `Import Directory` + `ILT` trỏ `FirstThunk` vào đúng `slot_rva` cũ (không phải vá từng lệnh `call [slot]`), cập nhật `AddressOfEntryPoint = oep_rva`, tính lại `CheckSum`, xuất `unresolved_slots`.

### A4. Phân tích, Xác minh & Ký Authenticode thuần Rust (`src/authenticode.rs`)
- **Crates RustCrypto offline sẵn trong `Cargo.lock` (`Apache-2.0`/`MIT`, `0` OpenSSL C, `0` sửa `Cargo.lock`, khớp `deny.toml`):** `p256`, `ecdsa`, `pkcs8`, `sha2` (kèm `sha1` chỉ đọc legacy verify) và ASN.1 DER + RSA PKCS#1 v1.5 verifier thuần Safe Rust (nối nền `src/im4m_der.rs`). *(Nếu cập nhật `Cargo.lock` online sau này có thể bổ sung `x509-cert`, `cms`, `rsa`.)*
- **`cuts authenticode-inspect <app.exe>`:** Đọc `WIN_CERTIFICATE` (align 8B, `wCertificateType = 0x0002`) → `SpcIndirectDataContent`, chuỗi X.509 (`Subject`, `Issuer`, `Serial`, `Validity`, `Thumbprint SHA-256`, `CodeSigning EKU 1.3.6.1.5.5.7.3.3`, cờ self-signed), và `RFC 3161 Timestamp`.
- **`cuts authenticode-verify <app.exe> [--trust-store <ca.pem>]`:** Băm toàn bộ tệp **trừ đúng 3 vùng** (`CheckSum` 4B, `DataDirectory[4]` 8B, khối `CertificateTable` tại EOF — **vẫn băm PE Overlay**); so khớp `computed_digest == signed_digest`; kiểm chữ ký RSA/ECDSA trên `SignedAttrs`; ghi rõ `"trust_root": "custom_pem_only" | "unverified_no_os_store"` (không gọi CRL/OCSP online).
- **`cuts authenticode-sign <in.exe> --cert <dev.pem> --key <key.pem> --out <signed.exe> [--digest sha256]`:** Chỉ ký bằng chứng chỉ/khóa hợp pháp do dev/doanh nghiệp cung cấp (cấm giả mạo cert bên thứ ba): tính `CheckSum` → băm Authenticode SHA-256 → đóng gói DER PKCS#7 `SignedData` → pad 8B + header `WIN_CERTIFICATE` (`wRevision = 0x0200`) → cập nhật `DataDirectory[4]` & `CheckSum`.

### A5. Mở rộng ELF & Mach-O Builder (`src/elf_macho_builder.rs`)
- **ELF:** Thêm `PT_LOAD` (page align `0x1000`), chèn `DT_NEEDED` vào `.dynamic` + `.dynstr`, cập nhật `e_shoff` / `phnum`.
- **Mach-O:** Thêm `LC_LOAD_DYLIB`, nối ad-hoc/developer `LC_CODE_SIGNATURE` tái sử dụng `src/apple_bundle.rs`.

---

## Phần 3 · Trụ cột B — Biến Mã Giả Hỗn Độn Thành Project Đẹp Như Code Tay

### 3.1 Ví dụ Before → After (Fixture tổng hợp vô hại)

**Trước (mã giả thô kiểu `sub_*`):**
```c
int64_t sub_1400018a0(int64_t a1, int64_t a2) {
    int64_t v1 = rsp - 0x48;
    uint32_t v2 = *(uint32_t *)(a1 + 0x18);
    if ((v2 & 0x1) == 0) goto LABEL_9;
    int64_t v3 = sub_140004210(0, *(uint64_t *)(a1 + 0x10), 0x3000, 0x40);
    if (v3 == 0) goto LABEL_9;
    uint32_t v4 = 0;
LABEL_5:
    if (v4 >= *(uint32_t *)(a1 + 0x10)) goto LABEL_8;
    *(uint8_t *)(v3 + v4) = *(uint8_t *)(a2 + v4) ^ 0x5A;
    v4 = v4 + 1;
    goto LABEL_5;
LABEL_8:
    *(uint64_t *)(a1 + 0x08) = v3;
    return 1;
LABEL_9:
    return 0;
}
```

**Sau (`cuts clean-emit --style hand-written --with-report`):**
```c
/**
 * Allocate an executable buffer and XOR-decode payload bytes (key 0x5A).
 * @source VA: 0x1400018a0 (confidence: inferred, emulate_equiv: PASS)
 */
bool decode_payload_buffer(SampleContext *ctx, const uint8_t *encoded_src) {
    if (!ctx->is_enabled) {
        return false;
    }

    uint8_t *exec_buf = (uint8_t *)alloc_memory(
        NULL,
        ctx->payload_size,
        MEM_COMMIT | MEM_RESERVE,
        PAGE_EXECUTE_READWRITE
    );
    if (exec_buf == NULL) {
        return false;
    }

    for (uint32_t i = 0; i < ctx->payload_size; i++) {
        exec_buf[i] = encoded_src[i] ^ 0x5A;
    }

    ctx->decoded_payload = exec_buf;
    return true;
}
```

### 3.2 Pipeline 7 Pass (Tái sử dụng tối đa module sẵn có)

```mermaid
flowchart LR
    RAW["Raw Disasm / Messy IR"] --> P1["Pass 1: deobfuscate + deobfuscate_dse (Sprint 2)"]
    P1 --> P2["Pass 2: ABI & Stack Noise Erasure"]
    P2 --> P3["Pass 3: No-Goto Structuring (clean_code.rs)"]
    P3 --> P4["Pass 4: Struct / Enum / Flag Recovery"]
    P4 --> P5["Pass 5: String Inline & Semantic Naming"]
    P5 --> P6["Pass 6: Multi-File Project Emitter"]
    P6 --> P7["Pass 7: Verified MCP AI Polish (emulate equiv)"]
```

| Pass | Module chịu trách nhiệm | Nội dung xử lý |
|---|---|---|
| **Pass 1** | `deobfuscate.rs` + `deobfuscate_dse.rs` *(Sprint 2)* | Cắt dead stores, MBA `Z_2^64` folding, CFF unflattening, tùy chọn `triton-sidecar`. |
| **Pass 2** | `decompile/condense.rs` + `decompile/abi.rs` | Ẩn `rsp`/`rbp`/shadow space 32B/callee-saved spills/canary; gộp SSA temp chỉ dùng 1 lần. |
| **Pass 3** | **`src/decompile/clean_code.rs`** *(trên `dom.rs`)* | No-Goto Structuring: back-edge → `for`/`while`/`do-while`, nhánh thoát sớm → guard clause, jump table → `switch/case`. |
| **Pass 4** | `decompile/inferred_types.rs` + `library_types.rs` | Gom offset con trỏ thành `struct`; đổi cờ hex sang Win32/POSIX symbolic constants; gấp magic-division (`x / 10`). |
| **Pass 5** | **`src/dev_polish.rs` v2** + `string_decode.rs` | Nhúng chuỗi `.rdata`/chuỗi giải mã ngay tại call-site; đặt tên biến theo vai trò (`i`, `buf`, `len`, `ctx`, `status`, `is_*`). |
| **Pass 6** | **`src/project_emitter.rs`** | Phân cụm RTTI/namespace/call-graph community → tách `include/*.h` + `src/*.c|.cpp|.rs|.cs|.java|.kt`, sinh build file, format 4-space cố định, gắn `// VA: 0x...`. |
| **Pass 7** | `cuts-mcp` + `annotations.rs` + `emulate.rs` | AI duyệt bottom-up lá → `main`, **bắt buộc** qua differential equivalence trên `emulate.rs` (`100%`) và `verify-build`. |

### 3.3 Chỉ số Nghiệm thu (`readability_report.json`)
- `goto_ratio < 2%` · `raw_offset_ratio < 5%` · `unnamed_temp_reduction >= 70%` · `magic_flag_symbolized >= 85%` · `emulate_equivalence = 100%` · `zero_stub_compilable = true`.

---

## Phần 4 · Lộ trình 3 Đợt Ngắn (`Delta-1 → Delta-3`, 4–5 Tuần) & Kiểm thử

| Đợt | Tuần | File mới | Tiêu chí Nghiệm thu & CI |
|---|---|---|---|
| **Delta-1** | 1–2 | `src/pe_builder.rs`, `src/authenticode.rs` | `pe-add-section` (`--shift-headers` + overlay), `pe-add-import` (xóa Bound Import), `pe-rebuild-iat` mở sạch qua `pe_header.rs`/`pe_metadata.rs`; `authenticode-verify` phát hiện sửa 1 byte code/overlay; `authenticode-sign` ký bằng key test tự sinh. |
| **Delta-2** | 3–4 | `src/decompile/clean_code.rs`, `src/dev_polish.rs` v2 | Fixture tổng hợp & binary `rustc` thật đạt đủ 5 KPI `readability_report.json` (`goto_ratio < 2%`, `emulate_equivalence = 100%`). |
| **Delta-3** | 5 | `src/project_emitter.rs`, `src/elf_macho_builder.rs` | `clean-emit` sinh multi-file project biên dịch sạch (`verify-build`); ELF `DT_NEEDED` / Mach-O `LC_LOAD_DYLIB` pass parser; `fuzz_pe_builder` & `fuzz_authenticode` 0 panic/OOM; `cargo deny --locked check` + `publication_check.py` PASS. |

**Cổng CI bắt buộc:**
```powershell
cargo check --all-targets
cargo clippy --all-targets -- -D warnings
cargo test --locked --offline --test pe_builder_and_clean_emit_e2e
cargo deny --locked check advisories bans sources licenses
python scripts/publication_check.py --no-gz
```
