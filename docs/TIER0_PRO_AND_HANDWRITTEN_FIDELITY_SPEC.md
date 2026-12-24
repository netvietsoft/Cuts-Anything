# Đặc tả Kỹ thuật Đợt 4 (Tier-0 Pro Engine) — True Hand-Written Code Fidelity, Exception/`async` Un-lowering, Windows Driver BYOVD Auditor & Semantic Patch Diff

> **Dự án:** Cuts Anything (`v0.3.x → v0.4.0`, Rust Edition 2024, MSRV `1.98`, `unsafe_code = "deny"`, `Apache-2.0`)  
> **Trạng thái:** Ready for Execution (**Spec v2.4 — Wave 4 / Tier-0 Pro Extension**)  
> **Tài liệu liên kết:** [WAVE5_REALWORLD_GAME_AND_NATIVE_HIR_SPEC.md](WAVE5_REALWORLD_GAME_AND_NATIVE_HIR_SPEC.md) (`Wave 5 / Real-World Game & Native HIR`) · [DEEP_LANGUAGE_RECONSTRUCTION_SPEC.md](DEEP_LANGUAGE_RECONSTRUCTION_SPEC.md) (`v2.5`) · [CUTS_PRO_DISTILLATION_SPEC.md](CUTS_PRO_DISTILLATION_SPEC.md) (`Delta A & B`) · [DEV_HANDOFF_CTI_AND_MALWARE_SUITE.md](DEV_HANDOFF_CTI_AND_MALWARE_SUITE.md) · [MALWARE_ANALYSIS_TIER1_SPEC.md](MALWARE_ANALYSIS_TIER1_SPEC.md)  
> **Ràng buộc bất biến:** `0` `unsafe` mới · `0` kết nối mạng trong `cuts` core · `0` thêm crate ngoài (`Cargo.lock` giữ nguyên — tái sử dụng trực tiếp **`ra_ap_parser = "=0.0.360"`** & **`ra_ap_syntax = "=0.0.360"`** đã có sẵn trong `Cargo.toml`) · `deny.toml` & `scripts/publication_check.py --no-gz` phải **PASS (`exit 0`)**.  
> **Phạm vi:** **Không lặp lại** 3 Đợt ngôn ngữ sâu, 17 module DFIR/CTI, hay Delta-1..3 (`pe_builder`, `authenticode`, `elf_macho_builder`, `clean_code` v1, `project_emitter` v1) đã hoàn tất. Tài liệu này chỉ đặc tả **Đợt 4 (`Wave 4.1 → Wave 4.4`)** để đưa chất lượng mã dịch ngược native từ `~50–60%` lên **`85–90%` (kiểm chứng bằng compiler thật)** và bổ sung các trụ cột phân tích cấp Tier-0 Pro.

---

## 0. Bằng chứng Thực nghiệm trên Binary Thật (`build_script_build.exe`) & 5 Rào cản Cần Phá Bỏ

Kiểm tra trực tiếp `cuts.exe clean-emit` và `cuts.exe rust-ast` (bản release sau Delta-1..3) trên binary PE64 thật phát sinh bởi `rustc` (`build_script_build.exe`, không symbol ứng dụng) đã xác định **5 rào cản gốc** khiến mã dịch ngược native vẫn chưa sạch như code người viết tay:

1. **Lỗi DSE văn bản xóa nhầm phép gán trong nhánh `if/else` (`src/deobfuscate_dse.rs:198`):**
   - `eliminate_dead_c_assignments` duyệt ngược theo dòng thẳng, **không** theo dõi độ sâu `{ ... }` hay điểm hội tụ CFG (join point), nhưng vẫn gọi `live_vars.remove(lhs)`.
   - Hệ quả thực địa: khi `v1` được gán ở nhánh `if` và `else` rồi mới đọc ở `g_1400d600c = v1;`, câu lệnh `v1 = 0;` trong nhánh `else` làm bộ quét xóa nhầm các câu lệnh `v1 = ...` ở nhánh `if` phía trên, để lại khối rỗng `if (v2->field_74 <= 0xe) { } else { }` (**làm sai logic chương trình**).
   - **Hướng sửa gốc:** chuyển DSE chính xuống tầng CFG/SSA (`eliminate_dead_stores` trên `FunctionIr` / `hir::Function`); với fallback hậu kỳ trên text, **chỉ** gọi `live_vars.remove(lhs)` trong đoạn thẳng cùng độ sâu ngoặc `{ ... }` không có `if`/`else`/`goto`/nhãn xen giữa.

2. **Nhiễu hàm khởi tạo trình biên dịch (CRT Startup Boilerplate) khi bị strip symbol (`0x140001000..0x140001400`):**
   - Khi thiếu tên symbol, 10–30 hàm đầu của file PE/ELF thực chất là code hệ thống (`__tmainCRTStartup`, `pre_c_init`, `__scrt_common_main_seh`, `std::rt::lang_start_internal`) kiểm tra chữ ký `0x5a4d`/`0x4550`, gọi `__set_app_type`, `__getmainargs`, `_initterm`.
   - Bộ lọc hiện tại (`lang_emit::is_crt_or_import_name`) mới lọc theo chuỗi tên, khiến người đọc mở file lên bị đập ngay vào mã CRT thay vì `main` thật.

3. **`src/decompile/clean_code.rs` chạy hậu kỳ trên chuỗi C thay vì cây `hir::Function`:**
   - Trên fixture tổng hợp `a1/v1`, `unnamed_temp_reduction` đạt `1.0` (`6 → 0`); nhưng trên `build_script_build.exe` thật, chỉ số này tụt xuống **`0.0` (`30 → 30`)**.
   - Làm rơi khai báo `struct s_... { ... };` đầu hàm do `emit_text.rs` suy luận; ghi cứng chữ ký `(uint64_t arg0, uint64_t arg1)` cho cả hàm 0 tham số; để sót đối số chưa biết `sub_1400a0770(?)` khiến file `.c` **không biên dịch qua `gcc` được**.

4. **"C khoác áo Rust" trong `src/rust_ast.rs`:**
   - Vỏ hàm đã là `pub fn sub_140001010() -> u64 { ... }`, nhưng thân hàm vẫn còn khai báo C (`u32 v1;`), ép kiểu C `(struct s_140001010_1 *)(...)`, toán tử `->` (`v2->field_0`), giải tham chiếu C (`*(u32*)(g_...) = 1;`), đối số `(?)`, và gắn sai chú thích `// None / Err branch` vào cả so sánh số nguyên `v2->field_0 == 0x4550`.

5. **Thiếu kho mẫu Struct Hệ điều hành / Runtime & Container chuẩn bị inline:**
   - Cụm truy cập `+0x3c` kèm `0x5a4d` / `0x4550` / `0x20b` vẫn hiển thị là số hex vô nghĩa thay vì `IMAGE_DOS_HEADER` / `IMAGE_NT_HEADERS64`.
   - Các container biên dịch inline (`Vec<T>`, `String`, `&[T]`, `std::string` SSO, `std::vector`, Go `[]T`/`map`) vẫn hiển thị thành `+0x08` / `+0x10` thô.

---

## 1. Trụ cột 1 — HIR-Native Whole-Program Clean Code, Container Recovery & Cổng Kiểm chứng Compiler Thật

```mermaid
flowchart LR
    G["FunctionGraph"] --> HIR["HIR / Pruned SSA (hir.rs)"]
    HIR --> DSE["CFG-Safe DSE (no branch drop)"]
    DSE --> CRT["CRT Filter & user_main (crt_locator.rs)"]
    CRT --> SCC["SCC Type Solver (whole_program_types.rs ↔ types::store)"]
    SCC --> CNT["Container & OS Struct Fingerprinter"]
    CNT --> EMIT["AST-to-AST Emitter (C99 / Rust 2024 / Go / C++)"]
    EMIT --> GATE["Compiler Gate (gcc -fsyntax-only & ra_ap_parser)"]
```

### 1.1 Bộ lọc CRT theo Hành vi & Định vị `user_main` (`src/crt_locator.rs`)

Nhận diện mã khởi tạo bằng **chữ ký CFG + hằng số + API gọi**, hoạt động cả khi binary đã strip sạch symbol:

| Runtime / Toolchain | Dấu hiệu hành vi (CFG / Import / Const) | Cách trích `user_main` |
|---|---|---|
| **MinGW CRT** | Chuỗi kiểm tra `0x5A4D` → `+0x3C` → `0x4550` → `0x10B`/`0x20B` (`pre_c_init`), kèm `__set_app_type`, `__getmainargs`, `_initterm` | Lần theo lời gọi truyền 3 đối số `(argc, argv, envp)` trong `__tmainCRTStartup` tới hàm ứng dụng đầu tiên |
| **MSVC CRT** | `__security_init_cookie` → `__scrt_common_main_seh` → `_initterm_e` / `_get_initial_narrow_environment` | Lần tới lời gọi `main` / `WinMain` ngay sau `_register_thread_local_exe_atexit_callback` |
| **glibc / musl (ELF)** | Entry `_start` chuyển `rdi` (x86_64) hoặc `x0` (AArch64) vào `__libc_start_main` | Tham số hàm thứ 1 chính là **`user_main`** |
| **Rust Runtime** | Gọi `std::rt::lang_start` hoặc `lang_start_internal` với con trỏ vtable / `fn()` | Bóc đối số thứ 1 (hoặc slot fn ptr đầu tiên) để trỏ thẳng về `crate::main` |
| **Go Runtime** | `runtime.rt0_go` → `runtime.main` (tra qua `go_pclntab`) | Nhảy thẳng tới `main.main` |

- **Hành vi CLI mặc định:** thêm cờ `--entry-focus user-main` (mặc định bật trên `clean-emit`, `rust-ast`, `cpp-ast`, `go-ast`) và `--include-crt` (khi cần xem cả CRT). Hàm CRT bị gắn metadata `crt_role: Option<&'static str>` và ẩn khỏi file mã chính, nhưng vẫn thống kê minh bạch trong `readability_report.json` (`crt_functions_hidden`).

### 1.2 Lan truyền Kiểu Liên hàm Toàn chương trình (`src/decompile/whole_program_types.rs`)

Liên kết trực tiếp với `src/types/store.rs` (`AnnotationSet` kinds `type.struct`, `type.function_signature`) và `src/decompile/calls.rs` (`CallTable`):

1. **Sắp xếp Tarjan SCC** trên Call Graph (giới hạn `MAX_SCC_ROUNDS = 6`, `MAX_FUNCTIONS = 4096`).
2. **Duyệt Bottom-Up (Lá → Caller):** thu thập chữ ký thật từ `FunctionSummary::params` & kiểu trả về; hợp nhất mọi offset truy cập con trỏ cùng một đối số giữa hàm con và hàm gọi vào cùng một `TypeDef` dùng chung (ví dụ `ctx_a1` ở hàm gọi và `self` ở hàm con nhập thành 1 struct duy nhất).
3. **Duyệt Top-Down (Caller → Callee):** đẩy kiểu hằng số/enum/struct đã biết từ hàm gọi (và OS fingerprint) xuống các tham số chưa rõ của hàm con.
4. **Cấm tuyệt đối sinh đối số giả không hợp lệ:** mọi dấu `?` hoặc `/*?*/` còn sót tại call-site (khi analysis không chắc chắn) phải chuyển thành tham số có kiểu mặc định hợp lệ (`0 /* inferred */`, `0usize /* inferred */`) để giữ tính biên dịch `100%` mà vẫn trung thực với độ tin cậy (`confidence: "inferred"`).
5. **Giữ lại chữ ký thật & struct gốc:** `clean_code` v2 nhận trực tiếp `hir::Function` + `TypeDef` từ `types::store` thay vì cắt chuỗi text, chấm dứt việc ép cứng `(uint64_t arg0, uint64_t arg1)` hay làm rơi `struct s_...`.

```rust
// Giao diện lõi cho src/decompile/whole_program_types.rs
pub struct SccTypeSolverConfig {
    pub max_scc_rounds: usize,      // mặc định: 6
    pub max_functions: usize,       // mặc định: 4096
    pub persist_annotations: bool,  // ghi ngược vào types::store
}

pub struct WholeProgramTypeReport {
    pub status: &'static str,
    pub scc_rounds: usize,
    pub user_main_va: Option<u64>,
    pub crt_functions_hidden: usize,
    pub structs_unified: usize,
    pub signatures_refined: usize,
}
```

### 1.3 Nhận diện Container Inline & OS/SDK Struct Fingerprinter (`src/decompile/container_recovery.rs`)

Khớp trực tiếp trên `hir::Op` (offset + kiểu + API lân cận) thay vì regex bề mặt:

- **Rust Containers:**
  - `{ ptr, cap, len }` đi kèm `alloc::raw_vec` / `grow_amortized` → **`Vec<T>`** / **`String`** (`vec.len()`, `vec.as_ptr()`).
  - `{ ptr, len }` truyền theo cặp thanh ghi `(rdx, rcx)` / `(x0, x1)` kèm check UTF-8 → **`&str`** / **`&[T]`**.
  - Kiểm tra niche `0` trên con trỏ hoặc tag `0/1` kèm `core::panicking::unwrap_failed` → **`Option<T>`** / **`Result<T, E>`**.
- **C++ Containers (MSVC / libstdc++ / libc++):**
  - `std::string` SSO: nhận diện nhánh kiểm tra `cap >= 16` (`_Myres`) / `flag & 1` chọn buffer inline 16–22B hay con trỏ heap.
  - `std::vector<T>`: bộ 3 con trỏ `{ _Myfirst, _Mylast, _Myend }`, phép `(end - begin) / sizeof(T)` → `vec.size()`.
  - `std::unique_ptr<T>` / `std::shared_ptr<T>` (control block refcount atomic `lock xadd -1`).
- **Go Containers:** `{ array, len, cap }` → `[]T`; `runtime.makemap`/`mapaccess1`/`mapassign` → `map[K]V`.
- **OS / SDK Struct Fingerprints:**
  - `0x5A4D` (`IMAGE_DOS_SIGNATURE`) + `+0x3C` (`e_lfanew`) → `IMAGE_DOS_HEADER`.
  - `0x4550` (`IMAGE_NT_SIGNATURE`) + `+0x18 == 0x20B` (`IMAGE_NT_OPTIONAL_HDR64_MAGIC`) / `0x10B` → `IMAGE_NT_HEADERS64` / `IMAGE_NT_HEADERS32`.
  - Truy cập `gs:[0x60]` / `fs:[0x30]` → `PEB` (`Ldr` `+0x18`, `BeingDebugged` `+0x02`).
  - POSIX `sockaddr_in` (`AF_INET`/`htons`), `stat`.

### 1.4 Bộ chuyển AST-to-AST Chuẩn Rust 2024 & Cổng Kiểm chứng Compiler Thật (`src/verify_syntax.rs`)

- **Viết lại backend sinh mã của `src/rust_ast.rs`:** loại bỏ hoàn toàn bước vá chuỗi C; thêm pass `HirToRustAst` phát sinh trực tiếp cú pháp Rust:
  - Khai báo biến cục bộ: `let mut v1: u32 = 0;` (thay `u32 v1;`).
  - Truy cập field: `dos.e_magic` / `nt.signature` (thay `v2->field_0`).
  - Giải tham chiếu thô (chỉ khi không chứng minh được kiểu an toàn): `unsafe { core::ptr::read_unaligned(addr as *const u32) }` thay `*(u32*)(g_...)`.
  - Chỉ gắn chú thích `// None / Err branch` khi kiểu trả về/biểu thức đã được chứng minh là niche của `Option`/`Result`.
- **Cổng kiểm chứng Rust in-process (bắt buộc, 0 phụ thuộc ngoài):** gọi thẳng `ra_ap_parser::LexedStr` + `ra_ap_syntax::SourceFile::parse` (đã có trong `Cargo.toml` = `0.0.360`!) cho **từng file `.rs`** xuất ra. Điều kiện đạt: **`rust_syntax_errors == 0`**.
- **Cổng kiểm chứng C99 (`cuts clean-emit --verify-compile`):**
  - Khi máy có `gcc` hoặc `clang` trên `PATH`: chạy `gcc -std=c99 -fsyntax-only -Wall -Wno-unused -Iinclude src/*.c` (timeout 30s, cô lập trong thư mục tạm), ghi số lỗi/cảnh báo vào `readability_report.json` (`compile_check: { tool, errors, warnings, status }`).
  - Khi chạy offline không có compiler C: fallback sang bộ kiểm cú pháp C99 thuần Rust (cân bằng ngoặc, khai báo biến, đối số rỗng/`?`, prototype khớp `recovered_types.h`) và ghi rõ `"tool": "cuts-c99-checker"`.

### 1.5 Ví dụ Before → After trên Hàm Thật (`sub_140001010` của `build_script_build.exe`)

**Trước (bản v0.3 hiện tại — lọt CRT, mất nhánh `if/else` do DSE, không compile được):**
```c
bool sub_140001010(uint64_t arg0, uint64_t arg1) {
    uint32_t v1;
    if (*(uint16_t*)(g_1400c3fc0) != 0x5a4d) {
    } else {
        struct s_140001010_1 *v2 = (struct s_140001010_1 *)(g_1400c3fc0 + (uint64_t)(int32_t)*(uint32_t*)(g_1400c3fc0 + 0x3c));
        if (v2->field_0 == 0x4550) {
            if (v2->field_18 == 0x10b) {
                if (v2->field_74 <= 0xe) {
                } else {
                }
            }
        } else {
            v1 = 0;
        }
    }
    g_1400d600c = v1;
    uint64_t v3 = sub_1400a0770(?);
    return false;
}
```

**Sau (Đợt 4.1 — mặc định ẩn khỏi `app_logic.c` và nhảy thẳng tới `user_main`; khi bật `--include-crt` thì xuất sạch & pass `gcc -std=c99 -fsyntax-only`):**
```c
/**
 * [CRT: mingw_pre_c_init] Verify PE header magic and initialize runtime app mode.
 * @source VA: 0x140001010 (confidence: signature+hir, emulate_equiv: PASS, c99_syntax: PASS)
 */
int crt_check_pe_has_clr_header(void) {
    int has_clr = 0;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)g_image_base;
    if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
        const IMAGE_NT_HEADERS64 *nt =
            (const IMAGE_NT_HEADERS64 *)((const uint8_t *)dos + dos->e_lfanew);
        if (nt->Signature == IMAGE_NT_SIGNATURE) {
            if (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
                has_clr = (nt32_rva_count(nt) > 14 && nt32_com_dir_va(nt) != 0);
            } else if (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
                has_clr = (nt->OptionalHeader.NumberOfRvaAndSizes > 14 &&
                           nt->OptionalHeader.DataDirectory[14].VirtualAddress != 0);
            }
        }
    }
    g_has_clr_header = has_clr;
    __set_app_type(g_is_gui_app ? 2 : 1);
    *sub_1400a0770(0 /* inferred */) = g_fmode_default;
    *sub_1400a0780(0 /* inferred */) = g_commode_default;
    sub_1400a0900(0 /* inferred */);
    return (g_init_flag == 1) ? (sub_1400a1080(g_matherr_cb, g_commode_default), 0) : 0;
}
```

---

## 2. Trụ cột 2 — Khôi phục Exception (`try/catch`), Đa kế thừa C++ & Máy trạng thái `async/await`

### 2.1 Gấp `try / catch / finally` Inline (`src/decompile/eh_structurer.rs`)

Kế thừa trực tiếp `src/image/pe_eh.rs` và `src/decompile/pe_catch.rs` (hiện đang xuất các catch continuation thành hàm rời phía cuối):

- **MSVC x64 FH3 / FH4 (`__CxxFrameHandler3`, `__CxxFrameHandler4`):** giải mã `TryBlockMap`, `HandlerType` (`TypeDescriptor` RTTI name), dải IP bảo vệ `[try_low..try_high)`, và địa chỉ continuation để **gấp trực tiếp** vào thân hàm chính thành:
  `try { ... } catch (const std::runtime_error& e) { ... }`
- **Itanium ABI (ELF / Mach-O `.gcc_except_table` LSDA):** ghép `call_site_table` + `action_table` + `type_table` để dựng lại `try/catch (...)` và **ẩn** các khối unwind destructor RAII thành chú thích `// RAII cleanup: ~Object()` (có thể hiện đầy đủ khi truyền `--show-unwind`).

### 2.2 Đa kế thừa & Kế thừa ảo C++ (`src/cpp_ast.rs` v3)

- Đọc đầy đủ **MSVC `RTTICompleteObjectLocator`** (`offset`, `cdOffset`, `RTTIBaseClassArray`), bảng **`vbtable`**, và **non-virtual `this`-adjustor thunks** (`sub rcx, 0x10; jmp Target`).
- Đọc **Itanium `vmi_class_type_info`** (`offset_flags` = `base_offset << 8 | flags`).
- Phát sinh khai báo chính xác `class Derived : public BaseA, public virtual BaseB` và tự động bỏ ép kiểu `(BaseB *)((uint8_t *)this + 0x18)` khi gọi phương thức hoặc truy cập field lớp cha thứ hai.

### 2.3 Giải nén Máy trạng thái `async / await` (`src/decompile/async_unlower.rs`)

Nhận diện và thu gọn các máy trạng thái coroutine do trình biên dịch sinh ra:

| Ngôn ngữ | Dấu hiệu Coroutine Frame | Kết quả nâng ngược |
|---|---|---|
| **Rust `Future::poll`** | Hàm nhận `(Pin<&mut Self>, &mut Context<'_>)`, trả `Poll<T>`, thân có `match self.state { 0 => ..., 1 => ..., _ => panic!("resumed after completion") }` | Gom về `async fn name(...) -> T` tuyến tính, đổi `Poll::Pending` → `.await`, khôi phục field trong frame về biến cục bộ `let` |
| **C++20 Coroutine** | Frame chứa `{ resume_fn, destroy_fn, __suspend_index }`, nhảy qua `switch (frame->__suspend_index)` | Gom về hàm `Task<T> name(...)` với điểm `co_await` / `co_return` |
| **C# NativeAOT `MoveNext`** | Lớp `IAsyncStateMachine` có field `<>1__state` và `<>t__builder`, gọi `AwaitUnsafeOnCompleted` | Gom về `async Task<T> Name(...)` với `await` |

---

## 3. Trụ cột 3 — Kiểm toán Windows Kernel Driver (`.sys` WDM / KMDF / Minifilter) & Săn Lỗ hổng BYOVD (`src/win_driver_audit.rs`)

Phục vụ nghiên cứu bảo mật driver PC, Anti-Cheat, EDR và phát hiện mẫu **BYOVD (Bring Your Own Vulnerable Driver)** hoàn toàn tĩnh (0 nạp driver vào kernel, 0 `unsafe`).

### 3.1 Cấu trúc dữ liệu & Hợp đồng Giải mã

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IoctlTransferMethod {
    Buffered,   // method == 0
    InDirect,   // method == 1
    OutDirect,  // method == 2
    Neither,    // method == 3 (nguy hiểm cao nếu thiếu ProbeForRead/Write)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedCtlCode {
    pub raw_code: u32,
    pub code_hex: String,
    pub device_type: u16,          // (code >> 16) & 0xFFFF
    pub function: u16,             // (code >> 2) & 0xFFF
    pub method: IoctlTransferMethod, // code & 0x3
    pub access: u8,                // (code >> 14) & 0x3 (FILE_ANY_ACCESS = 0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ByovdFinding {
    pub cve_pattern_class: String, // e.g. "phys_mem_rw", "arbitrary_wrmsr", "neither_no_probe"
    pub severity: &'static str,    // "critical" | "high" | "medium"
    pub ioctl_code_hex: Option<String>,
    pub ioctl_handler_va: u64,
    pub sink_api: String,
    pub missing_probe: bool,
    pub missing_acl: bool,
    pub taint_summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WinDriverAuditReport {
    pub status: &'static str,
    pub framework: &'static str,   // "wdm" | "kmdf" | "minifilter" | "unknown"
    pub driver_entry_va: u64,
    pub device_names: Vec<String>,
    pub uses_secure_sddl: bool,
    pub ioctl_handlers: Vec<u64>,
    pub ctl_codes: Vec<DecodedCtlCode>,
    pub findings: Vec<ByovdFinding>,
}
```

### 3.2 Quy trình Định vị Entry, `CTL_CODE` & Nối Taint (`src/taint_audit.rs`)

1. **Unwrap `GsDriverEntry`:** đọc PE EntryPoint; nếu gặp mẫu `__security_init_cookie` rồi tail-jump → lấy hàm đích làm **`driver_entry_va`** thật.
2. **Nhận diện Framework & Handler IOCTL:**
   - **WDM:** theo dõi phép ghi vào `DriverObject->MajorFunction[14]` (`+0xE0` trên x64, `IRP_MJ_DEVICE_CONTROL`) và `IoCreateDevice` vs `IoCreateDeviceSecure` (kiểm tra sự tồn tại của chuỗi SDDL ACL).
   - **KMDF:** phát hiện `WdfDriverCreate` / `WdfIoQueueCreate` (qua bind table `WDFLDR`) → trích `EvtIoDeviceControl` từ `WDF_IO_QUEUE_CONFIG`.
   - **Minifilter:** phát hiện `FltRegisterFilter` / `FltCreateCommunicationPort` → callback xử lý message.
3. **Giải mã hằng `CTL_CODE` & nối `src/taint_audit.rs`:** lan truyền taint từ `SystemBuffer` / `Type3InputBuffer` / `InputBufferLength` tới các sink nguy hiểm:
   - **Đọc/ghi bộ nhớ vật lý:** `MmMapIoSpace`, `MmMapIoSpaceEx`, `ZwOpenSection` + `ZwMapViewOfSection` với chuỗi `\Device\PhysicalMemory`.
   - **MSR / CR / Port I/O:** lệnh máy `wrmsr` / `rdmsr`, `__outbyte` / `__inbyte`, `HalSetBusDataByOffset`.
   - **Can thiệp tiến trình:** `ZwTerminateProcess`, `ZwOpenProcess` thiếu cờ `OBJ_FORCE_ACCESS_CHECK`, `MmCopyVirtualMemory`, `KeStackAttachProcess`.
   - **Lỗi `METHOD_NEITHER`:** giải tham chiếu `Type3InputBuffer` / `UserBuffer` mà không nằm trong `__try` kèm `ProbeForRead` / `ProbeForWrite`.
4. **CLI & MCP:**
   - `cuts win-driver-audit demo_driver.sys [--zip-password <pwd>] [--export-stix2 <bundle.json>]`
   - MCP tool: `audit_win_driver` (`read_only_hint = true`, `open_world_hint = false`).

---

## 4. Trụ cột 4 — De-virtualization Mã ảo hóa Thương mại & Rút gọn Đại số E-Graph (`src/vm_devirt.rs`)

Mở rộng `src/deobfuscate.rs` + `src/deobfuscate_dse.rs` thuần Safe Rust (không kéo C++ Z3/LLVM vào core; chỉ gọi `integrations/triton-sidecar/` khi cần giải tính khả thi SMT):

1. **Bounded Equality Saturation (E-Graph):** giới hạn cứng `MAX_ENODES = 16_384`, `MAX_EGRAPH_ITERS = 12`. Áp dụng tập luật bitvector 64-bit (`x ^ y + 2*(x & y) == x + y`, `~(x & ~y) == ~x | y`, De Morgan, phân phối nhân/cộng modulo `2^64`, khử hằng đối lập) để bẻ gãy MBA đa tầng lồng nhau.
2. **Virtual-ISA-to-IR Lifter:**
   - Dò khối `VM_ENTER` (lưu thanh ghi thật vào khung ngữ cảnh ảo) → vòng `VIP`/`VSP` fetch-decode-dispatch → bảng handler.
   - Phân loại từng handler (`V_PUSH`, `V_POP`, `V_ADD`, `V_NOR`, `V_NAND`, `V_LOAD`, `V_STORE`, `V_JMP`, `V_EXIT`), gộp handler rác (chỉ còn hiệu ứng sau `deobfuscate_dse`), nâng ngược bytecode ảo thành `cuts::ir::FunctionIr` rồi đẩy thẳng qua `clean-emit`.
3. **CLI & MCP:**
   - `cuts vm-devirt <sample.bin> --entry <0xva> [--max-handlers 256] [--out-c <clean.c>]`
   - MCP tool: `devirtualize_vm_function` (`read_only_hint = true`, `open_world_hint = false`).

---

## 5. Trụ cột 5 — Semantic 1-Day Security Patch & Game-Update Diffing (`src/bindiff/semantic_diff.rs`)

Xây trên nền `src/bindiff/{matcher,features,detail}.rs` đã có sẵn:

- **Chế độ `--focus security` (Săn lỗ hổng 1-Day):** diff trực tiếp cây HIR và Clean-C AST của các cặp hàm thay đổi để tự động gắn nhãn các mẫu vá bảo mật ngầm:
  - `AddedBoundsCheck` (thêm so sánh `idx < len` trước truy cập mảng/buffer)
  - `AddedIntegerOverflowGuard` (thêm kiểm tra tràn `a + b < a` / `checked_mul`)
  - `ReplacedUnsafeCopy` (`strcpy`/`memcpy` → bản kiểm tra độ dài)
  - `AddedNullOrLifetimeCheck` (thêm kiểm tra `ptr != NULL` / đặt `ptr = NULL` sau free)
  - `HardenedIoctlOrAcl` / `AddedProbeForReadWrite` (liên kết trực tiếp kết quả `win_driver_audit.rs`)
  - Xếp hạng theo điểm rủi ro khai thác để người phân tích soi đúng 5–10 hàm trọng tâm thay vì đọc hàng nghìn hàm đổi vô thưởng vô phạt.
- **Chế độ `--focus game-offsets` (So khớp bản vá game Steam):** xuất `offsets_migration.json` ánh xạ `old_rva → new_rva`, chỉ số vtable mới, độ lệch offset field trong struct, và dịch chuyển metadata UE5 / IL2CPP giữa hai bản build.
- **CLI & MCP:**
  - `cuts patch-audit <old.bin> <new.bin> --focus security|game-offsets [--out <dir>]`
  - MCP tool: `audit_patch_diff` (`read_only_hint = true`).

---

## 6. Trụ cột 6 — Studio Workbench v0.4 & Concolic Crash Slicing (`src/studio_server.rs`, `src/crash_slice.rs`)

### 6.1 Concolic Crash Slicing (`src/crash_slice.rs`)
- **CLI:** `cuts crash-slice <binary> --crash-ip <0xva> [--regs <regs.json> | --minidump <crash.dmp>]`
- Kết hợp `src/mem_triage.rs` (đọc thanh ghi/stack/exception record từ `.dmp`) + `src/emulate/` + **backward SSA data-dependence slicing** từ lệnh gây lỗi (`mov rax, [rcx]`, chia 0, tràn buffer) lùi về tận biến đầu vào; ánh xạ thẳng số dòng sang mã Clean-C / Rust do Đợt 4.1 sinh ra.

### 6.2 Giao diện Studio Workbench v0.4 (`src/studio_server.rs` — tuân thủ DESIGN-01 v1.1)
Bổ sung **4 chế độ tương tác clickable xuyên suốt** (`0` nút giả `noop`, mở xem trực tiếp qua server cục bộ & export HTML tĩnh):
1. **Clean Code Split-Diff:** chia đôi màn hình *Raw Pseudocode ↔ Hand-Written C/Rust*, huy hiệu KPI (`goto_ratio`, `temp_reduction`, `dse_removed`), và huy hiệu kết quả compiler gate (`gcc -fsyntax-only` / `ra_ap_parser`).
2. **Polyglot AST Explorer:** chuyển đổi giữa `.rs`, `.go`, `.cpp`, `.cs` (NativeAOT), `.hlsl`, Kismet Blueprint kèm công tắc **Ẩn / Hiện CRT Startup**.
3. **Binary Builder & Authenticode Inspector:** xem chuỗi X.509, độ phủ Authenticode digest (gồm PE overlay), bản đồ section/IAT trước & sau `pe-add-section` / `pe-add-import`.
4. **Kernel Driver & Patch Audit:** bảng giải mã `CTL_CODE`, đường taint BYOVD, và diff bản vá bảo mật 1-Day.

---

## 7. Lộ trình Thi công (`Wave 4.1 → Wave 4.4`, 10 Tuần), Fuzz Targets, KPI Cứng & Cổng CI

### 7.1 Phân rã 4 Sprint

| Đợt | Tuần | File mới / chính sửa | Hạng mục hoàn thành & Cổng kiểm thử |
|---|---|---|---|
| **Wave 4.1** | 1–3 | `src/deobfuscate_dse.rs` (fix), `src/crt_locator.rs`, `src/decompile/whole_program_types.rs`, `src/decompile/container_recovery.rs`, `src/rust_ast.rs` (AST-to-AST), `src/verify_syntax.rs` | Sửa dứt điểm bug DSE mất nhánh `if/else`; lọc CRT & nhảy thẳng `user_main`; HIR-native type propagation; khôi phục `Vec`/`String`/`std::string`/`IMAGE_NT_HEADERS64`; ép qua **`gcc -std=c99 -fsyntax-only` + `ra_ap_parser` `0` lỗi** trên `build_script_build.exe` thật + mẫu C++ thật |
| **Wave 4.2** | 4–5 | `src/decompile/eh_structurer.rs`, `src/cpp_ast.rs` v3, `src/decompile/async_unlower.rs` | Gấp `try/catch` inline (FH3/FH4/LSDA), đa kế thừa `vbtable` + adjustor thunk, giải nén `Future::poll` / C++20 coroutine / C# `MoveNext` |
| **Wave 4.3** | 6–8 | `src/win_driver_audit.rs`, `src/bindiff/semantic_diff.rs` | Giải mã `CTL_CODE` WDM/KMDF/Minifilter + taint BYOVD + STIX 2.1; `patch-audit` phân loại vá 1-Day & `offsets_migration.json`; thêm fuzz target `fuzz_win_driver_audit` |
| **Wave 4.4** | 9–10 | `src/vm_devirt.rs`, `src/crash_slice.rs`, `src/studio_server.rs` v0.4 | E-graph MBA thuần Rust + Virtual-ISA lifter; `crash-slice`; 4 màn hình Studio v0.4 (kiểm thử Playwright + `impeccable = []` ở `1440×900` & `390×844` + cập nhật `lessons.md`) |

### 7.2 Ma trận KPI Nghiệm thu Bắt buộc trên **Binary Biên dịch Thật**

| Chỉ số | Mức hiện tại (`v0.3`) | Ngưỡng đạt Đợt 4 (`v0.4`) | Cách đo tự động |
|---|---|---|---|
| `dse_branch_corruption` | > 0 (rỗng `if/else` trên `build_script_build.exe`) | **`0`** (`emulate_equiv = 100%`) | Unit + differential emulate trên diamond `if/else` lồng nhau |
| `crt_boilerplate_hidden_rate` | `~0%` khi bị strip | **`>= 95%`** | Chạy trên PE MinGW/MSVC/Rust & ELF glibc stripped; tìm đúng `user_main` |
| `real_binary_temp_reduction` | `0.0` (`30 → 30` trên `build_script_build.exe`) | **`>= 70%`** | Đo trực tiếp `readability_report.json` trên `build_script_build.exe` |
| `c99_syntax_valid_rate` | Chưa đạt (còn `(?)`, thiếu prototype) | **`100%`** (`0` errors) | `gcc -std=c99 -fsyntax-only -Iinclude src/*.c` |
| `rust_parser_valid_rate` | Chưa đạt (cú pháp C lồng trong `.rs`) | **`100%`** (`0` errors) | Parse in-process bằng `ra_ap_parser` / `ra_ap_syntax` (`=0.0.360`) |
| `byovd_precision` | Chưa có | **`>= 90%`** (0 false-negative trên fixture) | Synthetic WDM/KMDF/Minifilter fixtures (`tests/fixtures/malware_sim/`) |

### 7.3 Điểm nối `mcp_json.rs`, Fuzzing & Lệnh CI

- **Khóa địa chỉ hex mới trong `src/mcp_json.rs`:** `"user_main_va"`, `"ioctl_handler_va"`, `"driver_entry_va"`, `"vm_dispatcher_va"`, `"crash_ip_va"`.
- **Fuzz target mới (đồng bộ 3 nơi: `fuzz/fuzz_targets/`, `fuzz/Cargo.toml`, `tests/common/checks.rs`):** `fuzz_win_driver_audit` (seed synthetic WDM/KMDF PE `.sys` vô hại, 0 driver hệ điều hành độc quyền).
- **Cổng CI cuối mỗi sprint:**
  ```powershell
  cargo test --locked --offline --test fuzz_targets -- every_parser_family_has_a_fuzz_target fuzz_entry_points_accept_their_seed_corpus
  cargo clippy --locked --offline --all-targets -- -D warnings
  cargo deny --locked check advisories bans sources licenses
  python scripts/publication_check.py --no-gz
  ```

### 7.4 Rủi ro Kỹ thuật & Biện pháp Giảm thiểu

| Rủi ro | Mức độ | Biện pháp giảm thiểu |
|---|---|---|
| Phiên bản nội bộ thay đổi của `WDF` / `FH4` / `vbtable` giữa các bản SDK | Cao | Kiểm biên chặt + đối chiếu magic/relocation; trả `status = "partial"` kèm cảnh báo thay vì đoán mù |
| E-graph bùng nổ bộ nhớ trên hàm MBA rất lớn | Cao | Giới hạn cứng `MAX_ENODES = 16_384`, `MAX_EGRAPH_ITERS = 12`; vượt ngưỡng thì dừng sớm & trả kết quả tốt nhất đã rút gọn |
| Không có `gcc`/`clang` trên máy người dùng khi chạy `clean-emit --verify-compile` | Trung bình | Tự fallback sang validator C99 thuần Rust và ghi rõ tên tool trong `readability_report.json` |
| Nhầm tên biến khi AI Polish hoặc SCC type propagation suy đoán quá mức | Trung bình | Mọi tên/kiểu suy luận đều gắn `confidence: "inferred"`; đối chứng bắt buộc qua `emulate.rs` (`100%`) |
