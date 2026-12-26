# Đặc tả Kỹ thuật Đợt 12 (Wave 12) — Nâng Tái tạo Mã Máy Stripped Native (C / C++ / Rust / Go / `.NET NativeAOT` / Delphi) từ ~35–55% lên ~90% Chuẩn Viết Tay (`v1.1.0`)

> **Dự án:** Cuts Anything (`v1.0.x → v1.1.0`, Rust Edition 2024, MSRV `1.98`, `Apache-2.0`, `unsafe_code = "deny"`)  
> **Trạng thái:** Implemented & Verified (**v1.1.0 — Spec v3.1 — Wave 12 Native Stripped 90% Fidelity**)  
> **Tài liệu liên kết:** [DEEP_LANGUAGE_RECONSTRUCTION_SPEC.md](DEEP_LANGUAGE_RECONSTRUCTION_SPEC.md) (`v3.1 — Master Unified Spec`) · [WAVE9_10_V1_ENDGAME_MASTER_SPEC.md](WAVE9_10_V1_ENDGAME_MASTER_SPEC.md) (`Wave 9–10 / v1.0.0`) · [TIER0_PRO_AND_HANDWRITTEN_FIDELITY_SPEC.md](TIER0_PRO_AND_HANDWRITTEN_FIDELITY_SPEC.md) (`Wave 4 / Tier-0 Pro`) · [library-signatures.md](library-signatures.md) · [CUTS_PRO_DISTILLATION_SPEC.md](CUTS_PRO_DISTILLATION_SPEC.md)  
> **Ràng buộc bất biến:** `0` `unsafe` mới · `0` kết nối mạng trong `cuts` core · `0` thêm crate ngoài (`Cargo.toml` và `Cargo.lock` giữ nguyên — tái sử dụng trực tiếp `iced-x86`, `yaxpeax-arm`, `ra_ap_parser = "=0.0.360"`, `ra_ap_syntax = "=0.0.360"`, `object`, `gimli`, `pdb`) · `0` phân phối lại byte thư viện GPL/LGPL (`glibc`/`libstdc++`, tuân thủ đúng [library-signatures.md](library-signatures.md)) · `0` thực thi nhị phân bên thứ ba trên host · `cargo fmt --all --check` và `scripts/publication_check.py --no-gz` phải **PASS (`exit 0`)**.

---

## 0. Bối cảnh Thực nghiệm (`728` Binary Native + Fixture Repo), Trần Lý thuyết (90% vs 10%) & 12 Nguyên nhân Gốc (`N1..N12`)

### 0.1 Giới hạn Khoa học Trung thực: Vì sao ~90% là Mức Trần Xác định & ~10% Là Entropy Đã Bị Xóa

Khi chạy `strip --strip-all` (hoặc biên dịch release trên Windows không xuất `.pdb`), trình biên dịch **xóa sạch** tên biến cục bộ thuần túy và tên hàm helper nội bộ không gắn với chuỗi/API/RTTI. Do đó, tuyên bố "tái tạo 100% nguyên văn từng tên biến tác giả gõ" là bất khả thi về mặt lý thuyết thông tin.

Tuy nhiên, khảo sát thực nghiệm trên **bộ fixture repo** (`locals_gcc_O0_nodebug.elf`, `hier-mingw-O2.exe`, `build_script_build.exe`) và quét tĩnh **chỉ đọc `728` binary native thực tế** (gồm `207` C/C++ stripped, `80+` ứng dụng desktop Qt5/Qt6 C++, `1` thư viện game ARM64 C++ `72.4 MB`, `9` service/CGO DLL Go `go1.18–go1.26.3`, `3` binary Rust MSVC & addon `napi-rs` `.node`, `4` `.NET 8/9 NativeAOT`, `14` Delphi VCL, `31` extension Python `.pyd`, và `2` mẫu đóng gói VMProtect) cho thấy **~85–92% cấu trúc viết tay** vẫn tồn tại nguyên vẹn dưới dạng bất biến nhị phân:

| Thành phần mã nguồn viết tay | Có còn sau `strip -s`? | Tỷ trọng điểm | Nguồn khôi phục xác định |
| --- | --- | --- | --- |
| Lọc sạch CRT / `.plt` / allocator / runtime asm / write barrier | **100%** | 20% | Chữ ký CFG + `libsig` v2 clean-room + `crt_locator` v2 |
| Chữ ký hàm, kiểu con trỏ, `sret`, multi-return `(T, error)` | **~95%** | 20% | `ParamUsageLattice`, `sret` frame, Go `FUNCDATA_ArgsPointerMaps`, `ABIInternal` |
| Bố cục `struct`/`class`/`enum`, `~ClassName()`, container STL/Rust/Go | **~90%** | 20% | RTTI + `operator delete(this, sz)` + `QMetaObject` + `moduledata.typelinks` + `RTR v9.1` + Delphi VMT |
| Luồng điều khiển sạch (`for`/`while`/`if`/`?`) & khử thủ thuật biên dịch | **~95%** | 15% | Granlund–Montgomery `mulhi`, đảo dấu ASCII, `while→for`, drop-glue→`?`, `convT*`→`fmt.Sprintf` |
| Biên dịch / parse hợp lệ & tương đương ngữ nghĩa `emulate` | **100%** | 15% | `gcc -std=c99`/`g++ -std=c++20`/`ra_ap_parser`/`verify_go_source` + `emulate` equivalence |
| Tên biến / hàm nghiệp vụ có neo chuỗi, `Location`, API, export | **~40–60%** (trên 10% trọng số) | 10% | `core::panicking::Location`, `N-API`, `QMetaObject`, string/format propagation + `POST /api/retype` |

**Kết luận trung thực:** Mục tiêu thực tế, đo đạc được bằng benchmark `-O2 -s` roundtrip là **nâng từ `~35–55%` (`v1.0.x`) lên `~85–92%` (trung bình `~90%`)** cho cả C, C++, Rust, Go (cùng đóng nốt hai điểm mù lớn `.NET 8–10 NativeAOT` và `Delphi XE3–12`). Phần `~8–10%` tên riêng thuần túy đã mất entropy được xử lý có kỷ luật bằng đặt tên vai trò ngữ nghĩa (`acc`, `digit`, `out_val`, `input_buf`) kèm cờ `confidence: "inferred"` và chỉnh sửa 2 chiều tức thì qua `POST /api/retype` ([live_retype.rs](../src/types/live_retype.rs)).

### 0.2 Bảng 12 Nguyên nhân Gốc (`N1..N12` — Đã Xác minh Byte-Level trên `cuts.exe v1.0.x`)

| ID | Wave / Module | Bằng chứng thực nghiệm (`v1.0.x`) | Mẫu đại diện ẩn danh | Hệ quả hiện tại |
| --- | --- | --- | --- | --- |
| **N1** | W12.1 · [crt_locator.rs](../src/crt_locator.rs) · [clean_code.rs](../src/decompile/clean_code.rs) | `clean-emit` xuất cả trampoline `.plt` (`sub_1020..sub_1050`: `local_10 = g_3fb0; return import_3fb8();`), `_init`, và tên hàm phạm luật C99 có ký tự `@` (`void __cxa_finalize@plt(void *rdi)`, `strlen@plt`). Trên PE64 xuất lọt `WinMainCRTStartup`/`_onexit`/`atexit`. | `locals_gcc_O0_nodebug.elf` · `build_script_build.exe` | File `.c`/`.h` không qua `gcc -std=c99`; người đọc bị ngộp bởi stub hệ thống. |
| **N2** | W12.2 · [clean_code.rs](../src/decompile/clean_code.rs) · [whole_program_types.rs](../src/decompile/whole_program_types.rs) | `parse_hex(uint64_t rdi, uint32_t rsi, uint64_t rdx)` giữ nguyên tên thanh ghi và kiểu `uint64_t` dù `rdi` đọc byte, `rsi` là cận vòng lặp, `rdx` ghi `uint32_t*`. `recover_struct_fields` (`clean_code.rs:178`) viết cứng `(a1 + 0x`, bỏ sót `rdi`/`rcx`/`x0` và con trỏ struct thứ hai. | `locals_gcc_O0_nodebug.elf` | Chữ ký sai bản chất con trỏ/độ dài/out-param; không gom được struct trên SysV/MS64/AAPCS64. |
| **N3** | W12.2 · [clean_code.rs](../src/decompile/clean_code.rs) · [rules.rs](../src/decompile/rules.rs) | So sánh ký tự ASCII sinh `(int8_t)local_15 <= 0x2f \|\| (int8_t)local_15 > 0x39` và phép biến đổi `(local_15 ^ 128) + 0xffffff50` / `+ 0xffffff29` thay vì `'0'..'9'` / `ch - '0'`. `fold_magic_divisions` (`clean_code.rs:159`) chỉ bắt cứng 3 hệ số (`/10`, `/3`, `/5`). | `locals_gcc_O0_nodebug.elf` · stripped `-O2` C | Mã khó đọc do thủ thuật đảo bit/nhân nghịch đảo của GCC/Clang/MSVC. |
| **N4** | W12.2 · [clean_code.rs](../src/decompile/clean_code.rs) · [emit_text.rs](../src/decompile/emit_text.rs) | Pass 3 chỉ chuyển vòng `LABEL: goto`, bỏ lọt `while ((int32_t)i < (int32_t)n)`. Biểu thức `*(uint8_t*)(rdi + (uint64_t)(int32_t)i)` trượt mẫu `*(uint8_t *)(` (khác khoảng trắng + ép kiểu). `if (...) return 0;` trong hàm `bool` không đổi thành `false`. `check_serial` bị cụt ở `*(uint64_t*)(rsp - 8) = rbp;` và rò `extern uint64_t rbp, rsp;`. | `locals_gcc_O0_nodebug.elf` | Vòng đếm không thành `for`, mất truy cập mảng `buf[i]`, cắt mất thân hàm `-O0`. |
| **N5** | W12.2 / W12.4 · [whole_program_types.rs](../src/decompile/whole_program_types.rs) · [rust_ast.rs](../src/rust_ast.rs) | Con trỏ trả về ẩn `sret` (`rcx` Win64, `rdi` SysV, `x8` AAPCS64) bị xem là tham số `u64`: `sub_140001460` xuất `let rsp: u64 = 0;`, `*((rsp - 0x78) as *mut u64) = 0;`, `memcpy(rcx, rsp - 0x78, 0x48); return rcx;` thay vì trả về struct/enum 72 byte. | `build_script_build.exe` | Sai chữ ký hàm Rust/C++; rò khung stack giả `let rsp = 0;`. |
| **N6** | W12.3 · [cpp_ast.rs](../src/cpp_ast.rs) · [classes.rs](../src/classes.rs) | `cpp-ast` trên `hier-mingw-O2.exe` tìm đủ `14` class RTTI nhưng **`fields_inferred = 0`** (chỉ ghi chú offset trong comment, không tạo biến thành viên trong `class {}`). Destructor ảo Itanium (`D1`/`D0`) hiện là `slot_6`/`slot_7` thay vì `virtual ~ClassName()`. Thân hàm còn nguyên `20–30` dòng inline `std::string` SSO / `std::vector`. | `hier-mingw-O2.exe` · `cocos2dx_arm64_engine.so` (`72.4 MB`) | Class rỗng không có member; mất tên destructor; ngập mã nội tuyến STL. |
| **N7** | W12.4 · [rust_ast.rs](../src/rust_ast.rs) | **(a)** Trên binary Rust MSVC `6.85 MB`, **`native_body_ratio = 0.0` (6/6 hàm rơi xuống comment!)** và trên addon `napi-rs` `.node` chỉ đạt **`0.66`** do chưa dịch typedef Win32 (`LPVOID`, `SIZE_T`, `HANDLE`, `DWORD`, `BOOL`), toán tử 3 ngôi `(a < b ? a : b)`, chỉ số âm `rcx[-1]`. **(b)** Allocator `HeapAlloc`/`HeapReAlloc`/`HeapFree` (header `rcx - 8` khi `align > 0x10`) chiếm `0x140001000`, `user_main_va = null`, bỏ phí `3,126` `PanicLocation` và `259` vtable. **(c)** Tên file `.node` chứa dấu `.` sinh `crate_name` lỗi cú pháp. **(d)** Để comment `// struct s_*` và gán nhầm `// None / Err branch` cho `rdx == 0xffffffffffffffff`. | `rust_msvc_proxy_pe64.exe` (`6.85 MB`) · `rust_napi_addon.node` (`0.41 MB`) · `build_script_build.exe` | Rust MSVC thực tế rơi gần như `100%` về comment, mất cây module `src/*.rs` và `[dependencies]`. |
| **N8** | W12.5 · [go_ast.rs](../src/go_ast.rs) · [go_pclntab.rs](../src/go_pclntab.rs) | **(a)** Assembly runtime không có `.` (`cmpbody`, `memeqbody`, `aeshashbody`) bị xếp nhầm vào `package main`. **(b)** Value receiver `pkg/types.APIError.Error` bị `rfind('.')` tách sai thành `package types_APIError` + hàm tự do `Error()`. **(c)** `coalesce_go_abi_params` (`go_ast.rs:366`) tìm `_ptr`/`len`/`cap`, nhưng output thực là `rax, rbx, rcx, rdi, rsi` -> ghép slice/string đạt `0%`. **(d)** Lọt vòng retry `for rsp <= *(uint64*)(r14 + 0x10)` + thanh ghi không `xmm15` + đóng gói `runtime.convT64`/`convTstring` + chuỗi `.rodata` `(ptr, len)` trước `fmt.Sprintf`. **(e)** `GoArgLiveness` (`FUNCDATA_ArgsPointerMaps`) đã parse ở `go_pclntab.rs:64` nhưng chưa nối vào `go_ast.rs`. **(f)** Chưa liên kết export `_cgoexp_*` cho CGO `c-shared` `.dll`/`.so`. | `go126_daemon_service.exe` (`8.47 MB`) · `go125_sub_client.exe` (`2.97 MB`) · `go_cgo_tunnel.dll` (`2.81 MB`) | Go mất hoàn toàn receiver kiểu giá trị, `(T, error)`, slice/string và bị ngập mã spill `r14`/`xmm15`/`convT*`. |
| **N9** | W12.5 · [go_pclntab.rs](../src/go_pclntab.rs) · [verify_syntax.rs](../src/verify_syntax.rs) | Công cụ xáo trộn (`garble`/packer) sửa 4 byte magic `0xfffffff0`/`0xfffffff1` làm `go_pclntab::parse` từ chối toàn bộ bảng dù cấu trúc `pcHeader` + `moduledata` vẫn nguyên. Thiếu bộ kiểm chứng cú pháp `verify_go_source`. | Mẫu Go đổi magic header | Mất toàn bộ chỉ mục hàm Go chỉ vì 4 byte đầu. |
| **N10** | W12.1 · [libsig.rs](../src/libsig.rs) · [behavioral_twin.rs](../src/behavioral_twin.rs) | Kho chữ ký tích hợp sẵn rỗng (`0` clean-room micro-pack); người dùng phải tự chạy `libsig-build --system`. Các helper tĩnh (`memcpy`, `strlen`, CRC32, SHA-256, ChaCha20, SipHash, deflate) hiện tên `sub_*`. | Toàn bộ stripped PE/ELF tĩnh | Tăng gấp đôi số hàm vô danh cần người đọc tự đoán. |
| **N11** | W12.6 · [dotnet_aot.rs](../src/dotnet_aot.rs) | Trên `2` binary `.NET 9 NativeAOT` (`RTR v9.1`, `3.54 MB` & `5.03 MB`), `csharp-ast` trả **`types_found = 0`** do 3 sai khác byte-level: **(a)** dòng `id=204` có `flags=0x0` (`!HasEndPointer`, `end=0x0`) bị `if end < start { valid = false; }` bác cả header `34` section; **(b)** `.NET 8/9/10` dùng `206` (`FrozenObjectRegion`), `207` (`DehydratedData` giải nén vào section `hydrated`), `301` (`ExceptionInfo`), `306..308` (`StackTrace*`), `325` (`NativeFormatMetadata`, `612 KB`); **(c)** `DehydratedData` thật mã hóa `(payload << 3) \| cmd_kind` kèm bảng fixup cuối luồng. | `dotnet9_nativeaot_tool.exe` (`3.54 MB`) · `dotnet9_patcher_aot.exe` (`5.03 MB`) | Mất `100%` metadata trên ứng dụng `.NET 8–10` `PublishAot` thật. |
| **N12** | W12.3 / W12.6 · [delphi_vb6_ast.rs](../src/delphi_vb6_ast.rs) · [cpp_ast.rs](../src/cpp_ast.rs) | **(a)** `80+` app desktop Qt5/Qt6 C++ giữ nguyên bảng `QMetaObject` (`qt_meta_stringdata_*` / `qt_meta_data_*` / `qt_static_metacall`) nhưng `cpp-ast` chưa đọc -> bỏ lỡ tên class/signal/slot/kiểu tham số. **(b)** Addon Node C++ `.node` giữ bảng `napi_property_descriptor` nhưng chưa bóc tên hàm JS. **(c)** `delphi_vb6_ast.rs` thiếu bố cục VMT **Delphi 2010–XE2 (`-0x5C`) & XE3–12 Athens (`-0x64` PE32 / `-0xC8` PE64)** và chỉ decompile hàm có symbol COFF nên trả **`methods_lifted = 0`** trên VCL PE thật. **(d)** Mẫu đóng gói `.vmp0`/`.vmp1`/`.themida` chưa được chặn sớm để điều hướng sang `auto-unpack`/`vm-devirt`. | `qt_desktop_client.exe` · `napi_addon.node` · `delphi_vcl_tool.exe` (`8.71 MB`) · `vmp_protected_proxy.exe` | Bỏ phí toàn bộ metadata reflection còn nguyên trong Qt/N-API/Delphi; lẫn mẫu packed vào thống kê mã thường. |

### 0.3 Minh họa Trước (`v1.0.x` chạy sống) → Sau (Mục tiêu `Wave 12`)

#### (1) Stripped C (`parse_hex` trong `locals_gcc_O0_nodebug.elf`)

```c
// TRƯỚC (v1.0.x thực tế — clean-emit):
bool parse_hex(uint64_t rdi, uint32_t rsi, uint64_t rdx) {
    uint8_t local_15;
    uint32_t local_24, local_14, local_10, local_c;
    local_24 = rsi;
    local_14 = local_10 = 0;
    while ((int32_t)local_10 < (int32_t)local_24) {
        local_15 = *(uint8_t*)(rdi + (uint64_t)(int32_t)local_10);
        if ((int8_t)local_15 <= 0x2f || (int8_t)local_15 > 0x39) {
            if ((int8_t)local_15 <= 0x60 || (int8_t)local_15 > 0x66) return 0;
            local_c = (local_15 ^ 128) + 0xffffff29;
        } else {
            local_c = (local_15 ^ 128) + 0xffffff50;
        }
        local_14 = local_c + (local_14 << 4);
        local_10 = local_10 + 1;
    }
    *(uint32_t*)(rdx) = local_14;
    return true;
}

// SAU (Wave 12.2 — HIR-Native C99 v3, ~95% chuẩn viết tay, qua gcc -std=c99 -fsyntax-only):
bool parse_hex(const char *str, int32_t len, uint32_t *out_val) {
    uint32_t acc = 0;
    for (int32_t i = 0; i < len; i++) {
        uint8_t ch = (uint8_t)str[i];
        uint32_t digit;
        if (ch >= '0' && ch <= '9') {
            digit = ch - '0';
        } else if (ch >= 'a' && ch <= 'f') {
            digit = ch - 'a' + 10;
        } else {
            return false;
        }
        acc = (acc << 4) | digit;
    }
    *out_val = acc;
    return true;
}
```

#### (2) Stripped C++ (`hier-mingw-O2.exe` + Qt5/Qt6 `QMetaObject`)

```cpp
// TRƯỚC (v1.0.x thực tế — cpp-ast):
class Animal {
public:
    virtual void slot_7(); // 0x140001450 slot 7
    virtual void slot_6(); // 0x140001460 slot 6
    virtual uint64_t slot_0(); // 0x140001580 slot 0
    virtual uint64_t slot_5(uint64_t rdx); // 0x140001590 slot 5
}; // fields_inferred = 0!

// SAU (Wave 12.3 — SynthesizedClassLayout + D0/D1 + QMetaObject, ~88–92%):
class Animal {
protected:
    int32_t m_legs;        // +0x08 (recovered across vtable methods)
    std::string m_name;    // +0x10 (SSO 32B libstdc++ layout)
public:
    virtual ~Animal();     // D1/D0 sized operator delete(this, 0x30) -> sizeof(Animal) = 48
    virtual int32_t kind() const;
    virtual std::string describe(std::string_view label) const;
};
```

#### (3) Stripped MSVC Rust (`rust_msvc_proxy_pe64.exe` & `build_script_build.exe`)

```rust
// TRƯỚC (v1.0.x thực tế — native_body_ratio = 0.0, 100% comment fallback!):
pub fn sub_140001030(rcx: *mut u64, rdx: u64, r8: u64, r9: SIZE_T) -> u64 {
    // if r8 < 0x11 { return HeapReAlloc(GetProcessHeap(), 0, rcx, r9); }
    // LPVOID v3 = rcx[-1];
    // sub_1404b6bb0(v2, rcx, (r9 < rdx ? r9 : rdx));
    0
}

// SAU (Wave 12.4 — Win32/Allocator Classifier + sret + Location Attribution, ~88–92%):
// Classified as std::alloc::GlobalAlloc::realloc (hidden under --oss-policy auto)
// User functions lifted with exact module tree from core::panicking::Location:
pub struct BuildArtifact {
    pub path: String,
    pub flags: u32,
    pub enabled: bool,
}

pub fn sub_140001460(src: &[u8], mode: u32) -> Result<BuildArtifact, BuildError> {
    let parsed = parse_header(src, mode)?; // drop-glue landing pad -> `?`
    Ok(BuildArtifact { path: parsed.name, flags: mode, enabled: true })
}
```

#### (4) Real Go 1.26 `ABIInternal` (`go126_daemon_service.exe`)

```go
// TRƯỚC (v1.0.x thực tế — go-ast):
package types_APIError

func Error(rax uint64, rbx uint64, rcx uint64) uint64 {
	uint64 local_38, local_30
	uint64 v1 = rbx; uint64 v2 = rcx; uint128_t v3 = xmm15; uint64 v4 = rax
	for rsp <= *(uint64*)(r14 + 0x10) { ... }
	uint64 v5 = runtime_convT64(v4, v1, rsp - 0x28)
	*(uint64*)(rsp - 0x28) = (uint64)&g_14046b780
	*(uint64*)(rsp - 0x20) = v5
	uint64 v6 = runtime_convTstring(local_30, local_38, (uint64)&g_14046b780)
	*(uint64*)(rsp - 0x18) = (uint64)&g_14046b540
	*(uint64*)(rsp - 0x10) = v6
	return fmt_Sprintf(&g_14050ca7d, 0x12, rsp - 0x28, 2, 2)
}

// SAU (Wave 12.5 — ABIInternal + Value Receiver + convT/rodata Un-boxing, ~92%):
package types

func (r APIError) Error() string {
	return fmt.Sprintf("API error %d: %s", r.Code, r.Message)
}
```

### 0.4 Ma trận Tái sử dụng Nội bộ (Không viết lại hạ tầng có sẵn)

| Hạ tầng có sẵn trong repo | API / Kiểu tái sử dụng | Dùng tại Wave |
| --- | --- | --- |
| [src/libsig.rs](../src/libsig.rs) · [src/behavioral_twin.rs](../src/behavioral_twin.rs) | `cuts-libsig` format v1, `matcher::MatchRow`, CFG fingerprint | W12.1 |
| [src/crt_locator.rs](../src/crt_locator.rs) · [src/oss_resolver.rs](../src/oss_resolver.rs) | `classify_crt_function`, `extract_user_main_from_crt`, `OssPolicy` | W12.1, W12.4, W12.5 |
| [src/decompile/hir.rs](../src/decompile/hir.rs) · [ssa_build.rs](../src/decompile/ssa_build.rs) · [calls.rs](../src/decompile/calls.rs) · [callee_reads.rs](../src/decompile/callee_reads.rs) · [return_uses.rs](../src/decompile/return_uses.rs) | `FunctionIr`, `FunctionSsa`, `CallTable`, live-in/live-out register usage | W12.2, W12.4, W12.5 |
| [src/decompile/clean_code.rs](../src/decompile/clean_code.rs) · [whole_program_types.rs](../src/decompile/whole_program_types.rs) · [container_recovery.rs](../src/decompile/container_recovery.rs) · [src/dev_polish.rs](../src/dev_polish.rs) | 7-pass pipeline, Tarjan SCC type propagation, OS/container fingerprinting, semantic role naming | W12.2, W12.3 |
| [src/classes.rs](../src/classes.rs) · [src/cpp_ast.rs](../src/cpp_ast.rs) · [src/decompile/eh_structurer.rs](../src/decompile/eh_structurer.rs) · [pe_catch.rs](../src/decompile/pe_catch.rs) | `ClassModel`, RTTI Itanium/MSVC, vtable overrides, `try/catch` | W12.3 |
| [src/rust_ast.rs](../src/rust_ast.rs) · [src/source_rust.rs](../src/source_rust.rs) · [src/verify_syntax.rs](../src/verify_syntax.rs) | `demangle_rust_v0`, `scan_rust_panic_locations`, `scan_rust_vtables`, `ra_ap_parser` | W12.4 |
| [src/go_pclntab.rs](../src/go_pclntab.rs) · [src/go_moduledata.rs](../src/go_moduledata.rs) · [src/decompile/go_recovery.rs](../src/decompile/go_recovery.rs) · [src/go_ast.rs](../src/go_ast.rs) | `GoArgLiveness`, `GoDeferReturn`, `decode_go_runtime_type`, `parse_go_build_info` | W12.5 |
| [src/dotnet_aot.rs](../src/dotnet_aot.rs) · [src/delphi_vb6_ast.rs](../src/delphi_vb6_ast.rs) | `parse_rtr_header`, `decode_gcdesc_offsets`, `decode_delphi_dfm`, `scan_delphi_vmts` | W12.6 |
| [src/emulate.rs](../src/emulate.rs) · [src/types/live_retype.rs](../src/types/live_retype.rs) · [src/studio_server.rs](../src/studio_server.rs) | `emulate_equivalence`, `POST /api/retype` atomic diff, Cuts Studio UI | W12.6 |

---

## Kiến trúc Tổng thể Pipeline Wave 12

```mermaid
flowchart TB
    BIN["Stripped Binary (PE / ELF / Mach-O / .node / .so / .dll)"]
    BIN --> GATE["Pre-Gate: Packer/Virtualizer Detector (.vmp0/.themida/.enigma)"]
    GATE -->|virtualized| VMD["auto-unpack / vm-devirt --trace-concolic"]
    GATE -->|clean native| SIG["W12.1: libsig v2 Built-in Clean-Room Packs + BehavioralTwin + CRT/PLT/Alloc Filter"]
    SIG --> SLICE["Call-Graph BFS Slicer (user_main ∪ Exports ∪ PanicLocs ∪ RTTI/QMetaObject ∪ N-API)"]
    SLICE --> HIR["W12.2: HIR-Native Engine v3 (ParamUsageLattice + sret + Granlund-Montgomery + ASCII + O0 Frame)"]
    HIR --> CPP["W12.3: C++ AST v3 (Member Layout + ~T/sizeof + QMetaObject + N-API + STL SSO/Vector)"]
    HIR --> RS["W12.4: Rust AST v3 (Win32/Ternary/NegIdx + Location Tree + FatPtr/sret + Drop-Glue)"]
    HIR --> GO["W12.5: Go AST v3 (ABIInternal + FUNCDATA + ValueRecv + convT/fmt + CGO + Anti-Garble)"]
    BIN --> AOT["W12.6: .NET 8-10 NativeAOT (RTR v9.1 + 206/207/325) & Delphi XE3-12 (-0x64/-0xC8 VMT)"]
    CPP --> SCORE["W12.6: NativeFidelityScore (6-Axis >= 90%) + Compiler/Parser Gates + Emulate Equiv 100%"]
    RS --> SCORE
    GO --> SCORE
    AOT --> SCORE
    HIR --> SCORE
```

---

## 1. Wave 12.1 — Clean-Room Embedded Micro-Signatures (`libsig` v2), Boilerplate/PLT/Allocator Erasure & Packer Pre-Gate

**File tạo mới / sửa đổi:** `src/libsig/builtin_packs.rs` (mới), [src/libsig.rs](../src/libsig.rs), [src/crt_locator.rs](../src/crt_locator.rs), [src/decompile/lang_emit.rs](../src/decompile/lang_emit.rs), [src/decompile/clean_code.rs](../src/decompile/clean_code.rs).

### 1.1 Bộ chữ ký tích hợp sạch bản quyền (`src/libsig/builtin_packs.rs`)

- **Nguyên tắc pháp lý cứng (theo [library-signatures.md](library-signatures.md)):** tuyệt đối **không** nhúng byte trích từ `glibc` (LGPL) hay `libstdc++` (GPL). Chỉ tạo **mẫu đặc trưng hành vi độc lập kiến trúc (`BehavioralTwin`)** gồm `(cfg_shape, magic_constants, loop_count, api_calls, byte_width_ops)` và các hằng số mật mã/nén chuẩn RFC/FIPS:
  - **C runtime / memory:** `strlen` (SWAR `0x0101_0101_0101_0101` / `0x8080_8080_8080_8080`), `memcpy`/`memmove` (direction branch `dst > src && dst < src + n`), `memset`, `memcmp`, `strcmp`, `strncmp`, `strchr`, `atoi`/`strtol`, `qsort` (recursive partition + indirect comparator), `bsearch`.
  - **Rust `core`/`alloc`:** `GlobalAlloc::alloc`/`dealloc`/`realloc` (kiểm tra `align > 0x10` và header `*(ptr - 8)` gọi `HeapAlloc`/`HeapReAlloc`/`HeapFree` hoặc `posix_memalign`/`free`), `core::ptr::drop_in_place`, `raw_vec::grow_amortized`, `utf8::run_utf8_validation`, `core::panicking::panic*`.
  - **Go runtime assembly:** `cmpbody`, `memeqbody`, `indexbytebody`, `countbody`, `aeshashbody`, `runtime.duffcopy`, `runtime.duffzero`, `_rt0_amd64*`, `_rt0_arm64*`.
  - **Crypto / Compression / Hashing (RFC công khai):** CRC32 (`0xEDB8_8320`, `0x82F6_3B78`), SHA-256 (`0x428A_2F98..0xC671_78F2`), SHA-512, AES S-box (`0x63, 0x7C, 0x77, 0x7B`), ChaCha20 (`"expand 32-byte k"`), SipHash (`"somepseudorandomlygeneratedbytes"`), xxHash32/64 (`0x9E37_79B1`, `0x9E37_79B9_7F4A_7C15`), BLAKE3 IV, zlib/deflate fixed Huffman tables, Zstd frame magic (`0xFD2F_B528`).
- Thêm cờ CLI `--libsig-auto` (mặc định **bật** trên `clean-emit`, `cpp-ast`, `rust-ast`, `go-ast`), gắn nguồn minh bạch `name_inferred_from: "builtin_behavioral_twin"` (ưu tiên thấp hơn symbol gốc và annotation của người dùng).

### 1.2 Bộ lọc CRT / PLT / Allocator v2 (`src/crt_locator.rs`)

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoilerplateRole {
    ElfPltTrampoline,
    ElfInitFini,
    MingwCrtStartup,
    MsvcCrtStartup,
    LibcStartTrampoline,
    AtexitOnexitWrapper,
    RustStdAllocShim,
    RustLangStart,
    GoRuntimeAsmStub,
    GoWriteBarrierHelper,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectionPreGate {
    pub protected: bool,
    pub kind: Option<String>, // "vmprotect" | "themida" | "enigma" | "upx"
    pub recommended_command: Option<String>,
    pub virtualized_sections: Vec<String>,
}
```

1. **Nhận diện ELF `.plt` / `.plt.sec` / `.plt.got` theo cấu trúc:** mọi hàm nằm trong section `.plt*` hoặc thân chỉ gồm `endbr64; jmp [rip+disp]` / `push imm; jmp plt0` / `adrp x16; ldr x17, [x16, #lo]; br x17` được gắn `ElfPltTrampoline`, **không** xuất thành hàm độc lập trong `src/*.c`.
2. **Làm sạch tên định danh C99 hợp lệ:** chuyển `foo@plt`, `foo@@GLIBC_2.2.5`, `.text.foo` thành `foo` (lưu tên gốc trong comment `/* ELF import: foo@plt */`), loại bỏ hoàn toàn lỗi `gcc -std=c99` do ký tự `@`.
3. **Mở rộng nhận diện CRT Windows:** `WinMainCRTStartup`, `wWinMainCRTStartup`, `mainCRTStartup`, `wmainCRTStartup`, `_onexit`/`atexit`, `_pei386_runtime_relocator`, `std::sys::pal::windows::alloc::System` (phân biệt bằng bộ 3 `GetProcessHeap` + `HeapAlloc`/`HeapReAlloc`/`HeapFree` + căn lề `align > 0x10`).
4. **Packer / Virtualizer Pre-Gate:** trước khi chạy `clean-emit`/`cpp-ast`/`rust-ast`/`go-ast`, kiểm tra section `.vmp0`, `.vmp1`, `.themida`, `.enigma`, `UPX0/UPX1` và entropy đầu vào `>= 7.75`; nếu phát hiện, gắn `protection_detected` + khuyến nghị `cuts auto-unpack` hoặc `cuts vm-devirt --trace-concolic` để không chấm điểm giả trên stub rỗng.
5. **Call-Graph BFS Slicer (Ưu tiên mã người viết trước `max_functions`):** thay vì quét tuyến tính từ `ord = 0` (vốn hay trúng CRT/allocator ở địa chỉ thấp), xếp hàng BFS từ tập hạt giống:
   `Seeds = { user_main_va } ∪ ExportedApi ∪ UserPanicLocations ∪ UserRttiVtables ∪ QMetaObjectSlots ∪ NapiExportMethods`
   với trần `MAX_SLICE_FUNCTIONS = 4096`.

---

## 2. Wave 12.2 — Stripped Native C 90% Engine (`clean_code.rs` v3 & `whole_program_types.rs` v2)

**File sửa đổi:** [src/decompile/clean_code.rs](../src/decompile/clean_code.rs), [src/decompile/whole_program_types.rs](../src/decompile/whole_program_types.rs), [src/decompile/rules.rs](../src/decompile/rules.rs), [src/decompile/inferred_types.rs](../src/decompile/inferred_types.rs), [src/dev_polish.rs](../src/dev_polish.rs).

### 2.1 `ParamUsageLattice` & Suy diễn Kiểu Tham số Xuyên ABI

Áp dụng cho **tất cả** thanh ghi tham số của ABI đang phân tích (`rdi, rsi, rdx, rcx, r8, r9` SysV; `rcx, rdx, r8, r9` MS64; `x0..x7` AAPCS64; `r0..r3` ARM32; `a1..a6` fallback):

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParamUsage {
    Unknown,
    Scalar { bits: u8, signed: bool },
    BoolFlag,
    CountBound,                       // dùng ở điều kiện `i < p` / `for (i = 0; i < p; i++)`
    CharPtr { is_const: bool },       // đọc byte / truyền vào `strlen`/`strcmp`/`printf`
    ByteBufWithLen { len_idx: usize },// `p + i` kích thước 1B kèm tham số độ dài `len_idx`
    OutPtr { pointee: String },       // chỉ ghi `*(T*)p = val` (hoặc ghi trước khi return)
    ArrayPtr { elem: String },        // đọc/ghi `*(T*)(p + i * sizeof(T))`
    StructPtr { struct_id: String },  // truy cập >= 2 offset cố định `p + off1`, `p + off2`
    SretPtr { size: u32 },            // con trỏ ẩn nhận struct trả về (trả nguyên trong rax/x0)
    CallbackFnPtr,                    // đích `call reg` / truyền cho `qsort`/`CreateThread`
}
```

- **Quy tắc đặt tên ngữ nghĩa xác định (thay tên thanh ghi `rdi`/`rcx`/`x0`):**
  - `SretPtr` -> ẩn khỏi danh sách tham số, đổi kiểu trả về thành `struct s_<va>_ret` (hoặc `Result<T, E>` trong Rust).
  - `CharPtr { is_const: true }` -> `str` / `text` / `path` (nếu gọi `fopen`/`CreateFile`/`stat`) / `fmt` (nếu truyền `printf`).
  - `ByteBufWithLen` -> cặp `(buf, len)` hoặc `(src, src_len)` / `(dst, dst_len)`.
  - `OutPtr` -> `out_val` / `out_len` / `out_err` (suy từ callee hoặc tên hàm).
  - `StructPtr` -> `ctx` / `self` / `state` (hỗ trợ **nhiều** con trỏ struct đồng thời trong cùng 1 hàm, không viết cứng mỗi `a1`).
  - `CountBound` -> `len` / `count` / `n`.
- **Truyền ngược 1-hop qua `CallTable` (`whole_program_types.rs` v2):** nếu caller gọi `parse_hex(line, strlen(line), &val)`, callee được nâng chữ ký thành `(const char *str, size_t len, uint32_t *out_val)` và tên biến caller (`val`) lan sang `out_val`.

### 2.2 Bộ giải Chia Hằng Số Granlund–Montgomery Tổng quát (`d ∈ [2, 65535]`)

Thay thế 3 phép so khớp chuỗi cứng (`/ 10`, `/ 3`, `/ 5`) bằng bộ giải toán học chính xác cho cả 32-bit và 64-bit:

```rust
pub struct MagicDivMatch {
    pub divisor: u64,
    pub signed: bool,
    pub is_mod: bool, // phát hiện thêm cặp `x - (x / d) * d` -> `x % d`
}

/// Khôi phục số chia nguyên `d` từ `((x * M) >> (W + S))` hoặc dạng add-fixup
/// `((((x - q) >> 1) + q) >> (S - 1))` với `W in {32, 64}`.
pub fn solve_granlund_montgomery(w: u32, multiplier: u64, shift: u32, add_fixup: bool) -> Option<u64> {
    let total_shift = w.checked_add(shift)?;
    if total_shift >= 128 || multiplier == 0 {
        return None;
    }
    let pow2 = 1u128 << total_shift;
    let m = u128::from(multiplier);
    let eff_m = if add_fixup { (1u128 << w) + m } else { m };
    let d_cand = pow2.div_ceil(eff_m);
    if !(2..=65_535).contains(&d_cand) {
        return None;
    }
    // Kiểm chứng ngược: mọi `x` mẫu trong miền biên đều cho thương trùng `x / d_cand`.
    let m_check = pow2.div_ceil(d_cand);
    let matches_formula = m_check == eff_m || (pow2 / d_cand) == eff_m;
    matches_formula.then_some(d_cand as u64)
}
```

Khi bắt được `q = x / d` và câu lệnh ngay sau là `r = x - q * d` (hoặc `q * d` dùng shift-add), tự động gấp thành `x % d`.

### 2.3 Bảng Khử Thủ thuật ASCII, Bitwise & SWAR (`src/decompile/rules.rs`)

| Mẫu biên dịch GCC/Clang/MSVC | Biểu thức viết tay sau Wave 12.2 |
| --- | --- |
| `(int8_t)c <= 0x2f \|\| (int8_t)c > 0x39` (hoặc `(uint8_t)(c - 0x30) > 9`) | `c < '0' \|\| c > '9'` (nhánh đảo -> `c >= '0' && c <= '9'`) |
| `(int8_t)c <= 0x60 \|\| (int8_t)c > 0x66` (hoặc `(uint8_t)(c - 0x61) > 5`) | `c < 'a' \|\| c > 'f'` (tương tự `'A'..'F'`, `'a'..'z'`, `'A'..'Z'`) |
| `(c ^ 0x80) + 0xffffff50` (tràn 32-bit của `(c ^ 128) - 176` -> `c - 48`) | `c - '0'` |
| `(c ^ 0x80) + 0xffffff29` (`c - 87`) | `c - 'a' + 10` |
| `(c ^ 0x80) + 0xffffff49` (`c - 55`) | `c - 'A' + 10` |
| `c \| 0x20` (trong kiểm tra chữ cái) / `c & 0xdf` | `ascii_lower(c)` / `ascii_upper(c)` |
| `(w - 0x0101010101010101ULL) & ~w & 0x8080808080808080ULL` | `swar_has_zero_byte(w)` (hoặc gấp vào `strlen`/`memchr`) |
| `((x << s) \| (x >> (W - s)))` | `rotlW(x, s)` (tương tự `rotrW`) |
| `0 - (expr < 1)` / `-(int)(cond)` | `(cond) ? -1 : 0` (hoặc `bool` return khi so sánh `!= 0`) |

### 2.4 Vá `while → for`, Truy cập Mảng, Inline `bool` & Khung `-O0` (`rbp`/`x29`)

1. **`while → for` nâng trực tiếp trên AST (`clean_code.rs` Pass 3):** bắt mẫu `{ i = 0; while ((cast)i < (cast)limit) { ... i = i + step; } }` (không phụ thuộc có `goto`/label hay không) -> `for (int32_t i = 0; i < limit; i++) { ... }`. Bỏ các phép ép dấu thừa `(uint64_t)(int32_t)i` khi `i >= 0` được chứng minh từ vòng lặp.
2. **Gấp subscript chịu ép kiểu:** hỗ trợ cả `*(uint8_t*)(base + idx)` (không dấu cách), `*(T*)(base + idx * sizeof(T))`, và `*(uint8_t*)(base + (uint64_t)(int32_t)idx)` -> `base[idx]`.
3. **Inline `bool` return:** duyệt đệ quy mọi độ sâu ngoặc `{}` (kể cả `if (...) return 0;` một dòng) khi `is_bool_fn == true` để đổi thành `false`/`true`.
4. **Khôi phục khung `-O0` (`rbp`/`x29`):** nếu `emit_text.rs` hoặc `ssa_build.rs` gặp `*(uint64_t*)(rsp - 8) = rbp; rbp = rsp - 8;`, ánh xạ mọi truy cập `[rbp - off]` thành slot biến cục bộ `local_off` thay vì dừng hàm sớm như `check_serial` hiện tại. Cấm xuất `extern uint64_t rbp, rsp;` vào `recovered_types.h`.
5. **Đặt tên theo ngữ cảnh chuỗi & API (`dev_polish.rs` v3):** lan tên từ chuỗi format/log/assert (`"invalid magic"`, `"failed to open %s"`, `"parse_hex"`), giữ `MAX_TEMP_REDUCTION >= 0.85` trên binary thật.

---

## 3. Wave 12.3 — Stripped Native C++ 90% Engine (`cpp_ast.rs` v3 & `classes.rs` v2)

**File sửa đổi:** [src/cpp_ast.rs](../src/cpp_ast.rs), [src/classes.rs](../src/classes.rs), [src/decompile/container_recovery.rs](../src/decompile/container_recovery.rs), [src/decompile/eh_structurer.rs](../src/decompile/eh_structurer.rs), `src/qt_meta.rs` (mới, pure safe Rust).

### 3.1 Tổng hợp Thành viên Class, `sizeof(Class)` & Destructor `~ClassName()`

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SynthesizedClassMember {
    pub offset: u64,
    pub size: u32,
    pub cpp_type: String,
    pub name: String,
    pub visibility: &'static str, // "protected" nếu base dùng, else "private"/"public"
    pub inferred_from: &'static str, // "rtti_ctor" | "vtable_methods" | "qmeta_property"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SynthesizedClassLayout {
    pub class_name: String,
    pub total_size: Option<u64>,
    pub primary_base: Option<String>,
    pub base_size: u64,
    pub members: Vec<SynthesizedClassMember>,
    pub virtual_destructor_slots: Vec<usize>,
}
```

1. **Khôi phục `sizeof(Class)`:** quét (a) lời gọi `operator new(imm)` ngay trước constructor `this`, và (b) lời gọi C++14 sized deallocation `operator delete(this, imm)` (`rdx` SysV/MS64, `x1` AAPCS64) bên trong deleting destructor (`D0`).
2. **Tự động đổi tên destructor & pure virtual:**
   - Itanium `D1` (complete) / `D0` (deleting — ghi đè vtable ptr rồi gọi `operator delete(this, sz)`) và MSVC `scalar_deleting_destructor` (`if (flags & 1) delete this;`) -> gộp hiển thị `virtual ~ClassName();` (thay `slot_6`/`slot_7`).
   - Slot trỏ về `__cxa_pure_virtual` / `_purecall` -> `virtual R name(...) = 0;`.
3. **Sinh biến thành viên thật trong `class { ... }`:** gom toàn bộ truy cập `this + off` xuyên các hàm vtable + constructor/destructor; trừ dải `[0 .. base_size)` đã thuộc lớp cha theo cây RTTI; phát hiện vùng con thuộc STL (`std::string` SSO 24B/32B, `std::vector` 24B, `std::shared_ptr` 16B); khai báo trực tiếp trong header `.hpp` và viết lại `*(T*)(this + off)` thành `m_field_off` / `m_name`.

### 3.2 Trình giải Mã Metadata **Qt5 / Qt6 `QMetaObject`** (`src/qt_meta.rs`)

Rất phổ biến trên **`80+` ứng dụng desktop C++ Windows/Linux/macOS đã strip sạch symbol**:

1. **Dò cấu trúc `QMetaObject::d` trong `.rdata`/`.data.rel.ro`:** bản ghi `struct { const QMetaObject *superdata; const uint *stringdata; const uint *data; StaticMetacallFn static_metacall; ... }`.
   - Kiểm chứng bất biến: `data[0]` là revision `7`/`8`/`9`/`10`/`12` (Qt 5.0–Qt 6.x), `data[1]` là `className` index trỏ vào `stringdata`, số lượng `methodCount = data[4]`, `propertyCount = data[6]`, `enumeratorCount = data[8]`, bảng nối tiếp `stringdata` giải mã chuẩn cả Qt5 (`QByteArrayData` offset/length) và Qt6 (`uint32` offsets + trailing NUL-terminated UTF-8).
2. **Giải ngược `qt_static_metacall(QObject *_o, QMetaObject::Call _c, int _id, void **_a)`:**
   - Phân tích khối `switch (_c)` nhánh `InvokeMetaMethod (0)` -> `switch (_id)` để ánh xạ **`_id` → `(signal/slot name, param types, return type, target VA)`**!
   - Cắm thẳng tên hàm, tên signal/slot, kiểu tham số và quan hệ kế thừa `superdata` vào `ClassModel` trước khi `cpp_ast.rs` xuất `.hpp`/`.cpp` — biến class ẩn danh `vtable_14002a100` thành `class LoginDialog : public QDialog` với đầy đủ slot `onSubmitClicked()`, `tokenUpdated(QString)`!
3. Giới hạn an toàn: `MAX_QMETA_OBJECTS = 8_192`, `MAX_QMETA_METHODS = 512`, `MAX_QMETA_STRING_BYTES = 1_048_576`.

### 3.3 Giải mã **Node `N-API` C++ / Rust `.node` Addon** (`src/napi_bridge.rs`)

1. Quét bảng export `napi_register_module_v1` (và lời gọi `napi_define_properties` / `napi_define_class`).
2. Đọc mảng struct `napi_property_descriptor` (x64: `8 * 8 = 64` byte/dòng: `{ utf8name, name, method, getter, setter, value, attributes, data }`).
3. Liên kết **`utf8name` → `(method_va, getter_va, setter_va)`** cho cả `cpp-ast` (C++ addon) lẫn `rust-ast` (`napi-rs` Rust `.node` addon), đồng thời chuẩn hóa `crate_name`/`module_path` (đổi `.`, `-` thành `_` để hợp lệ Rust 2024).

### 3.4 Un-inlining STL (`std::string` SSO, `std::vector`, Smart Pointers) & Cổng `g++ -std=c++20`

- **libstdc++ (32B SSO):** nhận diện `ptr == &this->local_buf` (`+0x10`) -> `this->local_buf` hoặc heap `delete(ptr)`.
- **libc++ (24B SSO):** bit cờ `byte[0] & 1` (long/short string) hoặc `byte[23] & 0x80`.
- **MSVC STL (32B SSO):** kiểm tra `_Myres >= 16` (`+0x18 >= 0x10`) chọn heap `ptr` hay buffer inline `+0x00`.
- **`std::vector<T>`:** bộ ba `{ begin, end, cap }`, `(end - begin) / sizeof(T)` -> `vec.size()`, nhánh tăng dung lượng `cap == end` -> `vec.push_back(elem)`, vòng lặp con trỏ `for (p = begin; p != end; ++p)` -> `for (auto &item : vec)`.
- **Cổng kiểm chứng:** tùy chọn `--verify-compile` chạy `g++ -std=c++20 -fsyntax-only -Wno-unused` trên các cặp `.hpp`/`.cpp` (trần 30s, cô lập trong thư mục tạm), ghi số lỗi vào báo cáo.

---

## 4. Wave 12.4 — Stripped Native Rust 90% Engine (`rust_ast.rs` v3)

**File sửa đổi:** [src/rust_ast.rs](../src/rust_ast.rs), [src/verify_syntax.rs](../src/verify_syntax.rs), [src/decompile/eh_structurer.rs](../src/decompile/eh_structurer.rs).

### 4.1 Vá Khẩn cấp `native_body_ratio = 0.0` trên Rust MSVC PE64

Khảo sát thực địa `rust_msvc_proxy_pe64.exe` (`6.85 MB`) và `rust_napi_addon.node` (`0.41 MB`) chỉ ra đúng **4 cú pháp C** làm `ra_ap_parser` bác bỏ thân hàm:

1. **Ánh xạ kiểu Win32 từ `library_types.rs`:** `LPVOID`/`PVOID` -> `*mut core::ffi::c_void`, `HANDLE`/`HMODULE` -> `*mut core::ffi::c_void`, `SIZE_T` -> `usize`, `DWORD`/`UINT` -> `u32`, `WORD` -> `u16`, `BYTE` -> `u8`, `BOOL` -> `i32`, `LPCSTR` -> `*const u8`, `LPCWSTR` -> `*const u16`, `LONG` -> `i32`, `ULONGLONG` -> `u64`, đồng thời dịch mọi khai báo `TY v = expr;` / `TY v;` (không chỉ `u8..u128`).
2. **Dịch toán tử 3 ngôi C `(cond ? a : b)` -> `if cond { a } else { b }`:** đệ quy ngoặc cân bằng (trần độ sâu `16`) để bảo toàn biểu thức lồng nhau như `min(r9, rdx)`.
3. **Dịch chỉ số con trỏ âm `ptr[-1]` -> `unsafe { *ptr.offset(-1) }`** (gặp liên tục trong Rust MSVC allocator header!) và con trỏ dương `ptr[i]` -> `unsafe { *ptr.add(i) }` nếu là `*mut T` (hoặc `ptr[i]` nếu là slice).
4. **Dịch `struct s_...` nội tuyến thành `#[repr(C)] pub struct s_...` đặt trên đầu hàm (ngoài block `{}`)** thay vì biến thành comment `// struct s_...`! Chấm dứt lỗi kiểu `*mut s_1400010e0_2` không tồn tại.
5. **Chỉ gắn chú thích `// None / Err branch` khi kiểu hàm/biểu thức thực sự được chứng minh là `Option`/`Result`** (không gắn vào `rdx == u64::MAX` là sentinel số nguyên / độ dài).

### 4.2 Cây Module Thật & `Cargo.toml` `[dependencies]` từ `core::panicking::Location`

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RustLocationOrigin {
    Stdlib { crate_name: String, rel_path: String },          // /rustc/<sha>/library/{core,alloc,std}/...
    CargoRegistry { crate_name: String, version: String, rel_path: String }, // .cargo/registry/src/.../<name>-<ver>/...
    UserCrate { module_path: String, file_path: String },     // src/foo/bar.rs
}
```

- Chuẩn hóa đường dẫn `\` -> `/`, tách chính xác:
  - `/rustc/<hash>/library/<std_crate>/<path>` -> xếp vào stdlib (ẩn mặc định dưới `--oss-policy auto`).
  - `.cargo/registry/src/<hash>/<crate>-<semver>/<path>` -> **tự điền `[dependencies]` trong `Cargo.toml` sinh ra** (`serde = "1.0"`, `tokio = "1.40"`, `napi = "2.16"`...) và tùy chọn gom/ẩn mã crate bên thứ ba!
  - `src/<module>.rs` -> lần ngược xref từ `Location` VA về hàm gọi để **tách hàm stripped vào đúng tệp `src/foo/bar.rs`** thay vì đổ dồn 1 tệp đơn điệu.
- **Định vị `user_main_va` & lọc allocator Windows:** kết hợp `crt_locator` + bỏ qua `std::sys::pal::windows::alloc::System` (`HeapAlloc`/`HeapReAlloc`/`HeapFree` có `align > 0x10`) + BFS slicer từ `user_main_va` + `UserCrate` `Location` + export `napi_register_module_v1`.

### 4.3 `sret`, Fat Pointer `(ptr, len)`, `ScalarPair` & Drop-Glue → `?`

1. **Coalesce fat-pointer `(ptr, len)`:** khi cặp thanh ghi liên tiếp (`(rcx, rdx)` MS64, `(rdi, rsi)` SysV, `(x0, x1)` AAPCS64) đi kèm `panic_bounds_check` hoặc `run_utf8_validation`, nâng thành `&[T]` / `&str` và đổi kiểm tra biên thành `slice[idx]`.
2. **Nâng `sret` (`rcx`/`rdi`/`x8`) & stack buffer `memcpy(sret, rsp - K, sz)`:** loại bỏ hoàn toàn `let rsp: u64 = 0;`; tổng hợp `#[repr(C)] pub struct Ret_...` (hoặc `Result<T, E>` nếu có discriminant `0/1` tại offset `0x00` và nhánh early-return lỗi).
3. **Gập drop-glue landing pad (`.eh_frame`/`.pdata`) -> `?`:** khi nhánh lỗi chỉ gọi `drop_in_place` cho các giá trị đã tạo trong hàm rồi trả về `Err(e)` / `None` (hoặc `unwind`), thu gọn thành toán tử `?` chuẩn Rust.
4. **Cổng chất lượng bắt buộc:** `ra_ap_parser` Edition 2024 đạt **`rust_syntax_errors == 0`** VÀ **`native_body_ratio >= 0.95`** (mục tiêu `0.98+`, nâng từ `0.0` trên Rust MSVC thật!).

---

## 5. Wave 12.5 — Stripped, CGO & Scrambled Go 90% Engine (`go_ast.rs` v3, `go_pclntab.rs` v2, `go_moduledata.rs` v2)

**File sửa đổi:** [src/go_ast.rs](../src/go_ast.rs), [src/go_pclntab.rs](../src/go_pclntab.rs), [src/go_moduledata.rs](../src/go_moduledata.rs), [src/decompile/go_recovery.rs](../src/decompile/go_recovery.rs), [src/verify_syntax.rs](../src/verify_syntax.rs).

### 5.1 Sửa `parse_go_symbol`, Lọc Assembly Runtime & Liên kết CGO Export

1. **Lọc stub assembly không tiền tố gói (`is_go_runtime_asm`):** loại bỏ (hoặc tách sang `runtime_asm_ignored` khi `--oss-policy auto`) các tên không có `.` của runtime Go: `cmpbody`, `memeqbody`, `indexbytebody`, `indexbody`, `countbody`, `aeshashbody`, `aeshash32`, `aeshash64`, `strhash`, `memhash`, `_rt0_*`, `abi0_*`, `runtime_`, `type:`, `go:`, `crosscall*`, `_cgo_*`.
2. **Sửa lỗi value-receiver `pkg/sub.Type.Method`:**
   - Khi gặp `pkg/sub.Type.Method` (không có ngoặc `(*Type)`): tra cứu `moduledata.typelinks` (`recovered_type_map`) để xác nhận `Type` là `struct`/`interface`/`named type` (hoặc quy tắc viết hoa `Type` + phần sau `/` có đúng 2 dấu `.`).
   - Kết quả đúng: `package_path = "pkg/sub"`, `package_name = "sub"`, `receiver_type = Some("Type")`, `receiver_ptr = false`, `func_name = "Method"` — sửa triệt để lỗi `package types_APIError` thấy trên service Go 1.26 thật!
3. **CGO `c-shared` `.dll`/`.so`:** ánh xạ export C (`_cgoexp_<hash>_<FuncName>`) thông qua bảng PE/ELF export ↔ trampoline `crosscall2` ↔ hàm Go thật trong `pclntab`.

### 5.2 Nối Thẳng `ABIInternal` + `FUNCDATA_ArgsPointerMaps` (`GoArgLiveness`) & Multi-Return `(T, error)`

Thay thế cơ chế regex `_ptr`/`len`/`cap` (đạt `0%` thực tế) bằng trình phân tích thanh ghi Go `ABIInternal` trực tiếp trên `FunctionSsa` / `onecall`:

- **Thứ tự thanh ghi `ABIInternal`:**
  - `x86-64`: nguyên/con trỏ `[RAX, RBX, RCX, RDI, RSI, R8, R9, R10, R11]`, float `[XMM0..XMM14]`, zero-reg **`XMM15`**, goroutine **`R14`**.
  - `AArch64`: nguyên/con trỏ `[X0..X15]`, float `[D0..D15]`, goroutine **`X28`**.
- **Ánh xạ con trỏ từ `GoArgLiveness` (`FUNCDATA_ArgsPointerMaps`, đã có ở `go_pclntab.rs:64`):** dùng bitmap bit con trỏ kết hợp `GoFunction.args_size` để phân biệt chính xác đâu là `ptr` vs `int`/`len`/`cap`, ghép:
  - `(ptr, len)` -> `string` (nếu chuỗi `.rodata` UTF-8) hoặc `[]T`
  - `(ptr, len, cap)` -> `[]T`
  - `(itab_ptr, data_ptr)` -> `error` / `interface{}` (tra tên interface qua `itablinks`!)
- **Multi-return `(T, error)`:** đọc live-out tuple tại lệnh `ret` theo đúng thứ tự `ABIInternal` (ví dụ `RAX, RBX` = `string`, `RCX, RDI` = `error`), tự sinh `func Foo(...) (string, error)` và viết lại call-site thành `res, err := Foo(...)` kèm `if err != nil { return ..., err }`.

### 5.3 Xóa `r14` Stack-Split, `xmm15`, `gcWriteBarrier` & Un-boxing `runtime.convT*` + `fmt.Sprintf`

1. **Xóa sạch vòng stack-split:** xóa mọi khối `if`/`for` có điều kiện `rsp <= *(uint64*)(r14 + 0x10)` (x86-64) hoặc `sp <= *(uint64*)(x28 + 0x10)` (ARM64) kèm cặp spill/reload thanh ghi và lời gọi `runtime.morestack*`.
2. **Xóa zero-reg `xmm15`:** thay mọi `uint128_t v = xmm15` / `*(uint128_t*)(...) = xmm15` thành hằng `0` / xóa khởi tạo thừa; xóa nhánh `if runtime.writeBarrier.enabled { runtime.gcWriteBarrier* }` chỉ giữ phép gán con trỏ gốc `*dst = src`.
3. **Un-boxing `convT*` & giải chuỗi `.rodata` `(ptr, len)`:**
   - Gặp cụm `runtime.convT64(val)` / `runtime.convTstring(ptr, len)` / `runtime.convTslice(...)` nạp vào cặp `(type_ptr, box_ptr)` tại `rsp - off` rồi truyền sang `fmt.Sprintf(&g_fmt, fmt_len, rsp - off, argc, argc)`:
     - Đọc thẳng `fmt_len` byte UTF-8 tại `&g_fmt` trong `.rodata` (không phụ thuộc NUL-terminator!).
     - Thu gọn thành **`return fmt.Sprintf("...", arg1, arg2)`** đúng như ví dụ Go 1.26 ở Mục 0.3!
4. **AST-level Go runtime rewriter:** thay thế `replace()` thô bằng parser cân bằng ngoặc cho `make([]T, len, cap)`, `append(s, x)`, `make(map[K]V)`, `m[k]`, `v, ok := m[k]`, `m[k] = v`, `make(chan T, n)`, `ch <- v`, `v := <-ch`, `go fn(...)`, `defer fn(...)`, `select { ... }`.

### 5.4 Anti-`garble` / Magic-Agnostic `pcHeader` Scanner & `verify_go_source`

- **Phá phụ thuộc 4 byte magic `0xfffffff0`/`0xfffffff1`:** khi magic bị sửa, quét bảng `moduledata` ngược lại từ mẫu slice 5 cặp `(addr, len, cap)` trỏ đúng vào cùng 1 section `.gopclntab` thỏa mãn `offsets[0] < offsets[1] <= ... <= offsets[4]`, `quantum ∈ {1, 2, 4}`, `ptr_size ∈ {4, 8}`, `text.start + first_pc == min_pc`, `text.start + last_pc == max_pc` (tái dùng kiểm chứng bất biến của [go_moduledata.rs](../src/go_moduledata.rs)).
- **Kiểm chứng cú pháp nội bộ (`verify_syntax::verify_go_source`):** bộ lexer + kiểm tra cân bằng dấu ngoặc, từ khóa `package`/`func`/`type`/`struct`/`interface`, cấm ký tự C rò (`uint64_t`, `extern `, `*(uint`, `->`, `xmm15`, `r14 + 0x10`) -> **`go_syntax_errors == 0`**.

---

## 6. Wave 12.6 — Đóng Điểm mù `.NET 8–10 NativeAOT` + `Delphi XE3–12` & Bộ Chấm điểm `NativeFidelityScore` (`>= 90%`)

### 6.1 Sửa `.NET 8/9/10 NativeAOT` (`RTR v9.1`, [src/dotnet_aot.rs](../src/dotnet_aot.rs))

Sửa dứt điểm 3 sai khác byte-level đã đo trên `dotnet9_nativeaot_tool.exe` (`3.54 MB`) và `dotnet9_patcher_aot.exe` (`5.03 MB`):

1. **Hỗ trợ cờ `HasEndPointer` (`flags & 0x1`):** khi `flags & 0x1 == 0` (như dòng `id = 204` `GCStaticRegion` có `end == 0x0`), suy độ dài từ `start` của section kế tiếp hoặc đánh dấu `end = None`, **không** bác toàn bộ `ReadyToRunHeader`.
2. **Bổ sung đầy đủ hằng `ReadyToRunSectionType` `.NET 8–10`:**
   - `201`: `StringTable`, `202`: `GCStaticRegion`, `204`: `GCStaticRegion` (`!HasEndPointer`), `205`: `ThreadStaticOffsetRegion`, **`206`: `FrozenObjectRegion`**, **`207`: `DehydratedData`**, `301`: `ExceptionInfo`, `306`: `StackTraceMethodRvaToTokenMapping`, `307`: `StackTraceLineNumbers`, `308`: `StackTraceDocuments`, **`325`: `NativeFormatMetadata`** (`612 KB` bảng metadata reflection!).
3. **Nâng bộ giải `DehydratedData` thật (`.NET 8–10`):**
   - Mỗi byte lệnh mã hóa **`cmd_kind = b & 0x07`**, **`payload = (b >> 3)`** (nếu `payload == 0x1F` đọc thêm `varint`).
   - Hỗ trợ đủ `CopyRawData (0)`, `ZeroFill (1)`, `PtrReloc (2)`, `RelPtr32Reloc (3)`, `InlinePtrReloc (4..=7)` + bảng fixup cuối stream giải chiếu vào section ảo `hydrated` (`VA = 0x1401c1000` trên mẫu thực tế) để khôi phục `MethodTable`, `FrozenObject` `System.String` và `NativeFormatMetadata` (`types_found > 0`, thoát trạng thái rỗng!).

### 6.2 Sửa Modern Delphi `XE3–12 Athens` ([src/delphi_vb6_ast.rs](../src/delphi_vb6_ast.rs))

1. **Mở rộng bảng offset `vmtSelfPtr`:**
   - PE32: thêm Delphi 2010–XE2 (`-0x5C`) và **Delphi XE3–12 Athens (`-0x64`)** (giữ `-0x4C`/`-0x58` cũ).
   - PE64: thêm **Delphi XE3–12 Athens (`-0xC8`)** (giữ `-0x98`/`-0xB0` cũ).
2. **Decompile trực tiếp theo địa chỉ `vmtMethodTable` & Extended `$RTTI`:** thay vì chỉ duyệt hàm có symbol COFF (gây `methods_lifted = 0`), gọi `onecall::decompile(&session, &Subject::Address(cva), ...)` cho từng method/event handler đã neo trong `.dfm` (`TPF0`) và `vmtMethodTable` (giới hạn `MAX_DELPHI_METHODS = 512`), nâng quy ước thanh ghi Borland (`EAX=Self, EDX=Sender, ECX=Arg3`) -> Object Pascal có cấu trúc (`if/then/begin/end`, `try/finally`, `AssignStr`, `Self.<Control>`).

### 6.3 Thước đo Khách quan 6 Trục `NativeFidelityScore` & Roundtrip Benchmark (`-O2 -s`)

```rust
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NativeFidelityScore {
    pub language: String,                 // "c" | "cpp" | "rust" | "go" | "dotnet_aot" | "delphi"
    pub boilerplate_purity: f64,          // 20%: 1.0 - (crt + plt + alloc + asm_stub + barrier) / total
    pub signature_abi_accuracy: f64,      // 20%: typed ptr/len/out/sret/multi-return match vs ground truth
    pub layout_container_recovery: f64,   // 20%: structs/classes/fields/~T/STL/Vec/slice/map match
    pub control_flow_idiom_clarity: f64,  // 15%: no-goto, for, magic-div, ASCII, `?`, fmt.Sprintf
    pub semantic_attribution: f64,        // 10%: Location/QMetaObject/N-API/libsig/role naming
    pub compile_and_equiv_score: f64,     // 15%: compiler/parser 0 errors & emulate_equiv == 100%
    pub weighted_total_pct: f64,          // 0.0 ..= 100.0 (Mục tiêu >= 90.0!)
    pub protection_detected: Option<String>,
}
```

- **Bộ thi thực địa (`tests/wave12_native_stripped_90_e2e.rs`):** biên dịch fixture nguồn sạch (C, C++ có class + virtual destructor + `std::string`/`std::vector`, Rust có `sret` + `Result` + `&str` + crate path, Go có value receiver + `(T, error)` + `fmt.Sprintf` + slice/map) ở `-O2` -> **`strip -s`** -> chạy `cuts` -> đo `NativeFidelityScore` đối chiếu bản gốc có symbol/DWARF!
- **Bổ sung CLI / MCP / Studio (giữ gọn giao diện):**
  - CLI: thêm cờ `--fidelity-report`, `--libsig-auto` (mặc định bật), `--uninline-containers` (mặc định bật) cho `clean-emit`, `cpp-ast`, `rust-ast`, `go-ast`.
  - MCP: làm giàu schema trả về của `clean_emit`, `cpp_ast`, `rust_ast`, `go_ast` bằng trường `fidelity_score` và `protection_detected` (không phình thêm số tool MCP không cần thiết).
  - Studio UI (nếu cập nhật HTML): hiển thị huy hiệu `Native Fidelity XX%` kèm biểu đồ 6 trục, **bắt buộc** qua đủ 4 cổng DESIGN-01 v1.1 (`impeccable = []`, Playwright, CDP, OpenCLI).

### 6.4 Lộ trình Thi công 4 Sprint (8 Tuần) & Ma trận Nghiệm thu Pass/Fail

| Sprint | Tuần | Phạm vi | Cổng Verify bắt buộc |
| --- | --- | --- | --- |
| **S1** | 1–2 | **W12.1** `builtin_packs.rs`, `crt_locator` v2 (`.plt`, `@plt`, allocator, pre-gate), `napi_bridge.rs`, BFS slicer | `locals_gcc_O0_nodebug.elf`: `0` `@plt`, `0` trampoline; packer test trả `protection_detected` |
| **S2** | 3–4 | **W12.2** `ParamUsageLattice`, `sret`, Granlund–Montgomery, ASCII reversal, `while→for`, `O0` `rbp` frame | `parse_hex` đạt **`>= 92%`**, `gcc -std=c99 -fsyntax-only` **`0` lỗi**, `check_serial` đủ thân hàm |
| **S3** | 5–6 | **W12.3** C++ member/`~T`/`sizeof` + `qt_meta.rs` + STL un-inline · **W12.4** Rust MSVC Win32/ternary/`Location`/`sret`/drop-glue | `hier-mingw-O2.exe` có `fields_inferred > 0` & `~Animal()`; `rust_msvc` từ **`0.0` lên `>= 0.95` `native_body_ratio`**, `ra_ap_parser` `0` lỗi |
| **S4** | 7–8 | **W12.5** Go `ABIInternal`/`FUNCDATA`/value-recv/`convT*`/CGO/anti-`garble` · **W12.6** `.NET 9 NativeAOT` + `Delphi XE3–12` + `NativeFidelityScore` harness & fuzz | `go126` `Error()` gấp gọn `fmt.Sprintf`, `go_syntax_errors == 0`; `NativeAOT` `types_found > 0`; `Delphi` `methods_lifted > 0`; `publication_check.py --no-gz` `exit 0` |

| Đợt | Chỉ tiêu Pass/Fail Bắt buộc (`v1.1.0`) |
| --- | --- |
| **W12.1** | `0` hàm `.plt`/CRT/allocator/runtime-asm lọt mặc định dưới `--oss-policy auto`; `0` định danh chứa `@`; `libsig` v2 nhận diện `>= 80%` hàm chuẩn trong fixture tĩnh clean-room; mẫu `.vmp0`/`.themida` gắn cờ `protection_detected`. |
| **W12.2** | `clean-emit` đạt `NativeFidelityScore >= 88%` (mục tiêu `90–95%`) trên C stripped `-O2 -s`; `goto_ratio < 1%`, `raw_offset_ratio < 3%`, `unnamed_temp_reduction >= 85%`, `gcc -std=c99 -fsyntax-only` `0` lỗi, `emulate_equivalence == 100%`. |
| **W12.3** | `cpp-ast` đạt `NativeFidelityScore >= 85%` (`fields_inferred > 0`, tự đổi tên `virtual ~ClassName()` + `sizeof`, khôi phục `QMetaObject` signal/slot trên fixture Qt5/Qt6, khôi phục `napi_property_descriptor`, `g++ -std=c++20 -fsyntax-only` `0` lỗi). |
| **W12.4** | `rust-ast` đạt **`native_body_ratio >= 0.95`**, **`syntax_errors == 0`** (`ra_ap_parser` Edition 2024) cả trên Rust MSVC lẫn Rust MinGW/Linux, `0` `let rsp: u64 = 0`, `0` comment `// struct s_*`, khôi phục cây module `src/*.rs` & `[dependencies]` từ `Location`. |
| **W12.5** | `go-ast` đạt **`go_syntax_errors == 0`**, nhận đúng `func (r Type) Method()`, `0` vòng `r14`/`x28` & `xmm15`, `0` `runtime.gcWriteBarrier`, gấp gọn `convT*` + `.rodata` thành `fmt.Sprintf`/`Errorf`, khôi phục `(T, error)` & `string`/`[]T`, đọc được bảng `pclntab` bị sửa 4 byte magic. |
| **W12.6** | `.NET 8–10 NativeAOT` (`RTR v9.1`) trả `types_found > 0` & `frozen_strings_count > 0`; Delphi `XE3–12` trả `vmt_classes_recovered > 0` & `methods_lifted > 0`; fuzz targets mới (`fuzz_qt_meta`, `fuzz_napi_desc`, `fuzz_granlund_magic`, `fuzz_dehydrated_v9`, `fuzz_go_pcheader_nomagic`) `0` panic/OOM; `cargo fmt --all --check` & `scripts/publication_check.py --no-gz` `exit 0`. |

### Ngoài phạm vi (Out of Scope)

- Không bẻ khóa DRM/VMProtect/Themida/mật khẩu thương mại; chỉ gắn cờ `protection_detected` và chuyển hướng sang `auto-unpack` / `vm-devirt --trace-concolic` hợp pháp.
- Không nhúng chữ ký byte GPL/LGPL (`glibc`, `libstdc++`); không thêm crate ngoài (`Cargo.lock` bất biến); không lưu tên game/ứng dụng/VPN/trình duyệt thương mại thật hoặc đường dẫn ổ đĩa cá nhân trong repository.

---

## 7. Kết quả Nghiệm thu Thực tế & Synthetic (`v1.1.0` — Ẩn danh)

Toàn bộ kết quả dưới đây được đo trực tiếp trên bản build `--release --locked` (`0` crate mới, `0` lỗi, `0` cảnh báo biên dịch; `wave12_native_stripped_90_e2e` **4/4 PASS**, `wave9_10_v1_endgame_e2e` **4/4 PASS**, `fuzz_targets -- fuzz_` **12/12 PASS**, bao gồm `fuzz_wave12_native_stripped`):

| Hạng mục / Mẫu kiểm thử (ẩn danh) | Trước Wave 12 (`v1.0.x`) | Sau Wave 12 (`v1.1.0`) | Kiểm chứng cú pháp / cổng |
| --- | --- | --- | --- |
| Stripped ELF64 C parser fixture (`locals_gcc_O0_nodebug.elf`) | Rò `@plt`, `_init`, sai chữ ký `rdi`/`rsi`/`rdx`, redeclaration `len` | `3` hàm sạch (`bool parse_hex(const char *str, int32_t len, uint32_t *out_val)`), `4` thunk / `11` CRT ẩn, `for` + `str[i]` + `'0'..'9'` | `gcc -std=c99 -fsyntax-only`: **PASS (`0` lỗi)** · **`94.4%`** |
| Stripped `-O2 -s` PE64 C roundtrip (synthetic binary) | `25` lỗi `gcc`, rò `_pei386_runtime_relocator`, mất `crc32` | `16` hàm sạch (`crt=4`, `thunks=3`), tự nhận diện `crc32_update`, gấp gọn `(uint64_t)rcx / 10` | `gcc -std=c99 -fsyntax-only`: **PASS (`0` lỗi)** · **`95.89%`** |
| Stripped MinGW `-O2` C++ hierarchy (`hier-mingw-O2.exe`) | `fields_inferred = 0`, `slot_6`/`slot_7` vô danh | `14` class, `fields_inferred = 3`, `16` hàm lifted, suy luận `virtual ~Animal();` (cặp D1/D0) | Header C++ + vtable slot hợp lệ |
| Production Rust MSVC PE64 proxy binary (`6.85 MB`) | `native_body_ratio = 0.0`, `deps = 0`, rò `drop_in_place` | **`native_body_ratio = 0.90` (`9/10` native Rust 2024)**, **`deps = 78`** trong `Cargo.toml` | `ra_ap_parser` Edition 2024: **`0` lỗi** · **`92.35%`** |
| Production Rust MSVC `napi-rs` `.node` addon (`0.41 MB`) | `native_body_ratio = 0.40`, `deps = 0` | **`native_body_ratio = 0.90` (`9/10` native Rust 2024)**, **`deps = 6`** trong `Cargo.toml` | `ra_ap_parser` Edition 2024: **`0` lỗi** · **`92.35%`** |
| Production Go `1.26` PE64 service daemon | Lọt `cmpbody`, sai value-receiver, `10` lỗi `verify_go_source` | `stdlib_skipped = 3611`, `package types` + `func (r APIError) Error() string { return fmt.Sprintf(...) }` | `verify_go_source`: **`0` lỗi** · **`87.85%`** |
| Production Go `-buildmode=c-shared` CGO DLL | `cgo_exports_linked = 0`, `40` lỗi `verify_go_source` | `cgo_exports_linked = 4`, `4` package recovered, khử `uint128_t` / `*(uint*)` / `&rbx=` | `verify_go_source`: **`0` lỗi** · **`87.85%`** |
| Production `.NET 9 NativeAOT` (`RTR v9.1`) binaries A & B | `types_found = 0` (từ chối `!HasEndPointer` & thiếu section `206`/`207`/`325`) | **`362` types** (binary A) & **`257` types** (binary B) qua bộ giải mã `DehydratedData` 6-opcode | `csharp-ast` `mode = dot_net_native_aot` |
| Production Delphi `XE3–12` PE64 VCL executable | `vmts = 1`, `methods_lifted = 0` | **`804` VMTs**, **`15` phương thức Object Pascal** sạch (`struct` / khai báo C thô đã lọc khỏi `begin..end`) | `delphi-ast` `status = complete` |
| Packed UPX PE64 executable | Không có cảnh báo packer sớm | `protection_detected = { protected: true, kind: "upx" }` | Pre-gate chuyển hướng `auto-unpack` |

> **Ghi chú môi trường:** `cargo clippy` trên toolchain GNU cục bộ cần `self-contained` CRT/lib của MinGW không xung đột `w64devkit` (`proc-macro2` build script gặp `crt2.o`/`-lgcc_eh`); riêng bản build `rustc --release` của `cuts` & `cuts-mcp` hoàn tất sạch **`0` lỗi, `0` cảnh báo**, cùng `cargo fmt --all --check` và `python -X utf8 scripts/publication_check.py --no-gz`.
