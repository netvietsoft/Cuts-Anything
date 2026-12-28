# Wave 17 — Native APK Repack & ARM32/Thumb-2 Decompiler Completion

> **Trạng thái:** spec; chưa triển khai.  
> **Đối chiếu:** 2026-12-28.  
> **Mục tiêu lõi:** bỏ hai phụ thuộc ngoài còn lại — `apktool.jar` (DEX/smali/ARSC round-trip + đóng gói) và `apksigner`/`zipalign` (ký APK), và hoàn thiện decompiler ARM32/Thumb-2 để ra pseudocode ngang Ghidra (bỏ `__opaque`/`unknown_nzcv_*`). Đây là điều còn thiếu để Cuts thực sự thay thế apktool + Ghidra trong workflow RE Android.

## 0. Baseline, phạm vi và nguồn số liệu

Hai trụ độc lập, có thể song song:

- **WAVE17-A — Native repack/sign** (thay apktool + apksigner + zipalign): khép `inject-gadget` (Wave 16 P5) thành khép kín, không `Command::new` ra tool ngoài.
- **WAVE17-B — ARM32 decompiler** (thay Ghidra cho luồng decompile sâu): khép gap gặp khi trace PLXE trên `libgame.so` (mixed ARM + Thumb-2).

**Nguồn:** mã hiện tại và các quan sát trực tiếp từ phiên RE:

| Bằng chứng | File/Địa chỉ |
|---|---|
| `inject-gadget` shell-out ra `apktool.jar`, `apksigner`, `zipalign`, `adb` | `src/android_gadget.rs:1,26-28,482,543,556,566` |
| DEX parser + decompile DEX→Java đã có (thiếu smali writer + reassembly) | `src/dalvik_java.rs` (`decompile_dex_bytes`, `decompile_dex_or_apk_path`) |
| ARSC đọc đã có (thiếu round-trip ghi) | `src/android_resources.rs`, `src/android_resource_store.rs` |
| Không có native APK sign v2/v3 (các hit "v2/v3" là false match của aarch64 vector IR) | grep toàn `src/` |
| Decompiler ARM32 còn marker `__opaque("ARM32 scalar effect is unsupported")` + `unknown_nzcv_*` | output decompile `libgame.so` (phiên PLXE) |
| Xref ARM32/Thumb-2 đã hoạt động (Wave 16 F3), binary mixed ARM+Thumb-2 | commit `60abb3d` |

**Phạm vi/ranh giới:** WAVE17-A chỉ đóng gói + ký, không sửa nội dung app để vượt bảo vệ (giữ ranh giới Wave 16 P6). WAVE17-B là decompile thuần, không tự ý giải mã PLXE cipher (ranh giới Wave 16 P4). Không truy cập mạng mặc định.

---

## WAVE17-A — Native APK repack & signing

### A-P0 — DEX → smali → DEX round-trip

**Hiện trạng:** `dalvik_java.rs` đọc DEX và xuất Java (một chiều). Thiếu **smali writer** và **DEX reassembly** nên `inject-gadget` phải gọi `apktool.jar` để round-trip.

**Yêu cầu:**
1. DEX → smali: emit đủ smali cho class/method/field/instruction để round-trip lossless. Chỉ cần đủ để patch (chèn `System.loadLibrary`), không cần smali chuẩn mỹ quan.
2. smali → DEX: parse smali đã sửa, encode lại DEX (header/string_ids/type_ids/proto_ids/field_ids/method_ids/class_defs/data), giữ nguyên phần không sửa.
3. Bảo toàn bytecode phần không đụng; chỉ viết lại DEX khi có thay đổi (patch tối thiểu). Giữ checksum/signature DEX đúng sau khi encode.

**Acceptance:** round-trip một DEX fixture (multidex) không thay đổi gì → byte-identical hoặc semantic-identical (same class/method/insn graph). Patch `loadLibrary` vào một class → DEX tái encode load được trên ART (smoke bằng `adb install` app fixture). Không panic trên DEX có obfuscation (ProGuard), debug info vắng, hoặc method quá 64K.

### A-P1 — ARSC (resources.arsc) round-trip

**Hiện trạng:** `android_resources.rs` + `android_resource_store.rs` đọc ARSC/resource. Thiếu ghi lại `resources.arsc` + binary XML khi sửa manifest (`extractNativeLibs`, `minSdkVersion`, thêm `uses-sdk`).

**Yêu cầu:**
1. Parse `resources.arsc` (string pool, type specs, resource table) đủ để sửa **giá trị** (không thêm kiểu mới).
2. Binary XML: đọc/sửa/ghi `AndroidManifest.xml` dạng binary (`AXML`), giữ string pool + namespace + resource map nhất quán.
3. Khi sửa `extractNativeLibs`/`minSdkVersion`, cập nhật cả `apktool.yml` thay thế → `resources.arsc` + manifest binary, không cần apktool.

**Acceptance:** fixture APK: sửa một attr trong manifest → ARSC+AXML ghi lại, cài được và `dumpsys package`/`aapt dump badging` xác nhận giá trị mới. Round-trip không sửa → manifest/ARSC byte-identical.

### A-P2 — APK signing v1 + v2 + v3 native

**Hiện trạng:** không có signer nội bộ; `inject-gadget` gọi `apksigner`.

**Yêu cầu:**
1. v1 (JAR signing): `META-INF/*.SF` + `*.RSA/DSA/EC` + `MANIFEST.MF`, hash SHA-1/SHA-256 theo `digestalg`.
2. v2 (APK Signature Scheme Block): `signing_block` với `ID 0x7109871a`, signer/sequence/digest, dùng ECDSA (P-256) + RSA-PSS/PKCS#1.
3. v3 (v2 + proof-of-rotation, `attr` block) cho rotation key nếu có.
4. Sign mọi split cùng identity (Wave 16 đã yêu cầu). Verify chữ ký sau khi ký.

**Acceptance:** ký một APK đa split bằng ECDSA P-256 → `apksigner verify --verbose` độc lập (nếu có) hoặc verify nội bộ báo v2/v3 hợp lệ; `adb install` thành công. APK đã ký v2 không bị Android 7+ từ chối. Fixture key PEM + keystore (PKCS#12/JKS) parse được.

### A-P3 — zipalign native (page alignment)

**Hiện trạng:** gọi `zipalign` ngoài.

**Yêu cầu:** align entry `.so` (và resource) theo 4-byte + page (4096) khi `extractNativeLibs=false`; giữ compression đúng (`.so` không nén). Recompute ZIP local/central offsets đúng.

**Acceptance:** APK chứa `.so` align 4096 → `zipalign -c -v 4` độc lập pass (nếu có) hoặc verify offset % 4096 == 0 nội bộ; install không báo "Failed to extract native libraries".

### A-P4 — Tích hợp: `inject-gadget` khép kín

**Yêu cầu:** `inject-gadget` dùng A-P0..A-P3 nội bộ, chỉ giữ `adb` cho install/launch (tùy chọn `--no-install`). `GadgetOptions` bỏ `apktool_jar`/`apksigner`/`zipalign`; nhận key/signing-config trực tiếp. Giữ giao diện CLI tương thích (flag cũ vẫn chấp nhận nhưng không còn bắt buộc path tool ngoài).

**Acceptance:** trên fixture XAPK hai ABI + nhiều split, `inject-gadget` chạy hết từ XAPK → APK đã patch+sign+align, không có process `apktool`/`apksigner`/`zipalign` con. Report `gadget_loaded`/`script_loaded` như Wave 16 P5, nhưng provenance ghi "native repack" thay "apktool".

**DoD A:** `grep -n "apktool\|apksigner\|zipalign" src/android_gadget.rs` không còn `Command::new` trỏ tool ngoài (chỉ còn `adb`). Fixture round-trip DEX/ARSC/manifest/sign/align tự nội bộ; `cargo test` module `android_gadget` + `dalvik_java` + `android_resources` pass.

---

## WAVE17-B — ARM32/Thumb-2 decompiler completion

### B-P0 — ARM32 scalar semantics (bỏ `__opaque`)

**Hiện trạng:** decompiler trả `__opaque("ARM32 scalar effect is unsupported")` cho nhiều instruction ARM32 — đây là lý do không đọc được PLXE decryptor mà phải fallback Ghidra.

**Yêu cầu:** implement semantics cho tập ARM32 scalar còn thiếu: arithmetic/logic (ADD/SUB/ADC/SBC/RSB/RSC/AND/ORR/EOR/BIC/MVN), shift/rotate (LSL/LSR/ASR/ROR/RRX + barrel shifter), so sánh (CMP/CMN/TST/TEQ), multiply (MUL/MLA/MLS/UMULL/SMULL), saturation (QADD/QSUB), bitfield (BFC/BFI/UBFX/SBFX), move (MOV/MVN/MOVW/MOVT), load/store đa (LDM/STM/LDRD/STRD) với mode IA/IB/DA/DB và writeback.

**Acceptance:** unit test mỗi nhóm instruction: input register/memory → output register/memory/flag đúng theo ARM ARM. Một hàm fixture dùng các instruction trên → decompile không còn `__opaque`; pseudocode khớp kết quả thực thi (dùng QEMU/Unicorn hoặc bảng test đã biết). Không đoán semantics khi không chắc — giữ `unknown_insn` tường minh thay `__opaque` sai.

### B-P1 — CPSR/NZCV flag tracking

**Hiện trạng:** `unknown_nzcv_*` — không theo dõi cờ nên điều kiện (conditional execution + branch) sai.

**Yêu cầu:**
1. Theo dõi N/Z/C/V qua mọi instruction ảnh hưởng cờ; giữ đúng theo instruction conditional (`EQ/NE/CS/CC/MI/PL/VS/VC/HI/LS/GE/LT/GT/LE` + `AL`).
2. Dataflow cho cờ: khi nhánh dùng cờ, sinh condition đúng từ phép tính trước; khi không xác định được, đánh dấu `unknown_flag` tường minh.
3. Xử lý `S` suffix (set flags) và instruction không set flags (MOV vs MOVS).

**Acceptance:** fixture dùng `CMP`+`BLEQ`/`ADDNE`/`SUBCS` chuỗi → decompile ra `if (x <= y)` đúng. Một hàm thực sự trong `libgame.so` dùng conditional → branch đúng hướng (đối chiếu QEMU trace). Không còn `unknown_nzcv_*` khi cờ xác định được.

### B-P2 — Literal pool + PC-relative resolution

**Hiện trạng:** ARM/Thumb-2 tham chiếu data qua `LDR Rd, [PC, #imm]` tới literal pool trong `.text`; không resolve → data reference sai/mất.

**Yêu cầu:**
1. Phát hiện literal pool giữa các hàm (giữa `BX LR` và nhãn sau); tính địa chỉ PC+8 (ARM) / PC+4 aligned (Thumb-2) đúng.
2. Resolve `LDR [PC,#imm]` → data reference (như đã làm cho xref Wave 16 F3); giữ cả ARM mode và Thumb-2 mode, phân biệt qua `.ARM.exidx`/`BLX` venner.
3. `ADR`/`ADRL`/`MOVW+MOVT` (PIC idiom) → địa chỉ tuyệt đối.

**Acceptance:** trên `libgame.so` (mixed ARM+Thumb-2), chuỗi `DownloadableFiles.xml` resolve được tới đúng hàm (đã biết `sub_192e5fc` qua Wave 16), không phụ thuộc disasm thủ công capstone. Fixture literal pool xen kẽ hàm → data ref đúng, không coi pool là code.

### B-P3 — ARM/Thumb interworking + IT blocks

**Hiện trạng:** binary mixed ARM+Thumb-2 làm disasm ARM-mode fail trước đó; cần chuyển mode đúng tại `BX/BLX/veneer`.

**Yêu cầu:**
1. Theo vết mode ARM↔Thumb qua `BX Rm` (bit 0 = Thumb), `BLX`, `POP {PC}`, veneer trong PLT.
2. Thumb-2 IT block (`IT<x><y><z>`): decode đúng nhóm 1-4 instruction conditional.
3. Tách hàm đúng khi mode đổi; không coi instruction Thumb như ARM.

**Acceptance:** trên `libgame.so`, disassemble cả hai mode không lệch; hàm có `BLX` sang Thumb decode đúng. Fixture IT block đa instruction → condition áp dụng đúng từng instruction.

### B-P4 — Structuring → pseudocode parity (Ghidra)

**Hiện trạng:** có lift nhưng chưa cấu trúc control flow đầy đủ để ra pseudocode đọc được.

**Yêu cầu:** từ IR đã lift (sau B-P0..P3), cấu trúc loop (`while`/`do-while`/`for`), if/else, switch (jump table ARM32), phục hồi chữ ký hàm (registers → tham số, return), type cơ bản từ cách dùng (ptr/int/char), loại bỏ dead code/khớp idiom (function prologue/epilogue `PUSH {r4-r11,lr}`/`POP`).

**Acceptance:** một hàm không tầm thường trong `libgame.so` (dùng CDS loader làm mẫu) decompile ra pseudocode mà reviewer đọc hiểu flow; so sánh với Ghidra cùng hàm → cùng số nhánh chính và hướng nhánh (không đòi khớp biến tên). Không còn `__opaque`/`unknown_nzcv_*` trên hàm mẫu.

**DoD B:** trên `libgame.so` Homescapes, trace từ `DownloadableFiles.xml` (Wave 16 đã định vị) ra hàm dùng chuỗi, decompile hàm đó không còn marker nào trong B-P0/P1; output tái lập được (artifact disasm + pseudocode lưu lại). `cargo test` ARM32/Thumb-2 module pass.

---

## 3. Thứ tự và Definition of Done

| Thứ tự | Hạng mục | Điều kiện ra |
|---:|---|---|
| 1 | A-P0 (DEX round-trip) | Round-trip lossless + patch loadLibrary load được trên ART |
| 2 | A-P2 (sign) + A-P3 (align) | APK đa split ký v2 + align, install sạch |
| 3 | A-P1 (ARSC) + A-P4 (tích hợp) | `inject-gadget` không còn shell-out apktool/apksigner/zipalign |
| 4 | B-P0..P3 | ARM32 decompile không còn `__opaque`/`unknown_nzcv_*`; xref ARM/Thumb đúng |
| 5 | B-P4 | Pseudocode đọc được, parity hướng nhánh với Ghidra trên hàm mẫu |

**DoD chung:** `cargo fmt --all -- --check`, `cargo test` các module `android_gadget`/`dalvik_java`/`android_resources` (A) và `aarch64*`/ARM32/Thumb-2 (B), `scripts/publication_check.py --no-gz` pass. Fixture corpus read-only, output scratch, report provenance đầy đủ.

**DoD cuối (mục tiêu thật của Wave):** trong một RE Android có `libgame.so` ARM32 + APK cần patch, agent hoàn thành **không cần cài `apktool.jar`, `apksigner`, `zipalign`, hay mở Ghidra** — repack/sign bằng Cuts nội bộ, decompile hàm mục tiêu bằng Cuts nội bộ. Đây là điều kiện để tuyên bố "Cuts thay thế apktool + Ghidra" là đúng.
