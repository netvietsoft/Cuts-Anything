# Đặc tả Big Update — Chưng cất & Kế thừa Clean-Room từ 35 Kho Mã Nguồn Mở (`v1.3 → v2.0`)

> **Dự án:** Cuts Anything (`v1.2.0`, commit `980e02c29eb0`, Rust Edition 2024, MSRV `1.98`, `unsafe_code = "deny"`, `Apache-2.0`)
> **Tài liệu song hành (Hợp nhất thành một Blueprint `v1.3 → v2.0`):** [WAVE16_CORPUS_AUDIT_AND_MASTER_UPGRADE_SPEC.md](./WAVE16_CORPUS_AUDIT_AND_MASTER_UPGRADE_SPEC.md) (`W16-01..W16-14` từ 73 lượt kiểm thử thực nghiệm trên kho mẫu thực tế)
> **Triết lý:** *"Học — Chưng cất — Kế thừa"* có chọn lọc, 100% **Clean-Room Safe Rust**, **0 sao chép mã copyleft**, **0 gọi mạng trong lõi `cuts`**, **0 phá khóa DRM / brute-force mật khẩu**.
> **Trạng thái:** **Master Big-Update Architecture & Distillation Spec (Ready for `/goal`)**

---

## 0. Tường lửa Bản quyền & Bất biến Kỹ thuật (`Apache-2.0`)

1. **Nguyên tắc Clean-Room theo Giấy phép (`SPDX`):**
   - **Nhóm cho phép (`Apache-2.0`, `MIT`, `CC0-1.0`):** Được phép nghiên cứu kiến trúc, cấu trúc dữ liệu, luật nhận diện, bảng chuyển đổi định dạng và chuyển thể sạch sang Safe Rust kèm ghi chú nguồn (`NOTICE`) nếu dùng lại dữ liệu/chữ ký.
   - **Nhóm Copyleft / Không giấy phép (`GPL-3.0`, `LGPL-2.1`, `NONE`, `NOASSERTION`):** **TUYỆT ĐỐI 0 sao chép / 0 dịch trực tiếp mã nguồn.** Chỉ được học từ **bài báo khoa học công bố công khai** (ví dụ NDSS 2015 / USENIX Security về DREAM/DREAM++), **đặc tả định dạng mở** (Adobe SWF v19, CPython bytecode docs, đặc tả Luau mở), và **ý tưởng UX / mô hình truy vấn bậc cao** để tự thiết kế lại hoàn toàn từ đầu bằng Safe Rust.
2. **Bất biến lõi `cuts`:**
   - `unsafe_code = "deny"`, `undocumented_unsafe_blocks = "deny"`.
   - `0` kết nối mạng trong lõi `cuts` (mọi phân tích, kiểm chứng, SBOM, AI-model inspection chạy 100% offline/deterministic).
   - Mọi đầu ra đều mang chứng cứ (`origin` / `va` / `file_offset` / `sha256` / `unknowns`), giới hạn bộ nhớ cứng (`checked_add`/`checked_mul`, cap trước khi cấp phát `Vec`), và có kiểm thử hostile-input chứng minh `0` panic / `0` OOM.
   - **Không** thực thi mã nhúng không tin cậy (ví dụ: quét Pickle `.pt`/`.pkl` tĩnh qua opcode, **không** chạy Python `pickle.load`).
3. **Cách hai tài liệu ghép thành một Big Update:**
   - [WAVE16_CORPUS_AUDIT_AND_MASTER_UPGRADE_SPEC.md](./WAVE16_CORPUS_AUDIT_AND_MASTER_UPGRADE_SPEC.md) vá **14 lỗ hổng thực nghiệm** (`W16-01..W16-14`: ZIP `> 256 MiB`, fake `Bad CRC-32`, Authenticode MD5/SHA-1, FMOD/Wwise, `.NET Single-File` & NativeAOT, V8 `.jsc`/Hermes `v96`, IL2CPP `g_MetadataUsages`, NSIS/Inno 7/IFPS/InstallShield, Chromium `.pak`, Cocos `.plist`, MSVC/ARM32 `--compilable`, vệ sinh `-D warnings`).
   - Tài liệu này bổ sung **12 trụ cột mở rộng & làm sâu** (`BU-01..BU-12`) chưng cất từ **35 kho mã nguồn mở GitHub duy nhất** (danh sách gốc gồm 36 dòng URL vì `java-decompiler/jd-gui` xuất hiện hai lần).

---

## 1. Kiểm toán Toàn bộ 35 Kho Mã Nguồn GitHub (`License & Clean-Room Matrix`)

> Metadata GitHub (giấy phép, ngôn ngữ, số sao, trạng thái) được kiểm tra trực tiếp tại thời điểm viết đặc tả. Các kho không có tệp giấy phép (`NONE`) hoặc không rõ (`NOASSERTION`) đều mặc định coi như **chỉ tham khảo khái niệm / 0 sao chép mã**.

### Nhóm A — Native Decompiler, Structuring & Kiểm chứng Tương đương (5 kho)

| # | Kho GitHub | Ngôn ngữ / Sao | Giấy phép | Chính sách Clean-Room | Giá trị chưng cất cho `cuts` | Trụ cột |
| :-: | :--- | :--- | :---: | :---: | :--- | :---: |
| 1 | `fkie-cad/dewolf` | Python (`★240`) | `LGPL-2.1` | **Chỉ học bài báo** (0 mã LGPL) | Region structuring không `goto` theo DREAM/DREAM++ & tối giản điều kiện Boolean (Absorption / Consensus / DeMorgan không nhân bản khối lệnh). | **BU-01** |
| 2 | `avast/retdec` | C++ (`★8,687`) | `MIT` | Đọc kiến trúc / chuyển thể sạch | Nhận diện compiler/packer/ABI đa nền (`fileinfo` heuristic) & chữ ký thư viện tĩnh CRT/runtime (bổ sung cho `libsig.rs` và `malware_triage.rs`). | **BU-09** |
| 3 | `mrtitanic777/CodeBreaker` | C++20 (`★1`) | `Apache-2.0` | Chuyển thể sạch + ghi nhận nguồn | Chấm điểm tương đương 6 bậc (`Verified` / `Weak` / `Unverified --why` / `DoesNotCompile` / `NoSource` / `Library`), cộng **Xbox 360 (`XEX2` PowerPC)** & **XNA/MonoGame `XNB`**, Windows 16-bit (`NE`/`LE`). | **BU-08, BU-10** |
| 4 | `hitori-chan/rda` | Rust/Python (`★0`) | `GPL-3.0` | **Chỉ học UX** (0 mã GPL) | Daemon giữ phiên nóng (warm session) trả lời truy vấn phẫu thuật 1 dòng (`callers`, `field writes`, `vtable slots`, live retype). | **BU-11** |
| 5 | `m4ul3r/blood-decompiler` | Python (`★0`) | `NONE` | **0 dùng mã** | Kiến trúc phân tầng lifter đa nền (`x86`/`arm32`/`arm64`/`mips` + DWARF/PDB + diagnostic). `cuts` đã phủ 14 kiến trúc + `types.rs` sâu hơn. | *Đã phủ* |

### Nhóm B — Java / JVM / Android DEX, Bytecode Editor & Kiểm toán Bảo mật (10 kho)

| # | Kho GitHub | Ngôn ngữ / Sao | Giấy phép | Chính sách Clean-Room | Giá trị chưng cất cho `cuts` | Trụ cột |
| :-: | :--- | :--- | :---: | :---: | :--- | :---: |
| 6 | `skylot/jadx` | Java (`★52,463`) | `Apache-2.0` | Chuyển thể sạch | Gom anonymous/lambda xuyên multi-DEX, liên kết đầy đủ `resources.arsc` XML layout/style, nạp/xuất ProGuard `mapping.txt` & `.jobf`, Kotlin `$default` & `invokeSuspend` coroutine state machine. | **BU-02** |
| 7 | `leibnitz27/cfr` | Java (`★2,777`) | `MIT` | Chuyển thể sạch | Khôi phục cú pháp **Java 9–21+**: `invokedynamic` (`StringConcatFactory`, `LambdaMetafactory`), `record`, `sealed`, pattern-matching `switch`, `try-with-resources`. | **BU-02** |
| 8 | `JetBrains/fernflower` | Java (`★4,464`) | `Apache-2.0` | Chuyển thể sạch | Suy diễn generic cục bộ sâu, ẩn cầu nối tổng hợp (`ACC_BRIDGE | ACC_SYNTHETIC`) & con trỏ lớp ngoài `this$0`, gập bảng `$SwitchMap$` của enum `switch`. | **BU-02** |
| 9 | `MG1937/ASC` *(+ `rust_ASC`)* | Python/Rust (`★2,769`) | `Apache-2.0` | Chuyển thể sạch | *"R8 Compiler Optimization as a DeCompiler Primitive"* — lập chỉ mục DEX song song theo nhu cầu không bung toàn bộ (`383 MB APK ~ 4s`) & đảo tối ưu R8 tối ưu cho AI Agent. | **BU-02** |
| 10 | `charles2gan/GDA-android-reversing-Tool` | C++/Python (`★4,887`) | `Apache-2.0` | Chuyển thể sạch | Không cần JVM: **API-Chain PathSolver**, **Static Taint kiểm toán quyền riêng tư**, **Android Vulnerability Scanner**, và giải nén `ODEX`/`VDEX`/`OAT`. | **BU-03** |
| 11 | `Col-E/Recaf` | Java (`★7,526`) | `MIT` | Chuyển thể sạch | Chuẩn hóa định danh độc hại/sai luật (`do`/`if`/ký tự Unicode rỗng), lọc opaque predicate / `goto` rác, vá ngược bytecode vi phẫu có kiểm chứng roundtrip. | **BU-02, BU-07** |
| 12 | `evanwhaiter/ApkTool` | — (`★0`) | `MIT` | Chỉ tham chiếu luồng | Dựng lại cây thư mục dự án APK hoàn chỉnh (`AndroidManifest.xml`, `res/values/*.xml`, `res/layout/*.xml`, mã Smali). *(Kho rất mỏng; chưng cất theo luồng chuẩn Apache-2.0.)* | **BU-03** |
| 13 | `deathmarine/Luyten` | Java (`★5,098`) | `NOASSERTION` | **Chỉ học khái niệm** | Giao diện Procyon: gập `switch (s.hashCode())` hai pha của Java `String` và dọn autoboxing (`Integer.valueOf` / `intValue`). | **BU-02** |
| 14 | `java-decompiler/jd-gui` *(trùng 2 dòng)* | Java (`★15,239`) | `GPL-3.0` | **Chỉ học UX** (0 mã GPL) | Căn dòng mã nguồn khớp `LineNumberTable` và cây điều hướng package `.jar` tức thời. | **BU-12** |
| 15 | `Konloch/bytecode-viewer` | Java (`★15,745`) | `GPL-3.0` | **Chỉ học UX** (0 mã GPL) | Khung tab đa biểu diễn cho cùng 1 class (`Java | Kotlin | Bytecode | Hex`). | **BU-12** |

### Nhóm C — .NET CIL, ReadyToRun & Unity IL2CPP (3 kho)

| # | Kho GitHub | Ngôn ngữ / Sao | Giấy phép | Chính sách Clean-Room | Giá trị chưng cất cho `cuts` | Trụ cột |
| :-: | :--- | :--- | :---: | :---: | :--- | :---: |
| 16 | `icsharpcode/ILSpy` | C# (`★27,415`) | `MIT` | Chuyển thể sạch | Giải state machine `async/await` (`IAsyncStateMachine`) & `yield return` (`IEnumerator`), `using`/`lock`/`foreach`/event `+=`/`-=`, toán tử `??`/`?.`, pattern `switch`, LINQ expression trees, xuất `.csproj` + Portable `.pdb`. | **BU-04** |
| 17 | `SamboyCoding/Cpp2IL` | C# (`★3,199`) | `MIT` | Chuyển thể sạch | Ngôn ngữ trung gian độc lập tập lệnh (`ISIL`), giải `g_MetadataUsages` & `Il2CppCodeGenModule` RGCTX cho hàm generic, khôi phục Custom `[Attribute]` (`[SerializeField]`, `[Header]`, `[DllImport]`) `v24–v39`. | **BU-05** |
| 18 | `ningengit/il2cppStudio` | C# (`★44`) | `MIT` | Chuyển thể sạch | Quy trình 1-chạm Unity IL2CPP → dự án `Assembly-CSharp.csproj` biên dịch được trên Windows, Android, **WebGL `.wasm`** & console. | **BU-05** |

### Nhóm D — Python Bytecode & Frozen Executables (2 kho)

| # | Kho GitHub | Ngôn ngữ / Sao | Giấy phép | Chính sách Clean-Room | Giá trị chưng cất cho `cuts` | Trụ cột |
| :-: | :--- | :--- | :---: | :---: | :--- | :---: |
| 19 | `zrax/pycdc` | C++ (`★4,706`) | `GPL-3.0` | **Chỉ học đặc tả CPython** (0 mã GPL) | Khôi phục AST đệ quy hoàn chỉnh cho Python `2.7 → 3.14` (xây tiếp trên nền `pyc.rs` / `pyc_ops.rs` / `pyc_pseudocode.rs` / `pyinstaller.rs` vốn có sẵn của `cuts`). | **BU-06** |
| 20 | `correiaa/Python-Decompiler` | — (`★0`) | `NONE` | **Bỏ qua** (`lic=NONE`, fork `pycdc` 3.9) | Đã bị bao phủ hoàn toàn bởi **BU-06**. | *Bỏ qua* |

### Nhóm E — Flash SWF (`AVM1`/`AVM2`) & Roblox Luau VM (3 kho)

| # | Kho GitHub | Ngôn ngữ / Sao | Giấy phép | Chính sách Clean-Room | Giá trị chưng cất cho `cuts` | Trụ cột |
| :-: | :--- | :--- | :---: | :---: | :--- | :---: |
| 21 | `XcilGin/afdec` | Rust (`★0`) | `MIT` | Chuyển thể sạch | Giải/đóng gói lossless `FWS`/`CWS`/`ZWS`, đồ thị scene `SymbolClass` + `TimelineTrack` đa SWF, cách ly khối bị rối (`@raw_avm`), diff hình học vector `DefineShape1..4`, và **`SemanticPatchRecipe` bền với bản cập nhật**. | **BU-07** |
| 22 | `jindrapetrik/jpexs-decompiler` | Java (`★6,136`) | `GPL-3.0` | **Chỉ học đặc tả SWF v19** (0 mã GPL) | Nén `ZWS` (LZMA), cây MovieClip `DefineSprite`, bảng font/text `DefineFont2/3/4` & `DefineText`/`DefineEditText`. | **BU-07** |
| 23 | `sarb2u/luau-bytecode-lens` | HTML/Rust (`★69`) | `NONE` | **0 dùng mã** (theo đặc tả mở Luau MIT) | Ống kính vòng đời thanh ghi / CFG, gập `LOP_FASTCALL*`, upvalue closure, kiểm chứng ngữ nghĩa roundtrip cho Luau `v3–v6`. | **BU-07** |

### Nhóm F — AI-Native Reverse Engineering, Kiểm chứng Game & Model Artifacts (5 kho)

| # | Kho GitHub | Ngôn ngữ / Sao | Giấy phép | Chính sách Clean-Room | Giá trị chưng cất cho `cuts` | Trụ cột |
| :-: | :--- | :--- | :---: | :---: | :--- | :---: |
| 24 | `mxym/Decompiler_for_ai` | C++ (`★1`) | `Apache-2.0` | Chuyển thể sạch | Truy vấn siêu tiết kiệm token cho AI (`explain caller:rva:X,k`, `origin caller:rva:X,k,reg`, `guards addr depth`, handle phiên `@1`). | **BU-11** |
| 25 | `morluto/rea` | TypeScript (`★511,211`) | `MIT` | Chuyển thể sạch | Phong bì chứng cứ `EvidenceEnvelope` (ràng buộc `sha256`/`va`/`file_offset` + liệt kê trung thực `unknowns`) và luồng điều phối agent theo bằng chứng. | **BU-11** |
| 26 | `erkamyaman/rea-games` | JS/Rust/Godot (`★947`) | `MIT` | Chuyển thể sạch | Kiểm chứng **bản dựng lại game khớp từng frame** qua băng PRNG có seed (`rng_tape` + `inputs` + trace trạng thái) & tài liệu `GAME_SPEC.md`. | **BU-08** |
| 27 | `mytechnotalent/rea` | Rust (`★131`) | `MIT` | Chuyển thể sạch | Phân tích **AI/ML Model (`GGUF` v1–v3, `safetensors`)** offline & đồ thị phụ thuộc **Rust `cargo-auditable` `.dep-v0` SBOM** (đã trùng kiến trúc Safe Rust với `cuts`!). | **BU-09** |
| 28 | `JoasASantos/REA-Prompts` | Batch/MD (`★4,838`) | `MIT` | Chuyển thể sạch | Kịch bản điều tra 1-tính-năng (feature-scoped) đóng gói thành `SKILL.md` cho Antigravity / Claude Code / Codex / Gemini CLI. | **BU-11** |

### Nhóm G — Multi-Decompiler & Local Workbench (2 kho)

| # | Kho GitHub | Ngôn ngữ / Sao | Giấy phép | Chính sách Clean-Room | Giá trị chưng cất cho `cuts` | Trụ cột |
| :-: | :--- | :--- | :---: | :---: | :--- | :---: |
| 29 | `decompiler-explorer/decompiler-explorer` | Python/Web (`★2,748`) | `MIT` | Chuyển thể sạch | Giao diện so sánh song song đồng bộ dòng giữa nhiều tầng (`ASM ↔ IR/SSA ↔ Clean C/C++17 ↔ Native AST`). | **BU-12** |
| 30 | `LoafyHehe/ByteLab-Decompiler` | Kotlin/Rust (`★1`) | `MIT` | Chuyển thể sạch | Kiến trúc workbench cục bộ thống nhất: trình duyệt gói + mã tái tạo + kiểm toán mối đe dọa theo ngữ cảnh. | **BU-12** |

### Nhóm H — Danh mục Học thuật & Kho Trùng Từ khóa Không Liên Quan (5 kho)

| # | Kho GitHub | Ngôn ngữ / Sao | Giấy phép | Chính sách Clean-Room | Đánh giá & hành động |
| :-: | :--- | :--- | :---: | :---: | :--- |
| 31 | `morluto/awesome-reverse-engineering` | Python (`★2,703`) | `CC0-1.0` | Tham khảo taxonomy | Dùng kiểm tra danh mục giao thức/firmware/định dạng còn sót ở các đợt sau. |
| 32 | `reacher-z/Awesome-REA` | Python (`★4,256`) | `MIT` | Tham khảo case study | Dùng bổ sung bộ bài thi synthetic (evaluation suite) cho từng mảng. |
| 33 | `songshikang0111/awesome-REA-cases` | Python (`★547`) | `MIT` | Tham khảo case study | Dùng xây dựng chuẩn đo đọc hiểu của người & AI trên `cuts`. |
| 34 | `Mavergreen/ghidra` | Shell (`★0`) | `NONE` | **Bỏ qua** | Chỉ là script khởi chạy macOS 10.9 cũ; `cuts` đã có [interop.rs](../src/interop.rs) trao đổi trực tiếp. |
| 35 | `Taiizor/ReaLTaiizor` | C# (`★2,451`) | `MIT` | **Không phải công cụ RE** | Thư viện giao diện .NET WinForms (trùng từ khóa `"Rea"`). Đưa vào **chữ ký bỏ qua thư viện OSS** trong [oss_resolver.rs](../src/oss_resolver.rs) để không dịch ngược nhầm mã UI bên thứ 3! |

---

## 2. Đối chiếu Chiều sâu `cuts 1.2.0` vs Top Decompilers Thế giới

| Mảng phân tích | Hiện trạng thật trong `src/` (`cuts 1.2.0`) | Điểm nông / Thiếu so với 35 kho tham chiếu | Trụ cột xử lý |
| :--- | :--- | :--- | :---: |
| **Native CFG & Điều kiện Boolean** | [structure.rs](../src/decompile/structure.rs) (`MAX_ARM_BLOCKS=32`), [structure_merge.rs](../src/decompile/structure_merge.rs), [conditions.rs](../src/decompile/conditions.rs), [condense.rs](../src/decompile/condense.rs), [clean_code.rs](../src/decompile/clean_code.rs) | Còn sót `goto` ở CFG bất quy tắc và biểu thức điều kiện dài chưa tối giản đại số (Quine-McCluskey / Absorption). | **BU-01** |
| **Java / JVM / Android DEX** | [jvm_java_ast.rs](../src/jvm_java_ast.rs), [jvm_dynamic.rs](../src/jvm_dynamic.rs), [dalvik_java.rs](../src/dalvik_java.rs) (`10,691` dòng), [kotlin_ast.rs](../src/kotlin_ast.rs), [dex_sweep.rs](../src/dex_sweep.rs) | Chưa phủ đủ `StringConcatFactory` / `record` / `sealed` / pattern `switch` Java 17–21; chưa gập `$SwitchMap$` & `String.hashCode()`; chưa nạp/xuất ProGuard `mapping.txt`/`.jobf`; chưa un-lower Kotlin `suspend` `invokeSuspend` & `$default`. | **BU-02** |
| **Android Security & Project Tree** | [android_axml.rs](../src/android_axml.rs), [android_resources.rs](../src/android_resources.rs), [android_components.rs](../src/android_components.rs), [taint_audit.rs](../src/taint_audit.rs) | Chưa có API-Chain PathSolver chuyên sâu cho Android (`WebView`/`Intent`/`PendingIntent`/Privacy), chưa xuất cây thư mục tài nguyên XML (`res/values/`, `res/layout/`) kiểu Apktool, chưa bóc DEX từ `ODEX`/`VDEX`/`OAT`. | **BU-03** |
| **.NET CIL & Desktop AppHost** | [clr.rs](../src/clr.rs), [csharp_ast.rs](../src/csharp_ast.rs) (`5,533` dòng), [dotnet_aot.rs](../src/dotnet_aot.rs) | Thiếu un-lowering `async/await` & `yield return` ở tầng CIL, `using`/`lock`/`foreach`/event/LINQ, xuất `.csproj` + Portable `.pdb`, cùng `W16-05` (`Single-File` & NativeAOT `.NET 8/9`). | **BU-04** |
| **Unity IL2CPP** | [il2cpp.rs](../src/il2cpp.rs), [csharp_ast.rs](../src/csharp_ast.rs), [unity_webgl.rs](../src/unity_webgl.rs) | Thiếu semantic IR độc lập tập lệnh (kể cả **WebGL `.wasm`**), `g_MetadataUsages` + RGCTX generic inflation, decoder Custom `[Attribute]`, xuất `Assembly-CSharp.csproj` và nối `MonoBehaviour ↔ Scene/Prefab`. | **BU-05** |
| **Python `.pyc` & PyInstaller** | [pyc.rs](../src/pyc.rs), [pyc_ops.rs](../src/pyc_ops.rs) (`3.6–3.14`), [pyc_pseudocode.rs](../src/pyc_pseudocode.rs), [pyinstaller.rs](../src/pyinstaller.rs) | `pyc_pseudocode.rs` mới dừng ở **pseudocode phẳng** (`<function @ code#N>`), chưa có bảng opcode `2.7`, chưa ghép đệ quy `def`/`class`/comprehension/`match`/`co_exceptiontable` `try/except/finally/with` thành `.py` biên dịch lại được. | **BU-06** |
| **Flash SWF & Roblox Luau** | [swf.rs](../src/swf.rs) (`"ZWS" => bail!(...)` tại `L180`), [game_vm_extra.rs](../src/game_vm_extra.rs) (Luau `v3..=v6` tại `L653`) | SWF chưa mở **`ZWS` (LZMA)** (dù `pbzx_xz.rs:704` đã có `decode_raw_lzma`!), chưa xuất `DefineSprite` timeline & `DefineText`/`DefineFont`, chưa cô lập `@raw_avm`; Luau thiếu gập `FASTCALL*`, `Vector3`, upvalue & register-lifetime SSA; chưa có `SemanticPatchRecipe`. | **BU-07** |
| **Kiểm chứng Tương đương** | [verify_equivalence.rs](../src/verify_equivalence.rs), [verify_syntax.rs](../src/verify_syntax.rs), [behavioral_twin.rs](../src/behavioral_twin.rs), [adversarial_ledger.rs](../src/adversarial_ledger.rs) | Chưa hợp nhất thành thang 6 bậc dễ đọc + `--why` nhóm nguyên nhân gốc; chưa có kiểm chứng game tất định từng frame qua PRNG tape (`rng_tape` + `inputs`). | **BU-08** |
| **AI/ML Models, SBOM & Fingerprinting** | [malware_triage.rs](../src/malware_triage.rs), [libsig.rs](../src/libsig.rs), [oss_resolver.rs](../src/oss_resolver.rs), [ident.rs](../src/ident.rs) *(lưu ý: `ident.rs` chỉ làm escaping tên an toàn)* | Chưa đọc **`GGUF` v1–v3**, **`safetensors`**, **`TFLite`**, quét Pickle tĩnh; chưa đọc Rust **`cargo-auditable` `.dep-v0`** & Go `buildinfo` để dựng SBOM / tự loại crate; thiếu bảng nhận diện compiler/ABI chi tiết kiểu RetDec. | **BU-09** |
| **Hệ Console & XNA Di sản** | [power.rs](../src/power.rs), [power_ir.rs](../src/power_ir.rs), [xbe.rs](../src/xbe.rs), [xdvdfs.rs](../src/xdvdfs.rs) | Đã có lifter PowerPC và loader Original Xbox `XBE`, nhưng thiếu **`XEX2` (Xbox 360)** & trình giải nén tài nguyên **`XNB` (XNA / MonoGame)**. | **BU-10** |
| **Giao diện AI-Native & Studio** | [cuts-mcp.rs](../src/bin/cuts-mcp.rs), [studio_server.rs](../src/studio_server.rs) (`5,403` dòng) | Chưa có truy vấn vi phẫu siêu gọn token (`explain caller:...`, `origin ...`, `guards ...`, `@handle`), chưa có daemon giữ ấm cache đa lệnh, và Studio chưa có chế độ **4 khung đồng bộ dòng** + live retype tức thời. | **BU-11, BU-12** |

---

## 3. Đặc tả Kỹ thuật 12 Trụ cột Big Update (`BU-01 → BU-12`)

### BU-01 — `DREAM++` Goto-Free Structuring & Tối giản Điều kiện Boolean
- **Nguồn học:** Bài báo học thuật công khai DREAM / DREAM++ (clean-room, **0** mã LGPL từ `dewolf`).
- **Tệp tác động:** [condense.rs](../src/decompile/condense.rs), [clean_code.rs](../src/decompile/clean_code.rs), tạo mới `src/decompile/bool_simplify.rs`.
- **Thiết kế:**
  - Biểu diễn điều kiện nhị phân tối đa `8` biến nguyên tử bằng bitset `u64` (`TruthMask`) và thuật toán tối giản prime-implicant / Quine-McCluskey + luật `Absorption` (`a || (a && b) → a`), `Consensus`, `DeMorgan`. Nếu `> 8` nguyên tử, rơi về luật đơn giản hóa AST tuyến tính `O(n)` để tránh bùng nổ tổ hợp.
  - Cấu trúc hóa vùng bất quy tắc bằng **guard variables** (`bool take_arm_1`) kết hợp kéo `break`/`continue` lên vòng lặp bao ngoài thay vì nhân bản basic block hoặc phát `goto`.
  - Bổ sung kiểm tra tương đương trên [structure_check.rs](../src/decompile/structure_check.rs) trước khi thay thế CFG gốc.
- **Mục tiêu đo:** `goto_ratio < 0.5%` trên bộ test `-O0/-O2`, **0** nhân bản khối `> 2×`, `emulate_equivalence == 100%`.

### BU-02 — Java 17–21, Android DEX Sâu, Đảo Tối ưu R8 & Ánh xạ Deobfuscation
- **Nguồn học:** `skylot/jadx` (`Apache-2.0`), `leibnitz27/cfr` (`MIT`), `JetBrains/fernflower` (`Apache-2.0`), `MG1937/ASC` (`Apache-2.0`), `Col-E/Recaf` (`MIT`), ý tưởng `Luyten`.
- **Tệp tác động:** [jvm_java_ast.rs](../src/jvm_java_ast.rs), [jvm_dynamic.rs](../src/jvm_dynamic.rs), [dalvik_java.rs](../src/dalvik_java.rs), [kotlin_ast.rs](../src/kotlin_ast.rs), [dex_sweep.rs](../src/dex_sweep.rs).
- **Thiết kế:**
  - **`invokedynamic` & Sugar Java 9–21:** Gập `StringConcatFactory.makeConcatWithConstants` thành phép cộng `+`; `LambdaMetafactory` thành `(a, b) -> ...` hoặc `Class::method`; nhận diện `record` (từ `extends java.lang.Record` + `ObjectMethods.bootstrap`), `sealed` (`PermittedSubclasses`), `try-with-resources` (`addSuppressed`), `switch` trên `enum` (`$SwitchMap$`) và `switch` 2 pha trên `String.hashCode()`.
  - **Làm sạch Synthetic:** Ẩn `ACC_BRIDGE | ACC_SYNTHETIC`, gập trường `this$0` khi truy cập outer class, dọn autoboxing thừa (`Integer.valueOf(x).intValue() → x`).
  - **Kotlin 1.x–2.x:** Gập hàm `$default(arg0, ..., mask, marker)` về tham số mặc định; un-lower `ContinuationImpl.invokeSuspend` thành `suspend fun` có `if/when/try` thay vì máy trạng thái `label = N`.
  - **Tốc độ kiểu ASC (Zero-Inflation Parallel Index):** Thay vì dựng chỉ mục toàn bộ APK vào RAM, quét song song header từng `DexFile` theo lát class được yêu cầu và tận dụng tối ưu chuẩn của R8 (constructor merging, staticized methods). Mục tiêu: APK `~380 MB` xong trong `< 4s` cho chế độ `--app-only` / `--class`.
  - **Deobfuscation & Định danh An toàn:** Thêm `--mapping <proguard.txt|jobf>` (2 chiều, xuất lại `.jobf` khi người dùng đổi tên ở Studio) và bộ chuẩn hóa định danh cấm (`do`, `if`, ký tự rỗng/Unicode lookalike) dựa trên `src/ident.rs`.
- **Lệnh CLI mới / mở rộng:** `cuts dex-java --mapping <file> --normalize-names`, `cuts jvm-java --target-version 21`.

### BU-03 — Kiểm toán API-Chain / Taint Android, Xuất Dự án APK & Trình đọc ART (`ODEX`/`VDEX`/`OAT`)
- **Nguồn học:** `charles2gan/GDA-android-reversing-Tool` (`Apache-2.0`), luồng `Apktool` (`Apache-2.0`).
- **Tệp tác động:** tạo mới `src/android_vuln_taint.rs`, tạo mới `src/android_art.rs`; mở rộng [android_resources.rs](../src/android_resources.rs), [android_axml.rs](../src/android_axml.rs), [main.rs](../src/main.rs).
- **Thiết kế:**
  - `pub struct AndroidFinding { rule_id, severity, cwe, source_method, sink_method, call_chain: Vec<String>, evidence_va_or_idx, confidence }`
  - **PathSolver tĩnh xuyên phương thức (bounded DFS depth `<= 6`):** Dò chuỗi `Source` (IMEI/AndroidId/Location/Clipboard/SMS/Intent extras) → `Sink` (HTTP/Socket/Log/WebView `loadUrl`/`addJavascriptInterface`/SQL rawQuery/SharedPreferences không mã hóa/PendingIntent mutable/`TrustManager` bỏ qua chứng chỉ).
  - **`cuts apk-project-unpack <apk|xapk> -o <dir>`:** Xuất `AndroidManifest.xml`, `res/values/strings.xml`, `res/values/ids.xml`, `res/layout/*.xml` (đã giải tên `0x7f...` qua `resources.arsc`) và mã Java/Kotlin/Smali theo cây chuẩn Gradle/Android.
  - **`src/android_art.rs`:** Đọc container `oat\n`, `vdex` (`010..027`), và `dey\n` (ODEX) để trích xuất toàn bộ `classes*.dex` nhúng, nối thẳng vào `dalvik_java.rs`.
- **Lệnh CLI mới:** `cuts android-audit <apk|xapk|odex|vdex>`, `cuts apk-project-unpack <apk|xapk> -o <dir>`.

### BU-04 — `.NET CIL` High-Level C# Sugar & Xuất Dự án `.csproj` / Source Map
- **Nguồn học:** `icsharpcode/ILSpy` (`MIT`). Phối hợp trực tiếp với `W16-05` (`src/dotnet_bundle.rs` Single-File & NativeAOT `.NET 8/9`).
- **Tệp tác động:** [csharp_ast.rs](../src/csharp_ast.rs), [clr.rs](../src/clr.rs).
- **Thiết kế:**
  - Un-lower lớp compiler-generated mang `[AsyncStateMachine]` / `IAsyncStateMachine.MoveNext()` → `async Task<T> ... await ...` (dò `<>1__state` và `TaskAwaiter<T>.GetResult()`).
  - Un-lower `IEnumerator<T>.MoveNext()` (`<>2__current`) → `yield return` / `yield break`.
  - Khôi phục `using (...)`, `lock (...)` (`Monitor.Enter`/`Exit` trong `try/finally`), `foreach`, sự kiện `add_`/`remove_` → `event`, `??` / `?.`, pattern `switch`, và biểu thức LINQ (`Where`/`Select`).
  - Sinh tệp `.csproj` kèm bảng ánh xạ dòng (source-line map JSON để `cuts studio` và Portable PDB khớp dòng).

### BU-05 — Unity IL2CPP Semantic Lifter Đa Kiến trúc (kể cả WebGL `.wasm`)
- **Nguồn học:** `SamboyCoding/Cpp2IL` (`MIT`), `ningengit/il2cppStudio` (`MIT`). Phối hợp trực tiếp với `W16-07`.
- **Tệp tác động:** [il2cpp.rs](../src/il2cpp.rs), [csharp_ast.rs](../src/csharp_ast.rs), [unity_webgl.rs](../src/unity_webgl.rs), [studio_server.rs](../src/studio_server.rs).
- **Thiết kế:**
  - Dựng tầng trung gian độc lập tập lệnh (`Il2CppSemanticOp`) dùng chung cho **`x86_64`, `ARM64`, `ARM32`**, và mở cầu nối sang **WebGL `.wasm`** (`wasm::*` → `CodeRegistration` / `MetadataRegistration` trong vùng data tuyến tính).
  - Giải đầy đủ `g_MetadataUsages` (`MethodInfo*`, `Il2CppClass*`, `StringLiteral*`) và bảng RGCTX generic (`Il2CppCodeGenModule`) → viết lại thành `this.GetComponent<MeshFilter>()`, ẩn hoàn toàn card-table write barrier và init flag `!(g & 1)`.
  - Giải nén **Custom Attributes** từ `global-metadata.dat` (`v24..=v39`: `customAttributeGenerators` / `attributeDataRange`) để khôi phục `[SerializeField]`, `[Header("...")]`, `[Range(a, b)]`, `[DllImport("...")]`.
  - Sinh dự án `Assembly-CSharp.csproj` stub sạch và nối chéo `MonoBehaviour` script GUID với dữ liệu Scene/Prefab (`unity_scene.rs`) trong `cuts studio`.

### BU-06 — Python `2.7 → 3.14` AST Đệ quy & Bung Dự án PyInstaller 1-Chạm
- **Nguồn học:** Đặc tả công khai CPython `2.7`–`3.14` (clean-room, **0** mã GPL từ `pycdc` / **0** mã từ `correiaa/Python-Decompiler`).
- **Tệp tác động:** tạo mới `src/python_ast.rs`; mở rộng [pyc.rs](../src/pyc.rs), [pyc_ops.rs](../src/pyc_ops.rs), [pyinstaller.rs](../src/pyinstaller.rs), [main.rs](../src/main.rs).
- **Thiết kế:**
  - Nâng cấp từ `pyc_pseudocode.rs` (phẳng, tham chiếu `code#N`) lên AST đệ quy (`PyModule` → `PyStmt` → `PyExpr`) xuất mã `.py` hợp cú pháp:
    - Bổ sung bảng magic & opcode **Python 2.7** (song song với `3.6–3.14` hiện có).
    - Tự nhúng trực tiếp thân `def` / `async def` / `class` / `@decorator` lồng nhau từ `co_consts`.
    - Khôi phục `list`/`dict`/`set`/generator comprehension, f-string (`FORMAT_VALUE` + `BUILD_STRING`), walrus `:=`, và **`match/case`** (Python `3.10+`).
    - Giải mã bảng **`co_exceptiontable`** (Python `3.11–3.14`) thành `try / except / else / finally` & `with` chính xác và bỏ qua `CACHE` inline slots (`PRECALL`/`CALL`/`KW_NAMES`).
  - **`cuts pyinstaller-unpack <app.exe> --decompile -o <dir>`:** Bung `CArchive` + `PYZ` (tự tổng hợp header `.pyc` theo `pyc_magic_hex`), tách rõ thư mục `app/` và `stdlib_skipped/`, xuất cây `.py` hoàn chỉnh + manifest JSON.

### BU-07 — Flash SWF `ZWS`/Timeline/Dual-VM, Luau `v3–v6` Lens & `SemanticPatchRecipe`
- **Nguồn học:** `XcilGin/afdec` (`MIT`), đặc tả mở Adobe SWF v19 (0 mã GPL từ `jpexs`), đặc tả mở Luau MIT (0 mã từ `luau-bytecode-lens`), ý tưởng micro-patch từ `Recaf` (`MIT`).
- **Tệp tác động:** [swf.rs](../src/swf.rs), [game_vm_extra.rs](../src/game_vm_extra.rs), tạo mới `src/semantic_patch.rs`.
- **Thiết kế:**
  1. **SWF `ZWS` (thắng nhanh ở `v1.3`):** Thay `bail!` tại [swf.rs](../src/swf.rs#L180) bằng lời gọi tái dùng **`crate::pbzx_xz::decode_raw_lzma`** (`0` crate mới! đọc `5` byte LZMA properties `(lc, lp, pb)` + `4` byte `compressed_len` + `uncompressed_len = u32::from_le_bytes(&raw[4..8]) - 8`). Bổ sung xuất `DefineSprite` timeline JSON, `DefineText`/`DefineEditText`, `DefineFont2/3`, và cô lập `@raw_avm` cho nhánh bytecode obfuscated.
  2. **Luau `v3–v6` Deep Lens:** Bổ sung gập `LOP_FASTCALL*` (`math.floor`, `vector.create`, `bit32.*`), hằng `Vector3`, phân cấp proto/closure/upvalue, đổi tên thanh ghi theo vòng đời SSA (`v0..vN` → tên theo ngữ cảnh), và cờ `--verify-roundtrip` kiểm tra nhất quán CFG.
  3. **`SemanticPatchRecipe` (`src/semantic_patch.rs`):** Lưu bản vá bằng neo chữ ký bền vững (hash hàm + chuỗi hằng + call signature) thay vì offset byte cứng → tái áp dụng an toàn sau khi game/app cập nhật phiên bản (`cuts patch-recipe export|apply`).

### BU-08 — Thang Chấm Tương đương 6 Bậc (`check-rebuild --why`) & Game Tape Tất định
- **Nguồn học:** `mrtitanic777/CodeBreaker` (`Apache-2.0`), `erkamyaman/rea-games` (`MIT`).
- **Tệp tác động:** [verify_equivalence.rs](../src/verify_equivalence.rs), [behavioral_twin.rs](../src/behavioral_twin.rs), [adversarial_ledger.rs](../src/adversarial_ledger.rs), tạo mới `src/game_tape.rs`.
- **Thiết kế:**
  - **`cuts check-rebuild <binary> <rebuilt_dir> [--why]`:** Hợp nhất `crt_locator`, `verify_syntax`, `verify_equivalence` thành 6 hạng minh bạch:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RebuildGrade {
    Verified,       // Biên dịch sạch & khớp 100% vector mạnh (edge + PRNG)
    Weak,           // Không lệch nhưng độ phủ nhánh/đầu vào còn mỏng
    Unverified,     // Có khác biệt -> `--why` gom nhóm nguyên nhân gốc
    DoesNotCompile, // Chưa qua trình biên dịch / bộ phân tích cú pháp
    NoSource,       // Chưa tái tạo được thân hàm
    Library,        // Nhận diện là mã compiler/CRT/OSS (không phải logic app)
}
```

  - **`cuts game-tape-verify <cases.json> --runner <cmd>`:** Đọc kịch bản `{ seed, rng_tape, inputs, expected_states }`, chạy bản dựng lại tất định trên stdin/stdout JSON, báo chính xác `(first_divergence_frame, field_path, expected, actual)` và `tape_consumed == rng_tape.len()`; kèm xuất khung `GAME_SPEC.md` ghi rõ quy tắc frame, hằng số và hành vi biên.

### BU-09 — Kiểm tra AI/ML Model (`GGUF`/`safetensors`/`TFLite`), Rust `.dep-v0` SBOM & Compiler Fingerprint v2
- **Nguồn học:** `mytechnotalent/rea` (`MIT`, Safe Rust), `avast/retdec` (`MIT`).
- **Tệp tác động:** tạo mới `src/ai_model_inspect.rs`; mở rộng [malware_triage.rs](../src/malware_triage.rs), [libsig.rs](../src/libsig.rs), [oss_resolver.rs](../src/oss_resolver.rs), [app_dossier.rs](../src/app_dossier.rs).
- **Thiết kế:**
  - **`cuts model-inspect <file|apk|exe>`:**
    - `GGUF` (`b"GGUF"`, `v1–v3`): metadata KV (kiến trúc, context length, quantization), danh sách tensor, tổng số tham số.
    - `safetensors`: giới hạn JSON header `<= 64 MiB`, liệt kê `dtype`, `shape`, ước tính tham số và phát hiện offset chồng lấn.
    - `TFLite` (`b"TFL3"`): kiểm kê danh sách toán tử (operators) & input/output tensor shapes (tái dùng [flatbuffers_recover.rs](../src/flatbuffers_recover.rs)).
    - **Quét tĩnh Pickle (`.pkl`/`.pt`):** Duyệt opcode giao thức `0–5` **0 thực thi mã**, gắn cờ nghiêm trọng nếu gặp `GLOBAL`/`STACK_GLOBAL`/`REDUCE`/`INST`/`BUILD` gọi module nguy hiểm (`os`, `posix`, `subprocess`, `builtins.eval`).
  - **SBOM Nhúng (`.dep-v0` & Go `buildinfo`):** Giải nén section `.dep-v0` (`cargo-auditable` zlib JSON) trong PE/ELF/Mach-O và metadata module Go → xuất `sbom-cyclonedx.json`, đồng thời tự động nạp tên crate + chữ ký UI/OSS (bao gồm `ReaLTaiizor`!) vào bộ lọc `oss_resolver.rs`.
  - **RetDec-style Compiler/ABI Fingerprint v2:** Bổ sung bảng nhận diện chi tiết version MSVC/MinGW/Clang/GCC/Delphi/Watcom/Borland vào `malware_triage.rs` & `app_dossier.rs` (kèm bằng chứng section/prologue).

### BU-10 — Mở rộng Hệ Game Di sản: Xbox 360 (`XEX2` PowerPC) & XNA/MonoGame (`XNB`)
- **Nguồn học:** `mrtitanic777/CodeBreaker` (`Apache-2.0`) và đặc tả định dạng mở XNB/XEX2.
- **Tệp tác động:** tạo mới `src/xex2.rs`, tạo mới `src/xna_xnb.rs`; tái dùng [power.rs](../src/power.rs) / [power_ir.rs](../src/power_ir.rs) & [xbe.rs](../src/xbe.rs).
- **Thiết kế:**
  - `src/xex2.rs`: Phân tích header `XEX2`, bảng `OptionalHeader` (base address, entry point, import libs, TLS, file format compression flags). Nếu container **không** mã hóa DRM (hoặc đã ở dạng uncompressed dev build), trích ảnh PE bên trong đưa thẳng vào `power_ir.rs`; nếu bị mã hóa bán lẻ → trả `status: "encrypted"` sạch (0 phá khóa).
  - `src/xna_xnb.rs`: Giải header `XNBw`/`XNBm`/`XNBx`, giải nén `LZX` / `LZ4` (bounded), chuyển `Texture2D` → `.png`, `SoundEffect` → `.wav`, `SpriteFont` → `.json` + atlas `.png`.

### BU-11 — Engine Truy vấn AI Siêu Tiết kiệm Token (`cuts ai-query`), Warm Daemon & Agent Skill
- **Nguồn học:** `mxym/Decompiler_for_ai` (`Apache-2.0`), `morluto/rea` (`MIT`), `JoasASantos/REA-Prompts` (`MIT`), ý tưởng warm daemon của `hitori-chan/rda` (0 mã GPL).
- **Tệp tác động:** tạo mới `src/ai_query.rs`; mở rộng [cuts-mcp.rs](../src/bin/cuts-mcp.rs) & [main.rs](../src/main.rs); tạo mới `integrations/cuts-agent-skill/SKILL.md`.
- **Thiết kế:**
  - **Cú pháp truy vấn phẫu thuật (`cuts ai-query <target> "<expr>"`):**
    - `explain caller:0x2040,2` → trả disassembly gốc + 1 đoạn C/AST ngắn gọn quanh điểm gọi thứ 2.
    - `origin caller:0x2040,2,rdx` → lần ngược nguồn gốc thanh ghi đối số (kết nối `src/decompile/origin.rs`).
    - `guards 0x186a 3` → chỉ liệt kê các điều kiện nhánh dẫn tới `0x186a` (độ sâu `3`).
    - `field-writes TypeName+0x48` / `vtable 0x...` → liệt kê điểm ghi member & khe vtable.
    - Handle ngắn `@1`, `@2` trong phiên ấm (`cuts daemon` / bộ đệm LRU của `cuts-mcp`) để AI không phải lặp lại phân tích tệp lớn.
  - **`EvidenceEnvelope` bắt buộc cho mọi kết quả:**

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceEnvelope {
    pub tool: String,
    pub target_sha256: String,
    pub address_or_id: String,
    pub file_offset: Option<u64>,
    pub confidence: f32, // 0.0..=1.0
    pub summary_lines: Vec<String>,
    pub unknowns: Vec<String>,
}
```

  - **`integrations/cuts-agent-skill/SKILL.md`:** Bộ playbook 1-tính-năng (đã chuẩn hóa theo `cuts` CLI/MCP) cho phép cài nhanh vào Antigravity, Claude Code, Codex hoặc Gemini CLI.

### BU-12 — `cuts studio` 4-Pane Synchronized Explorer & Live Retype Workbench
- **Nguồn học:** `decompiler-explorer/decompiler-explorer` (`MIT`), `LoafyHehe/ByteLab-Decompiler` (`MIT`), ý tưởng tab & đồng bộ dòng từ `bytecode-viewer` / `jd-gui` (0 mã GPL), live retype từ `rda` / `Recaf`.
- **Tệp tác động:** [studio_server.rs](../src/studio_server.rs).
- **Thiết kế:**
  - Chế độ **Split-View 4 Khung đồng bộ dòng** (tắt/bật từng khung, vẫn chạy offline qua `file:///` hoặc `http://localhost:...` 0 CDN):
    1. `Disassembly / Bytecode` (`x86_64`/`ARM64`/`ARM32`/`DEX`/`CIL`/`PYC`/`AVM`/`Luau`)
    2. `SSA / HIR`
    3. `Clean C / C++17`
    4. `Native Language AST` (`C#` / `Java` / `Kotlin` / `Python` / `Rust` / `Go` / `Swift`)
  - Rê/nhấn bất kỳ token hoặc dòng nào → tô sáng đồng thời cùng địa chỉ / `OriginId` trên mọi khung.
  - **Live Retype API (`POST /api/retype`):** Đổi tên biến/hàm, gán kiểu struct/field offset ngay trên UI → tái kết xuất riêng hàm đó trong `< 50 ms` và lưu bền vào `diagnostics/studio-annotations.json` (có thể xuất lại `.jobf` / header C).
  - Thêm thẻ **AI Models / SBOM / Android Audit / Rebuild Grade** trực tiếp vào thanh điều hướng Studio.

---

## 3B. Kiểm toán Đợt 2: 47 Kho GitHub Mở Rộng (Tổng cộng 82 Kho) & 8 Trụ cột Bổ sung (`BU-13 → BU-20`)

### 3B.1 Ma trận Bản quyền Đợt 2 (Tường lửa Clean-Room `Apache-2.0`)

Toàn bộ 47 kho duy nhất trong đợt 2 (sau khi gộp các URL trùng lặp) được phân loại nghiêm ngặt: **tuyệt đối 0 sao chép mã** từ nhóm copyleft / không rõ giấy phép (`GPL`, `LGPL`, `AGPL`, `wxWindows`, `UNKNOWN`).

| Nhóm giấy phép | Kho GitHub (47 kho duy nhất) | Quy tắc tiếp thu |
| :--- | :--- | :--- |
| **`MIT` / `Apache-2.0` / `BSD` / `CC0` (cho phép học kiến trúc & đặc tả công khai)** | `mrexodia/ida-pro-mcp` (`MIT`), `LaurieWired/GhidraMCP` (`Apache-2.0`), `bethington/ghidra-mcp` (`Apache-2.0`), `zinja-coder/jadx-ai-mcp` (`Apache-2.0`), `zhaoxuya520/reverse-skill` (`MIT`), `aicodeking/leanrea` (`MIT`), `albertan017/LLM4Decompile` (`MIT`), `zhuyansen/awesome-ai-reverse-engineering` (`CC0-1.0`), `NationalSecurityAgency/ghidra` (`Apache-2.0`), `angr/angr` (`BSD`), `angr/angr-management` (`BSD`), `EpicGames/raddebugger` (`MIT`), `kidoz/sleuthre` (`MIT`), `mandiant/GoReSym` (`MIT`), `iBotPeaches/Apktool` (`Apache-2.0`), `worawit/blutter` (`MIT`), `Vineflower/vineflower` (`Apache-2.0`), `java-deobfuscator/deobfuscator` (`Apache-2.0`), `Washi1337/AsmResolver` (`MIT`), `j4k0xb/webcrack` (`MIT`), `Perfare/Il2CppDumper` (`MIT`), `Perfare/Zygisk-Il2CppDumper` (`MIT`), `UE4SS-RE/RE-UE4SS` (`MIT`), `fission-systems/Fission` (`Apache-2.0`), `binsync/binsync` (`BSD`), `Vector35/binaryninja-api` (`MIT`), `borzacchiello/seninja` (`BSD`) | Chỉ học kiến trúc, giao thức JSON/TOML, heuristic nhận diện cấu trúc nhị phân và đặc tả định dạng mở; viết lại clean-room 100% safe Rust (`unsafe_code = "deny"`, 0 crate mới). |
| **`GPL` / `LGPL` / `AGPL` / `wxWindows` / `UNKNOWN` (cấm sao chép mã 100%)** | `x64dbg/x64dbg` (`GPL`), `Wasdubya/x64dbgMCP` (`GPL`), `radareorg/radare2` (`UNKNOWN`), `rizinorg/cutter` (`GPL`), `WerWolv/ImHex` (`GPL`), `goretk/redress` (`AGPL`), `frida/frida` (`wxWindows`), `sensepost/objection` (`GPL`), `Impact-I/reFlutter` (`GPL`), `Androguard/androguard` (`UNKNOWN`), `GraxCode/threadtear` (`GPL`), `dnSpyEx/dnSpy` (`GPL`), `syssec-utd/pylingual` (`GPL`), `AssetRipper/AssetRipper` (`GPL`), `rizinorg/rz-ghidra` (`LGPL`), `radareorg/iaito` (`GPL`), `revng/revng` (`GPL`), `redasm-dev/redasm` (`GPL`), `uxmal/reko` (`GPL`), `fosdickio/binary_ninja_mcp` (`GPL`) | **0 dòng mã / 0 bản dịch mã.** Chỉ dùng để tham chiếu khái niệm UX/đầu ra (ví dụ: template struct JSON độc lập lấy cảm hứng từ trình soi hex, kiểm kê tĩnh Flutter MASVS, xuất script trace chỉ đọc). |

### 3B.2 Tám Trụ cột Nâng cấp Đợt 2 (`BU-13 → BU-20`, hoàn toàn phòng thủ)

- **`BU-13` — JS Bundle Unpacker & Deobfuscator (`src/js_deobf_unpack.rs`, CLI `cuts js-webcrack`, MCP `js_webcrack`):**
  - Chưng cất từ `j4k0xb/webcrack` (`MIT`). Giải escape `\xHH` / `\uHHHH` an toàn trong chuỗi, rút gọn `!0`/`!1` → `true`/`false` theo ranh giới token, gập bảng chuỗi `var|const|let _0x... = [...]` và hàm bọc chỉ số đơn giản `_0xFn(0x1)`, tách module `webpack` / `browserify` / `vite_rollup` (giới hạn `64 MiB`).
- **`BU-14` — Deep Stripped Go Symbol, BuildInfo & Type Extractor (`src/go_resym.rs`, CLI `cuts go-resym`, MCP `go_resym`):**
  - Chưng cất từ `mandiant/GoReSym` (`MIT`). Đọc `\xff Go buildinf:` + khối `modinfo`, hỗ trợ `pclntab` Go 1.2–1.24 (`0xfffffffb`, `0xfffffffa`, `0xfffffff0`, `0xfffffff1`), phân loại hàm `user` / `stdlib` / `runtime` / `vendor_or_dep`, và quét `go:itab.*` / `type:*` / `rtype`.
- **`BU-15` — Flutter/Dart AOT Security & MASVS Inventory Auditor (`src/flutter_audit.rs`, CLI `cuts flutter-audit`, MCP `flutter_audit`):**
  - Clean-room từ tài liệu mở Flutter/Dart SDK BSD và kiến trúc `worawit/blutter` (`MIT`); **không** tạo bypass SSL/root. Kiểm kê commit engine, phiên bản Dart SDK, snapshot magic (`0xdcdcf5f5`), ký hiệu `_kDart*Snapshot*`, vị trí file nguồn BoringSSL (`x509.cc`, `ssl_x509.cc`, `handshake.cc`, `tls13_client.cc`), package URI, `MethodChannel` và endpoint.
- **`BU-16` — Unreal Engine 4/5 `FNamePool` Scanner & C++ SDK Dumper (`src/ue_sdk_gen.rs`, CLI `cuts ue-sdk-dump`, MCP `ue_sdk_dump`):**
  - Chưng cất từ `UE4SS-RE/RE-UE4SS` (`MIT`). Nhận diện phiên bản `++UE4+Release-` / `++UE5+Release-` (UTF-8 & UTF-16LE), quét chuỗi bản ghi `FNamePool` (header 2 byte `len = hdr >> 6`, `is_wide = hdr & 1`), thu thập gói `/Script/<Module>` cùng lớp/property phản chiếu và xuất `SDK/ue_schema.json` + `SDK/UnrealSDK.hpp`.
- **`BU-17` — Universal `Il2CppDumper`-Compatible Bundle Exporter (mở rộng `src/il2cpp.rs`, CLI `cuts il2cpp-dump`):**
  - Chưng cất từ `Perfare/Il2CppDumper` (`MIT`) và `Perfare/Zygisk-Il2CppDumper` (`MIT`). Chuẩn hóa `image_base_override` cho binary dump từ RAM và xuất bộ 3 chuẩn `script.json`, `il2cpp.h`, `dump.cs` tương thích trực tiếp IDA/Ghidra/Binary Ninja/`cuts`.
- **`BU-18` — BinSync Cross-Decompiler Sync (`src/binsync_io.rs`) & Declarative Hex Struct Evaluator (`src/hex_pattern.rs`):**
  - `cuts binsync-export` / `cuts binsync-import` (chưng cất từ `binsync/binsync`, `BSD`): đọc/ghi TOML thuần Rust (`users/<user>/functions/<addr>.toml`, `structs/<name>.toml`, `comments.toml`) không thêm crate.
  - `cuts hex-struct <file> <schema.json>`: trình đánh giá struct nhị phân khai báo bằng JSON (clean-room, hỗ trợ `u8/i8/u16/i16/u32/i32/u64/i64/f32/f64`, endian `le`/`be`, `ascii[N]`, `cstr`, `utf16le[N]`, `bytes[N]`, mảng động có giới hạn `4096`, đối chiếu `expected_hex`).
- **`BU-19` — DEX Obfuscator Auditor & Resilient .NET `#-` / Pointer-Table Reader (mở rộng `src/dalvik_java.rs` & `src/csharp_ast.rs`):**
  - Chưng cất từ `java-deobfuscator/deobfuscator` (`Apache-2.0`), `Vineflower/vineflower` (`Apache-2.0`) và `Washi1337/AsmResolver` (`MIT`). Phát hiện dấu hiệu `R8/ProGuard`, `DexGuard`, `Allatori`, `Stringer`, `DashO`, `Zelix KlassMaster`, `LSParanoid`, packer DEX + gập mảng ký tự tĩnh `FillArrayData`; gia cố `CliHeaps::parse` chống header stream 0-byte giả và giải gián tiếp qua `FieldPtr` (`0x03`), `MethodPtr` (`0x05`), `ParamPtr` (`0x07`).
- **`BU-20` — Read-Only Diagnostic Trace Script Synthesizer (`src/trace_gen.rs`, CLI `cuts trace-gen`), MCP Parity & Compact Playbook (`SKILL.md`):**
  - **Chỉ sinh script ghi log đọc (`onEnter` / breakpoint log)** cho `frida-log`, `gdb-py`, `lldb-py`, `x64dbg-txt` — **0** sửa bộ nhớ, **0** ghi đè giá trị trả về, **0** bypass bảo mật.
  - Chuẩn hóa playbook `integrations/cuts-agent-skill/SKILL.md` theo phong cách gọn `< 8 KB` của `aicodeking/leanrea` (`MIT`) + `zhaoxuya520/reverse-skill` (`MIT`) và mở rộng catalog `Big Update 2.0` trong `cuts studio`.

---

## 4. Lộ trình Hợp nhất Big Update (`v1.3 → v2.0`)

| Phiên bản | Phạm vi hợp nhất | Cổng nghiệm thu bắt buộc (`Definition of Done`) |
| :---: | :--- | :--- |
| **`v1.3`** | Toàn bộ **Wave 16** (`W16-01..W16-14`) **+ 2 thắng nhanh:** `BU-07a` (`ZWS` SWF LZMA) & `BU-09a` (`GGUF`/`safetensors`/`.dep-v0` SBOM + lọc `ReaLTaiizor`) | `cargo fmt --check`, `cargo check --offline --all-targets` (`-D warnings`), `cargo test` xanh 100%, `swf` đọc được fixture `ZWS`, `model-inspect` đọc được fixture `GGUF`/`safetensors`/Pickle độc hại giả lập, `publication_check.py --no-gz` = `0` findings. |
| **`v1.4`** | Chiều sâu ngôn ngữ: **`BU-02`** (Java 21/Kotlin/R8/ProGuard) · **`BU-04`** (.NET async/yield/LINQ/`.csproj`) · **`BU-05`** (IL2CPP `ISIL` + WebGL `.wasm` + Attributes) · **`BU-06`** (Python `2.7–3.14` AST + PyInstaller 1-chạm) | Compile test với `javac`, `csc`/parser C#, `python -m py_compile` trên fixture synthetic; APK `~380 MB` truy vấn `--class` `< 4s`; `csharp-ast` khôi phục `[SerializeField]` & generic calls. |
| **`v1.5`** | Chất lượng mã & bảo mật ứng dụng: **`BU-01`** (`DREAM++` Boolean/Goto-free) · **`BU-03`** (Android PathSolver/Vuln/`apk-project-unpack`/`ODEX`/`VDEX`/`OAT`) · **`BU-07b/c`** (SWF timeline + Luau lens + `SemanticPatchRecipe`) · **`BU-10`** (`XEX2`/`XNB`) | `goto_ratio < 0.5%` và `emulate_equivalence == 100%`; `android-audit` bắt đủ rule synthetic (WebView/Intent/TLS/Privacy); `patch-recipe` áp lại đúng sau khi dịch chuyển offset. |
| **`v2.0`** | Hệ sinh thái AI-Native & Workbench: **`BU-08`** (6-tier `check-rebuild --why` + `game-tape-verify`) · **`BU-09b`** (Compiler Fingerprint v2) · **`BU-11`** (`ai-query` + warm daemon + `SKILL.md`) · **`BU-12`** (`cuts studio` 4-Pane Explorer + Live Retype) · **Đợt 2 (`BU-13..BU-20`):** `js-webcrack`, `go-resym`, `flutter-audit`, `ue-sdk-dump`, `il2cpp-dump`, `binsync-export`/`import`, `hex-struct`, `dex-obf-audit`, `trace-gen` | `check-rebuild --why` chấm đúng cả 6 hạng; `game-tape-verify` chỉ đúng frame/field lệch đầu tiên; `ai-query` trả <= 20 dòng kèm `EvidenceEnvelope`; `tests/big_update_v2.rs` xanh 100% cho `W16 + BU-01..BU-20`; `SKILL.md` < 8 KB; `studio` export HTML offline hoạt động đầy đủ 0 CDN. |

---

## 5. An toàn, Bằng chứng & Quy tắc Phát hành

1. **Không** lưu mã độc thật, mẫu thương mại, khóa bản quyền hay mật khẩu vào repository; mọi fixture nằm trong `tests/` đều là **synthetic**.
2. Giữ nguyên `Cargo.lock` tối giản (`--offline`), không thêm crate copyleft hay gọi mạng trong core; mọi bổ sung dữ liệu chữ ký đều ghi rõ giấy phép tương thích `Apache-2.0` trong `NOTICE`.
3. Sau mỗi đợt (`v1.3`..`v2.0`), bắt buộc chạy `python -X utf8 scripts/publication_check.py --no-gz` và rebuild `target/release/cuts.exe` đồng bộ với commit `HEAD`.
