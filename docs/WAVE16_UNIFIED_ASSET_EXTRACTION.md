# Wave 16 — Unified Asset Extraction

> **Trạng thái:** đang triển khai theo yêu cầu người dùng ngày 2026-12-28; các tiêu chí nghiệm thu chưa mặc nhiên đạt.  
> **Đối chiếu:** 2026-12-28.  
> **Mục tiêu lõi:** một lệnh `cuts asset-extract <input> --output <dir>` đọc asset offline từ APK/XAPK/APKS, Unity bundle và pack CDS đã có trên đĩa; ghi đầy đủ asset xuất được và lý do asset còn thiếu.

## 0. Baseline, phạm vi và nguồn số liệu

Có **7 hạng mục P0–P6** (bảng yêu cầu gọi là “6 hạng mục” nhưng liệt kê 7). Cuts hiện đã có `unityfs`, `unity-assets`, `unity-html5-kit`, `mobile-assets`, `blk-unpack`, `fgui-unpack`, `mobile-game-kit` và `VirtualSplitContainer` đọc split APK/XAPK. `src/unity_media.rs` đã xuất Texture2D, Sprite, AudioClip, TextAsset, Font và Mesh; `src/mobile_game_kit.rs` đã gọi nhiều decoder. Vì vậy P0–P2 là **nâng độ phủ, parity, raw-copy và điều phối**, không phải xây parser từ số không.

**Xung đột phạm vi:** [WAVE16_CORPUS_AUDIT_AND_MASTER_UPGRADE_SPEC.md](WAVE16_CORPUS_AUDIT_AND_MASTER_UPGRADE_SPEC.md) đặt core offline và không giải mã `PLXE`/vượt bảo vệ bản quyền. Yêu cầu phát triển P0–P6 sau tài liệu đó đã mở rộng phạm vi công việc. P3b (mạng), P4 (manifest mã hóa), P5 (inject/re-sign) và P6 bypass vẫn được đo và báo cáo riêng; không coi chúng hoàn thành chỉ vì CLI đã được thêm. Corpus/fixture cần có quyền sử dụng trước khi chạy kiểm thử thay đổi APK hoặc tải CDN.

**Nguồn:** corpus `E:\DECOMPILER\Game\1\`, đặc biệt `ASSET_EXTRACTION_PLAYBOOK.md` cùng output `<game>/HTML5_Game/assets/full`; [CUTS_WAVE14_GAME_EXTRACTION_UPGRADE_SPEC.md](CUTS_WAVE14_GAME_EXTRACTION_UPGRADE_SPEC.md), [PLAYRIX_CDS_BLK_PLXE_FINDINGS.md](PLAYRIX_CDS_BLK_PLXE_FINDINGS.md), và mã hiện tại. Các số dưới đây là **pipeline tham chiếu hoặc phân tích trước**, không phải kết quả của Cuts Wave 16. Mỗi lần so sánh lại phải lưu SHA-256 XAPK, version game/Cuts, cờ `--limit`, report JSON và thời gian chạy.

| Game | Quan sát có nguồn | Nơi lưu asset / gap cần đo |
|---|---|---|
| Screwdom 3D 14.3.4 | `4,458` PNG trong `assets/full` = `649` Texture2D + `3,809` Sprite theo playbook; XAPK `608,708,980` B | `AddressablesAssetPack.apk` và `UnityDataAssetPack.apk`; đo parity Unity bundle |
| Cozy Repair 1.0.197 | `420` PNG, `52` GLB, `107` JSON, `104` TXT, `100` `.dec`; XAPK `277,339,929` B | Base APK + AssetPack/YPM; phải ghép cả hai |
| Block Craft 3D 4.20.2 | `2,012` PNG, `160` glTF, `194` OGG; XAPK `244,043,570` B | Base APK/Cocos/FairyGUI; giữ cả raw và decoded |
| Candy Crush Saga 1.342.2.4 | `789` **ảnh** = `645` WebP + `137` PNG + `7` JPG; `314` OGG; `6,677` config = `5,425` XML + `1,111` JSON + `141` CSV; XAPK `191,258,936` B | Base APK/King; các định dạng custom cần báo rõ |
| Homescapes 9.4.100 | Phân tích trước giải nén `3,790/3,790` BLK v3; hồ sơ game ghi `1,445` PLXE; XAPK `241,594,822` B | BLK trong APK và pack CDS đã tải |
| Gardenscapes 10.1.5 | Phân tích trước giải nén `996/996` BLK v3; hồ sơ game ghi `1,407` PLXE, `1,133` DDS supercompressed; XAPK `292,246,121` B | BLK trong APK, CDS đã tải, DDS `r2=0x04xx` |

**Sửa nhầm lẫn trong spec cũ:** Candy Crush có `789` ảnh tổng cộng, **không phải 789 WebP**. `BLK\x1a` v3 là **zstd**; magic `PLXE` có ít nhất hai biến thể: flags `0x00040004` bọc Zstd (11 font Homescapes đã giải tham chiếu), flags `0x00050005` của manifest vẫn chưa giải mã. `BLK` v4 phải báo riêng. DDS supercompression là một tầng sau BLK/zstd.

### Hợp đồng CLI chung

```text
cuts asset-extract <apk|xapk|apks|bundle|directory> --output DIR
  [--limit N] [--kind all|images|audio|models|config] [--json]
```

Đây là CLI **đề xuất**. Giữ các lệnh hiện có; gọi chung `VirtualSplitContainer`, `unity_media`, `mobile_game_assets`, FMOD/Wwise và `mobile_game_kit`. Không truy cập mạng, sửa APK hoặc thiết bị theo mặc định. Output ổn định: `textures/`, `sprites/`, `img/`, `audio/`, `models/`, `config/`, `raw/`, `report.json`.

Mỗi mục report có `source_container`, `virtual_path`, `kind`, `format`, `status` (`exported|raw_copied|partial|unsupported|encrypted|failed|skipped_limit`), `output_path` nếu có, byte count, SHA-256 nguồn/đích và `reason` khi chưa xuất. Tổng tách `found`, `attempted`, `exported`, `unsupported`, `failed`, `skipped_limit`; `--limit` không làm mất số `found`. Không báo `complete` khi đã thấy asset chưa xử lý mà không nêu lý do. Tên trùng dùng hậu tố ổn định từ virtual path/hash, không chỉ `_N` phụ thuộc thứ tự duyệt. Chặn ZIP path `..`, absolute path, symlink escape và giới hạn entry/byte/nested depth; chạy lại cùng input/cờ cho manifest cùng thứ tự/hash.

## P0 — Unity bundle extraction native: parity và coverage

**Hiện trạng:** `src/unity_fs.rs` đọc UnityFS; `src/unity_media.rs` đã parse/export các class cần thiết, kể cả từ split container. Gap là đo đủ Addressables corpus, PPtr/stream resource xuyên bundle, texture/audio format còn thiếu và các mục bị `--limit`/ưu tiên bundle che khuất. `MonoBehaviour` được xử lý một phần; không hứa dump đủ khi TypeTree vắng.

**Yêu cầu:**

1. Nhận `.bundle`, `.unity3d`, `.assets`, SerializedFile, XAPK; stream node và `.resS/.resource` có giới hạn bộ nhớ. Giữ provenance đến split/bundle/node/object path ID.
2. Xuất Texture2D → PNG khi hỗ trợ RGBA/RGB, BC/DXT, ETC, ASTC; Sprite → PNG đúng rect/rotation, kèm pivot/border metadata; TextAsset giữ raw bytes và suy luận extension; AudioClip xuất WAV/OGG/container native khi codec thực sự hỗ trợ; MonoBehaviour → JSON khi TypeTree đủ, còn lại `partial` kèm raw/type ID.
3. Report matrix `class_id × format × found/exported/unsupported`; tách Texture2D gốc khỏi Sprite cắt để không đếm trùng.

**Acceptance:** inventory đủ `1,276` bundle Screwdom theo playbook, đối chiếu `649` Texture2D + `3,809` Sprite tham chiếu. Mục tiêu `4,458` PNG hoặc report lý do cụ thể cho từng chênh lệch; so 10 mẫu cố định bằng kích thước và SHA-256 **pixel RGBA chuẩn hóa** (không đòi PNG byte-identical). Kiểm tra 11 AudioClip ở `scene_scenes_game_*.bundle` nêu trong Wave 14 bằng `found/exported/unsupported`; `0 audio` của UnityPy không chứng minh bundle không có audio. Fixture LZ4/LZMA, PPtr xuyên bundle, sprite quay 90°, truncated stream, TypeTree thiếu; zero panic.

## P2 — Generic APK asset extraction

**Hiện trạng:** `mobile-game-kit` thu nhiều loại asset, nhưng cần raw-copy đầy đủ, cây nguồn rõ ràng, và một report thống nhất. P2 có thể làm song song P0.

**Yêu cầu:** đọc base + split APK trong XAPK/APKS; copy lossless PNG/WebP/JPG, OGG/MP3/WAV/M4A/FLAC, glTF/GLB/FBX/OBJ, JSON/XML/CSV và font. File chưa phân loại nằm ở `raw/` với status. Dấu `.csb/.blu` gợi ý Cocos, `.knm/.ffm/.ffsb` gợi ý King; không coi phần mở rộng là bằng chứng duy nhất của engine. Gọi decoder hiện có khi hỗ trợ, file custom chưa hiểu ghi `unsupported` và giữ raw. Giữ UTF-8/path, case, CRC và tên trùng khác virtual path; ZIP CRC lỗi phải báo riêng chứ không lặng lẽ bỏ.

**Acceptance:** fixture APK/XAPK lồng nhau, traversal, collision, CRC. Trên Block Craft đối chiếu `2,012` PNG/`160` glTF/`194` OGG; trên Candy Crush đối chiếu `789` ảnh/`314` OGG/`6,677` config. Đây là mốc **coverage inventory**; file thiếu phải có `reason`. Raw copy có SHA-256 bằng entry nguồn.

## P1 — Unity Play Asset Delivery (PAD) reading

**Phụ thuộc:** P0 + P2. `VirtualSplitContainer` hiện đã đọc split APK; P1 chứng minh traversal/định tuyến end-to-end của `UnityDataAssetPack.apk`, `AddressablesAssetPack.apk`, base và `config.*.apk` trong một lần chạy.

**Yêu cầu:** đọc ZIP lồng không cần giải toàn XAPK ra đĩa; nhận pack bằng cấu trúc/magic cả khi tên lạ; giữ `split_name::entry_path`. `assets/aa/Android/*.bundle` đi qua P0, asset thường qua P2; JSON/catalog/lang giữ raw. Dedupe theo `(split, virtual_path, content_hash)`. Một pack lỗi không hủy run và phải báo rõ.

**Acceptance:** Screwdom/Cozy Repair chạy trực tiếp từ XAPK, report cho thấy base + AssetPack; tổng từng pack cộng đúng tổng chung. Fixture hai split cùng basename và bundle tham chiếu resource khác split.

## P3 — Playrix CDS pack download/unpack

### P3a — Pack đã tải, offline (phạm vi lõi)

**Evidence:** playbook ghi dạng `Updates/packs/installed/<pack>/<pack>-<hash>.zip`; Homescapes corpus có `cdn_dump`/`frida_work`. Chưa giả định mọi version có cùng layout.

**Yêu cầu:** `cuts cds-unpack <Updates-or-installed-dir|pack.zip> --output DIR` tìm ZIP, xác thực CRC/kích thước, giải nén an toàn; định tuyến WebP, XML/VSO/SWL, FMOD bank, mesh/skeleton, Lua qua P2/decoder hiện có. Giữ raw, report `pack_id`, ZIP hash, entry, status và conflict.

**Acceptance:** fixture hai pack cùng basename, ZIP CRC lỗi, traversal và pack hợp lệ; không ghi đè/không panic. Corpus `cdn_dump` kiểm tra theo manifest kiểm đếm tại lúc test, không bịa số pack làm ngưỡng.

### P3b — Tải từ manifest CDN (đề xuất mở rộng)

`cuts cds-download <manifest.json|manifest.plxe> --output DIR` dùng URL/pack ID/hash từ manifest. JSON đã giải sẵn hoạt động độc lập; đầu vào PLXE đi qua P4 khi P4 hoàn tất. Dùng HTTPS, host allowlist cấu hình, timeout/retry/rate limit, resume có kiểm tra hash/size, log URL/response, rồi gọi P3a. Không tự dò endpoint bằng brute force. Acceptance: mock server + fixture manifest; sau khi có P4, chạy trên corpus Playrix được phép và so hash/size pack với manifest. Mạng CDN live là test riêng ngoài CI lõi.

## P5 — Frida-gadget injection automation (đề xuất mở rộng)

**Yêu cầu:** `cuts inject-gadget <apk|xapk> --abi arm|arm64 --gadget <local.so> --signing-config <file> --output <xapk>` chọn đúng ABI, chèn `System.loadLibrary` vào Application xác định từ manifest, đóng gói script/config, rebuild/zipalign/sign toàn bộ split bằng **cùng** identity, xác minh chữ ký và install trên fixture. Ưu tiên gadget do người dùng cung cấp, ghi SHA-256/version; không tự tải khi chưa yêu cầu mạng. Không tự hạ `minSdkVersion` để ép thiết bị thiếu API.

**Gotchas bắt buộc kiểm:** `Java.use` sau attach VM (`Java.perform`/`performNow`); `Runtime.exec(String)` không qua shell (tách lệnh/argv); `Java.array(...)` không dùng `new`; Android scoped storage cần đường đích có quyền; `.so` với `extractNativeLibs=false` phải không nén/căn lề đúng hoặc đổi chính sách packaging có kiểm chứng; source chưa tồn tại trước khi game tải (retry hữu hạn); toàn bộ split phải cùng chữ ký. Playbook chạy với Frida `16.7.18`. Frida 17 **tách Java bridge thành module riêng**, không xóa Java bridge vĩnh viễn; nếu hỗ trợ 17.x phải bundle `frida-java-bridge` và test agent ([Frida Bridges](https://frida.re/docs/bridges/), [Gadget](https://frida.re/docs/gadget/)).

**Acceptance:** fixture app do nhóm sở hữu, hai ABI, hai chế độ `extractNativeLibs`, nhiều split; build/install/launch sạch, report `gadget_loaded`, `script_loaded`, `copy_attempts`, `copy_status`. Với bản Playrix được phép kiểm thử, lệnh phải tạo gói cài từ XAPK, cài/launch trên thiết bị phù hợp, xác nhận hook hoạt động và copy pack đã tải sang thư mục app có quyền truy cập rồi `adb pull`/import vào P3a, không cần chạy `apktool`/Frida CLI/Python thủ công. Trường hợp integrity chặn vẫn phải báo rõ và chuyển sang P6; không tính là P5 đã bypass.

## P4 — PLXE manifest decrypt (đề xuất mở rộng, xung đột scope)

**Evidence:** [PLAYRIX_CDS_BLK_PLXE_FINDINGS.md](PLAYRIX_CDS_BLK_PLXE_FINDINGS.md) ghi header `PLXE`, flags `0x00050005`, `u32` kích thước và payload entropy cao. Lần khảo sát tiếp theo xác nhận 11 file flags `0x00040004` là Zstd, giải được 11/11 và có kích thước đúng header. Thuật toán/key của `0x00050005` vẫn chưa có test vector. `strings-xrefs` hiện đã tìm được CDS loader `sub_192e5fc` trên libgame Homescapes, nhưng decompile vẫn một phần và chưa cho thấy cipher; địa chỉ này là manh mối, không là acceptance.

Một pack CDS còn có PLXE flags `0x00070003`; giữ trạng thái `unsupported_version` cho biến thể này đến khi có phép giải được xác minh.

**Core đang triển khai:** nhận diện theo flags, giải Zstd `0x00040004`, báo `encrypted` cho `0x00050005`. **Roadmap manifest còn lại:**

1. Trên corpus được phép, nâng ARM32/Thumb-2 xref của Cuts để theo dấu `DownloadableFiles.xml`, `CdsPack.xml` và call graph CDS; phân biệt file offset với ELF VA. Dùng trace của bản app được phép làm đối chứng, lưu artifact tái lập thay vì dựa vào tên `sub_*` của một build.
2. Xác định parser header, thuật toán, key derivation và biến thể theo version bằng test vector ciphertext/plaintext đã xác minh. Tài liệu hóa nguồn key và điều kiện sử dụng; không đoán cipher chỉ từ entropy và không giả định key cố định qua bản cập nhật.
3. Tích hợp decoder native để `cuts plxe-decrypt <xapk|libgame.so> <manifest.plxe> --output <file>` tự tìm thông số cần thiết từ input được cấp. `--key-file` có thể là đường dự phòng cho khóa được cấp riêng, không phải đường chính bắt buộc. Xác thực kích thước, schema XML/JSON, checksum/record count và báo `unsupported_version`/`decrypt_failed` rõ ràng.
4. Ghép P4 → P3b → P3a thành `asset-extract --fetch-cds` để lấy pack trực tiếp từ manifest trên corpus được phép mà không chạy game. P3a vẫn không phụ thuộc P4.

**Acceptance:** ít nhất hai manifest PLXE thuộc hai loại (`DownloadableFiles.xml`, `CdsPack.xml`) giải được không cần Python/Frida/runtime game; nội dung khớp byte hoặc schema + danh sách pack/hash với plaintext đối chứng thu hợp lệ. Test wrong input, truncated file, version khác và key sai không panic/không xuất plaintext giả. Trên một XAPK Playrix được phép, `--fetch-cds` lấy và xác thực ít nhất một pack rồi giải nén qua P3a; nếu CDN không còn phục vụ phiên bản đó, dùng server replay có pack/hash gốc và ghi giới hạn test.

## P6 — Integrity/anti-piracy detection và bypass tách biệt

**Evidence quan sát:** playbook ghi một run Homescapes 9.4.100 re-sign vẫn tải, còn Gardenscapes 10.1.5 hiện thông báo “You are banned — downloaded from an unofficial source” sau re-sign. Đây là **tương quan**, chưa chứng minh chính xác `PackageManager` signature check. Hook `LicenseChecker.onResult` không giúp chỉ loại trừ hook đó; không suy rộng mọi build/version.

**Phân tích tiếp:** trên libgame.so ARM64 của mẫu Gardenscapes, hàm tại `0x44a9488` gọi JNI `Engine.getInstaller`, so kết quả với một allowlist được giải mã ở runtime và trả bool; `0x44a942c` cache kết quả, có chín caller. Điều này xác nhận có **installer allowlist** trong binary. Chưa chứng minh allowlist đó là nguyên nhân của thông báo ban; ít nhất một caller liên quan analytics. Tiêu chí P6 phải trace callsite dẫn tới UI/verdict trước khi đặt hook.

**Core — detection:** `cuts integrity-check <apk|xapk>` inventory chữ ký APK, manifest/minSdk, Java/native references đến API integrity và chuỗi liên quan; trả `evidence` (path/offset/method), `confidence`, `unknown` khi thiếu dữ liệu. Không sửa app/runtime. Acceptance bằng fixture check Java/native và negative fixture, false positive giải thích được.

**Bypass — roadmap đề xuất sau quyết định scope:** trên fixture nội bộ trước, rồi bản Gardenscapes 10.1.5 được phép kiểm thử, xác định check thật bằng trace ở Java/native, phân biệt chữ ký APK, installer source, Play Integrity/LVL và network/server verdict. Thiết kế runtime override **đúng điểm kiểm đã chứng minh**, tích hợp vào pipeline P5; ghi API/callsite, dữ liệu trả về, điều kiện bật hook và artifact trước/sau. Ý tưởng hook `getPackageInfo` trả chữ ký gốc trong spec cũ chỉ là **giả thuyết**, không là giải pháp mặc định hoặc bằng chứng nguyên nhân.

**Acceptance bypass:** trên fixture, bản re-sign bị từ chối khi chưa bật hook và đi tiếp khi bật hook; trên bản Gardenscapes được phép, tái hiện thông báo chặn ở baseline, sau đó chứng minh pipeline P5+P6 launch được và tải/copy được ít nhất một CDS pack hợp lệ, với log và hash pack đối chiếu. Nếu chặn đến từ verdict server không thể tái lập hợp lệ, report `unsupported_server_verdict` thay vì công bố bypass thành công. Test này tách khỏi CI lõi.

## 3. Thứ tự và Definition of Done

| Thứ tự | Hạng mục | Điều kiện ra |
|---:|---|---|
| 1 | P0 + P2 | Pixel/raw parity có report chênh lệch; không panic, output deterministic |
| 2 | P1 | XAPK nested AssetPack chạy một lần, provenance đầy đủ |
| 3 | P3a | CDS pack đã có trên đĩa unpack an toàn, audit được |
| 4 | P6 detection | Report evidence/confidence, không thay đổi app |
| Tiếp tục | P3b, P5, P4, P6 bypass | Triển khai theo yêu cầu mới; nghiệm thu theo từng mục và ghi rõ blocker |

**DoD lõi:** `asset-extract` offline trên 4 corpus non-CDN và phần asset Playrix đã có trong APK; `cds-unpack` trên pack Playrix **đã có**. Test synthetic cho parser/ZIP safety; corpus nguồn read-only, output ra scratch. Report đủ `found/exported/unsupported/failed/skipped_limit`, không nhầm `partial` với `complete`. Đối chiếu các mốc §0 theo SHA-256 XAPK và ghi delta. `cargo fmt --all -- --check`, test liên quan, `scripts/publication_check.py --no-gz` đều pass.

**DoD mở rộng:** hai đường Playrix hoạt động trên corpus được phép: (A) P5 + P6 khi cần → game tải → P3a; (B) P4 → P3b → P3a, không chạy game. Cả hai không cần Python/Frida CLI bên ngoài, có provenance và hash pack. Các bước tải CDN, giải mã PLXE manifest `0x00050005`, inject/re-sign APK và bypass integrity chỉ được ghi là hoàn thành khi acceptance tương ứng thực sự đạt; hiện tại chưa có kết quả như vậy.
