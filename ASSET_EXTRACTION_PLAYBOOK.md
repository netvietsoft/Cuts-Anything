# Game Asset Extraction — Playbook thực hành

> Nguồn thực nghiệm: `E:\DECOMPILER\Game\1\ASSET_EXTRACTION_PLAYBOOK.md`, các script và sáu XAPK cùng thư mục. Các số liệu dưới đây là kết quả đã ghi trong playbook gốc; tài liệu này chưa chạy lại toàn bộ sáu game. Dùng trên bản ứng dụng và tài nguyên mà bạn có quyền phân tích.

## §0. Bảng quyết định: xem XAPK trong 5 giây

```powershell
py -3.14 -c "import sys,zipfile; z=zipfile.ZipFile(sys.argv[1]); print('\n'.join(n for n in z.namelist() if n.lower().endswith('.apk')))" "GAME.xapk"
```

| Dấu hiệu quan sát | Nhánh | Chạy tiếp |
|---|---|---|
| Package `com.playrix.*`; tài nguyên chính được game tải về `Updates/packs/installed/` | A — Playrix CDS | §1, cần thiết bị Android chạy được game |
| XAPK có `UnityDataAssetPack.apk` hoặc `AddressablesAssetPack.apk` chứa `.bundle` | B — Unity PAD | §2, chỉ cần XAPK |
| Base/split APK chứa ảnh, âm thanh, model, config; `.csb`/`.blu` thường gặp ở Cocos, `.knm`/`.ffm` ở mẫu King | C — trích trực tiếp | §3, chỉ cần XAPK |
| Playrix sau khi ký lại hiện thông báo chặn | Dừng nhánh A | §5, ghi nhận hiện tượng trước khi kết luận nguyên nhân |

Trong **sáu mẫu đã khảo sát**, hai mẫu Playrix phụ thuộc CDS runtime; các mẫu còn lại có tài nguyên trong XAPK. Không dùng dấu hiệu trên làm quy luật cho mọi game Android. Với Cozy Repair, chạy cả B và C vì asset nằm ở nhiều split.

## §1. Phương pháp A: Playrix CDS qua Frida Gadget

**Mục đích:** để game tự lấy và giải mã manifest, rồi sao chép các ZIP pack đã cài từ vùng dữ liệu ứng dụng sang thư mục ứng dụng trên shared storage. Playbook gốc ghi nhận đường dẫn `Updates/packs/installed/<pack>/<pack>-<hash>.zip`. Quy trình này cần Android/emulator, bộ APK có thể cài, và tài khoản/truy cập game hợp lệ.

Đặt `$GameXapk`, `$Pkg` và `$Work` cho bản đang phân tích. Các lệnh ví dụ dưới đây dùng PowerShell trên máy này:

```powershell
$GameXapk = 'E:\DECOMPILER\Game\1\Homescapes\Homescapes_9.4.100_APKPure.xapk'
$Pkg = 'com.playrix.homescapes'
$Work = 'E:\DECOMPILER\Game\1\Homescapes\frida_work'
$Apktool = Join-Path $Work 'apktool.jar'
$Sdk = Join-Path $env:LOCALAPPDATA 'Android\Sdk'
$Adb = Join-Path $Sdk 'platform-tools\adb.exe'
$Zipalign = Join-Path $Sdk 'build-tools\36.0.0\zipalign.exe'
$Apksigner = Join-Path $Sdk 'build-tools\36.0.0\apksigner.bat'
```

1. **Mở XAPK vào thư mục làm việc, không sửa bản gốc.**

   ```powershell
   py -3.14 -c "import sys,zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" $GameXapk (Join-Path $Work 'apk')
   ```

2. **Xác định ABI** từ `config.armeabi_v7a.apk` hoặc `config.arm64_v8a.apk` và chọn Gadget cùng ABI. Máy này có `frida-gadget-arm.so.xz` và `libfrida-gadget.so` (ARM) trong `$Work`; kiểm tra phiên bản/ABI của file trước khi dùng. Hook kiểu cũ trong tài liệu được kiểm chứng với **16.7.18**. Frida 17 chuyển Java bridge sang module riêng; nếu dùng 17, script phải bundle `frida-java-bridge` bằng công cụ phù hợp, không thể dùng nguyên hook cũ. [Tài liệu Gadget](https://frida.re/docs/gadget/) · [Bridges](https://frida.re/docs/bridges/).

3. **Giải mã base APK** bằng apktool. Tên base APK trong XAPK có thể là tên package; gán chính xác `$BaseApk` trước khi chạy.

   ```powershell
   $BaseApk = Join-Path $Work 'apk\com.playrix.homescapes.apk'
   java -jar $Apktool d -f $BaseApk -o (Join-Path $Work 'base_dec')
   ```

4. **Nạp Gadget tại điểm khởi động Application** trong smali của bản làm việc: thêm `System.loadLibrary("frida-gadget")` vào `onCreate` hoặc `attachBaseContext`. Chọn đúng class Application từ manifest, điều chỉnh số thanh ghi smali, rồi kiểm tra không nạp hai lần. Đây là bước chỉnh thủ công trong playbook hiện tại.
5. **Sửa `apktool.yml`:** thêm `so` vào `doNotCompress` để thư viện không bị nén.
6. **Kiểm tra manifest và thiết bị:** `android:extractNativeLibs="true"` cho pipeline này; đối chiếu `minSdkVersion` với API của thiết bị. Chỉ thay `minSdkVersion` khi bản ứng dụng thực sự tương thích API thấp hơn; hạ số không tự làm ứng dụng tương thích.
7. **Đưa Gadget và config vào** `base_dec/lib/<abi>/`: `libfrida-gadget.so` và `libfrida-gadget.config.so`. Config script của pipeline gốc trỏ tới `/data/local/tmp/hook.js`:

   ```json
   {"interaction":{"type":"script","path":"/data/local/tmp/hook.js"}}
   ```

8. **Build, align, ký lại base và mọi split APK bằng cùng một key.** Ví dụ cho base và các split còn lại; kiểm tra chữ ký bằng `apksigner verify` trước khi cài.

   ```powershell
   java -jar $Apktool b (Join-Path $Work 'base_dec') -o (Join-Path $Work 'patched.apk')
   & $Zipalign -f 4 (Join-Path $Work 'patched.apk') (Join-Path $Work 'patched_aligned.apk')
   & $Apksigner sign --ks (Join-Path $Work 'debug.keystore') --out (Join-Path $Work 'patched_signed.apk') (Join-Path $Work 'patched_aligned.apk')
   & $Apksigner verify --verbose (Join-Path $Work 'patched_signed.apk')
   Get-ChildItem (Join-Path $Work 'apk') -Filter '*.apk' | Where-Object FullName -ne $BaseApk | ForEach-Object {
       $aligned = Join-Path $Work ($_.BaseName + '_aligned.apk')
       $signed = Join-Path $Work ($_.BaseName + '_signed.apk')
       & $Zipalign -f 4 $_.FullName $aligned
       & $Apksigner sign --ks (Join-Path $Work 'debug.keystore') --out $signed $aligned
       & $Apksigner verify --verbose $signed
   }
   ```

9. **Lưu mẫu `hook.js` đã sửa ở dưới thành `$Work\hook_fixed.js`, thay package, rồi đưa lên thiết bị và cài tất cả split đã ký cùng key.** Không dùng trực tiếp `Homescapes/frida_work/hook.js` lịch sử vì file đó có biến `proc` chưa khai báo.

   ```powershell
   & $Adb push (Join-Path $Work 'hook_fixed.js') /data/local/tmp/hook.js
   & $Adb install-multiple (Join-Path $Work 'patched_signed.apk') (Join-Path $Work 'config.armeabi_v7a_signed.apk') (Join-Path $Work 'config.mdpi_signed.apk')
   ```

   Danh sách trên là của mẫu Homescapes; dùng danh sách split thực tế của XAPK đang xử lý.

10. **Mở ứng dụng, đi qua các màn hình khởi tạo và đợi pack tải xong.** Theo dõi file `frida_log.txt` trong thư mục ứng dụng; `cp exit=1` khi thư mục nguồn chưa xuất hiện không có nghĩa là giải mã PLXE thất bại.
11. **Kéo bản sao pack về máy** sau khi log báo `cp exit=0`:

   ```powershell
   & $Adb pull "/sdcard/Android/data/$Pkg/files/dump/packs/installed" (Join-Path $Work 'cdn_dump')
   ```

### `hook.js` mẫu có thể chạy

Thay `PKG`, lưu UTF-8 thành `$Work\hook_fixed.js`. Mẫu này sửa hai lỗi trong artifact gốc: biến `proc` chưa khai báo khi đọc stderr và `setInterval(/* doDump */, ...)` chỉ là placeholder trong playbook gốc. Nó ghi exit code vào log, sao chép định kỳ để bắt pack tải muộn.

```javascript
'use strict';
var PKG = 'com.playrix.homescapes';
var SRC = '/data/data/' + PKG + '/Updates/packs/installed';
var DST_PARENT = '/sdcard/Android/data/' + PKG + '/files/dump/packs';
var LOGF = '/sdcard/Android/data/' + PKG + '/files/frida_log.txt';

function flog(message) {
    try {
        var file = new File(LOGF, 'a');
        file.write(message + '\n');
        file.close();
    } catch (error) {
        console.log(message + ' (log file: ' + error + ')');
    }
}

function doDump() {
    try {
        Java.performNow(function () {
            var rt = Java.use('java.lang.Runtime').getRuntime();
            var mkdir = rt.exec('mkdir -p ' + DST_PARENT);
            var mkdirExit = mkdir.waitFor();
            if (mkdirExit !== 0) {
                flog('mkdir exit=' + mkdirExit);
                return;
            }
            var copy = rt.exec('cp -r -f ' + SRC + ' ' + DST_PARENT + '/');
            var copyExit = copy.waitFor();
            flog('cp exit=' + copyExit + ' at ' + Date.now());
        });
    } catch (error) {
        flog('ERROR: ' + error);
    }
}

Java.perform(function () {
    setTimeout(doDump, 5000);
    setInterval(doDump, 30000);
});
```

### Bảy gotchas Frida/Android đã tốn thời gian

| Lỗi/triệu chứng | Nguyên nhân đã ghi nhận | Cách xử lý |
|---|---|---|
| Script load nhưng không chạy `Java` | Hook cũ cần Java bridge tích hợp, còn Frida 17 tách bridge | Dùng Gadget 16.7.18 cho hook này; hoặc bundle bridge đúng cách nếu nâng Frida 17 |
| `Current thread not attached to Java VM` | `Java.use` gọi ngoài ngữ cảnh Java | Đưa thao tác vào `Java.perform()` hoặc `Java.performNow()` |
| `mkdir: Unknown option 'r'` / lệnh ghép không chạy | `Runtime.exec(String)` tách token, không chạy qua shell và không hiểu `&&` | Chạy `mkdir` và `cp` bằng hai lệnh `exec` riêng; nếu cần shell, gọi `sh -c` bằng mảng đối số |
| `TypeError: not a constructor` | Gọi `new Java.array(...)` | Dùng `Java.array('java.lang.String', [...])` không có `new` |
| Copy được 0 file dù thư mục nguồn có dữ liệu | Android 11+ hạn chế ghi vào gốc `/sdcard/` | Ghi trong `/sdcard/Android/data/<pkg>/files/` của chính ứng dụng |
| `INSTALL_FAILED_INVALID_APK: extract native libraries` | `.so` nén trong khi cấu hình native library không khớp | Đảm bảo `.so` không nén trong `apktool.yml` và `extractNativeLibs=true`; kiểm tra lại APK sau build |
| `INSTALL_FAILED_OLDER_SDK` | Thiết bị có API thấp hơn `minSdkVersion` | Chọn thiết bị có API phù hợp; chỉ sửa manifest nếu ứng dụng tương thích API thấp hơn đã được xác minh |

**Trạng thái thường gặp sau khi cài:** `cp exit=1` có thể chỉ là `Updates/packs/installed` chưa được tạo. Đợi game tải pack rồi chạy lại/để hook định kỳ chạy; kiểm tra đường dẫn nguồn trước khi xử lý như lỗi hook. Đây là dòng thứ tám trong bảng gotcha của bản gốc, được tách thành trạng thái vận hành để giữ bảy lỗi Frida/Android chính.

## §2. Phương pháp B: UnityPy, một lệnh

```powershell
py -3.14 'E:\DECOMPILER\Game\1\unity_extract.py' 'GAME.xapk' 'GAME\HTML5_Game\assets\full'
```

Script đọc `.bundle` trong `UnityDataAssetPack.apk` và `AddressablesAssetPack.apk`, xuất Texture2D/Sprite thành PNG, AudioClip thành WAV khi đọc được samples, và TextAsset thành TXT. Kết quả gốc của Screwdom: **649 textures + 3.809 sprites, 826 MB; 0 audio qua script**. Con số 0 là giới hạn quan sát của script, không chứng minh game không có AudioClip. Với Cozy Repair, chạy thêm §3 vì ảnh nằm trong base APK; `cozy_extract.py` có đường dẫn input/output hardcode, cần đọc trước khi chạy.

## §3. Phương pháp C: trích APK trực tiếp, một lệnh

```powershell
py -3.14 'E:\DECOMPILER\Game\1\apk_extract.py' 'GAME.xapk' 'GAME\HTML5_Game\assets\full'
```

Script duyệt mọi APK trong XAPK, phân loại PNG/WebP/JPG vào `img/`, OGG/MP3/WAV/M4A/FLAC vào `audio/`, GLTF/GLB/FBX/OBJ vào `models/`, JSON/XML/CSV vào `config/`; trùng basename thì thêm `_N`. Kết quả gốc: Block+Craft **2.012 PNG + 160 GLTF + 194 OGG, 170 MB**; Candy Crush **789 WebP + 314 OGG + 6.677 config, 66 MB**. Với Cozy Repair, `cozy_extract.py` còn đọc GLB và giải nén YPM có magic gzip `1f 8b`.

## §4. Định dạng đã xác định

| Định dạng | Điều đã xác nhận | Xử lý hiện có |
|---|---|---|
| `BLK\x1a` v3 | Container nhiều frame Zstd; không đồng nghĩa mọi `BLK` đều giải nén được | `cuts blk-unpack <xapk> --output DIR --full` hoặc `Homescapes/Decompiled/blk_dec.py`; mã Rust ở `src/mobile_game_assets.rs` |
| `BLK\x1a` v4 | Có mẫu được Cuts nhận diện là encrypted | Báo cáo `blk_v4_encrypted`; không gán nhầm là Zstd v3 |
| `PLXE` flags `0x00040004` | Trong corpus Homescapes có 11 file font mang frame Zstd; 11/11 giải nén được bằng Python tham chiếu và kích thước khớp header | `cuts plxe-unpack` khi bản Rust đã được kiểm thử; không xếp nhánh này là encrypted |
| `PLXE` flags `0x00050005` | Manifest có entropy cao, thuật toán và khóa chưa được xác minh | `cuts plxe-inspect` báo `encrypted`; nhánh A dùng kết quả game tự xử lý khi chạy |
| `PLXE` flags `0x00070003` | Đã thấy trong pack CDS, chưa xác định payload | `cuts plxe-inspect` báo phiên bản chưa hỗ trợ; giữ nguyên dữ liệu nguồn |
| DDS `etc2`/`as44`/`as55` | Texture GPU, một số mẫu có sparse u64 stream riêng | `cuts blk-unpack` giải mã khi format hỗ trợ; theo dõi `dds_supercompressed_r2` và `blk_dds_unsupported` |

`--full` là cờ xuất JSON/chi tiết trong CLI hiện tại; nó không mở khóa file mã hóa. Kiểm tra `status` và số lượng exported thay vì chỉ nhìn exit code.

## §5. Anti-piracy: quan sát và giới hạn kết luận

| Mẫu đã ghi nhận | Quan sát | Kết luận hiện có |
|---|---|---|
| Homescapes 9.4.100, minSdk 29 | Sau pipeline ký lại, vẫn chạy và tải pack; có log `HookActivityManager: Can't hook` | Log này không phải bằng chứng chặn cứng trong mẫu đó |
| Gardenscapes 10.1.5, minSdk 32 | Bản APK ký lại hiển thị `You are banned — downloaded from an unofficial source` | Có cơ chế kiểm tra nguồn/tính toàn vẹn; **chưa xác minh** API, nhánh native, hay điều kiện kích hoạt cụ thể |

Giả thuyết trong playbook gốc là so chữ ký APK, nhưng hiện chưa có trace chứng minh `PackageManager.getPackageInfo` là điểm kiểm tra quyết định. Khi gặp bản bị chặn, lưu phiên bản, hash APK gốc/bản build, logcat và thời điểm lỗi; không coi một hook giả định là fix đã kiểm chứng.

Phân tích tiếp trên Gardenscapes 10.1.5 đã thấy native code gọi `Engine.getInstaller` rồi so với allowlist giải mã lúc chạy (`libgame.so` VA `0x44a9488`); kết quả được cache tại `0x44a942c`. Đây là bằng chứng **kiểm tra nguồn cài đặt có tồn tại**, chưa chứng minh nó gây thông báo ban vì một caller đã thấy thuộc luồng analytics.

## §6. Script và artifact tái dùng

| Đường dẫn trên máy này (gốc `E:\DECOMPILER\Game\1`) | Vai trò / lưu ý |
|---|---|
| `unity_extract.py` | Phương pháp B; source dùng UnityPy và Pillow |
| `apk_extract.py` | Phương pháp C; giải nén ảnh/audio/model/config từ các APK lồng |
| `cozy_extract.py` | Cozy Repair; **input/output hardcode** và YPM gzip |
| `Homescapes/frida_work/` | APK đã build, Gadget ARM, keystore, config và `hook.js` lịch sử; **hook.js lịch sử có lỗi `proc` chưa khai báo**, dùng mẫu đã sửa ở §1 |
| `Homescapes/Decompiled/blk_dec.py` | BLK v3 Zstd thử nghiệm; dùng `cuts blk-unpack` khi cần DDS/sprite export |

## §7. Công cụ đã có trên máy

| Công cụ | Tình trạng đã kiểm tra |
|---|---|
| Python `py -3.14`, UnityPy 1.25.4, Pillow, zstandard | Import thành công trong môi trường hiện tại |
| Java 21 | `java.exe` có trên PATH |
| apktool 3.0.3 | JAR lưu ở `Homescapes/frida_work/apktool.jar` theo playbook gốc; có file trên máy |
| Android platform-tools và build-tools 36.0.0 | `adb.exe`, `zipalign.exe`, `apksigner.bat` có trong `$env:LOCALAPPDATA\Android\Sdk`; **không có trên PATH hiện tại**, dùng đường dẫn §1 |
| Frida Gadget 16.7.18 ARM | Có artifact trong `Homescapes/frida_work/`; đối chiếu ABI/version trước khi dùng cho game khác |
| Cuts | `target/release/cuts.exe --version` báo **4.0.0** trong workspace hiện tại |

Ghi chú nguồn: bản playbook gốc gọi Cuts v3.0.0 và nêu `BLK` như một khối Zstd đơn; bảng §4 phản ánh mã Cuts hiện tại và phân biệt v3/v4. Các lệnh Frida ở §1 được chuẩn hóa từ artifact gốc; chưa chạy lại toàn bộ pipeline trên thiết bị trong lần biên soạn này.
