# Durable JVM method decompilation

Four independent HTTP MCP clients shared one store across two servers. They materialized the class inputs from a JAR inside a ZIP and built all 161 definitions. Duplicate builds returned the same pin. Fresh servers reopened every saved page after the source ZIP and all four class snapshots were moved.

| Class | Definitions | Complete | Partial | Absent | Instruction rows |
| --- | ---: | ---: | ---: | ---: | ---: |
| `SlotsJvm` | 14 | 13 | 1 | 0 | 1,906 |
| `java.lang.Integer` | 65 | 65 | 0 | 0 | 2,613 |
| `java.util.zip.CRC32` | 14 | 11 | 0 | 3 | 198 |
| `java.util.ArrayList` | 68 | 68 | 0 | 0 | 1,533 |

All 6,250 row offsets and mnemonics matched OpenJDK `javap -p -c -s`. An independent class-file reader verified method descriptors, Code extents, stack and local word limits, the ordered exception table, and the original bytes for each row. The fixture included 90 wide instructions. The legacy structural command returned identical results across 42 pages before and after the change. The native Windows CLI reopened the fixture's arithmetic-exception handler after moving the stored source.

`SlotsJvm` used Java 17 class-file output from OpenJDK 21.0.13.0.3. A scripted interpreter evaluated the saved statements and reproduced 42 OpenJDK outcomes, including loops with overflow, signed and unsigned shifts, both switch encodings, a category-2 call, floating-point result bits, array updates using parallel stack moves, wide local slots, and exception dispatch. The dynamic invocation method reported partial coverage. The native CRC32 definitions had no Code attributes. The profile checks stack categories and bounds and leaves full verifier typing and runtime class resolution to the JVM. [JVM class-file format](https://docs.oracle.com/javase/specs/jvms/se26/html/jvms-4.html) · [JVM instructions](https://docs.oracle.com/javase/specs/jvms/se26/html/jvms-6.html)

## Stock Ghidra fixture comparison

Stock Ghidra 12.1.4 identified all 14 fixture methods and exported C for each. Its function bodies covered 3,252 of the 3,256 Code bytes. The four additional bytes implement the catch that returns `-52` when `guarded(0)` divides by zero. Cuts Anything saved and executed that handler in the fixture check. Ghidra's exported switches agreed with `javap`, and its wide-local expression simplified to `300 * seed + 44850` under JVM integer wrap semantics.

Three runs per tool used the same fixture, fresh project or store directories, WSL2 logical CPUs 12 and 14, and an AMD Ryzen 9 9950X3D. Ghidra used default auto-analysis with `-max-cpu 2` and exported all C bodies. The Cuts Anything MCP process imported the class, built all targeted method artifacts, retrieved all their pinned pages and exported them. Both measurements include startup and shutdown. The timings cover each tool's workflow and the coverage described above.

| Tool | Wall time | CPU time | Peak RSS |
| --- | ---: | ---: | ---: |
| Cuts Anything | 0.08–0.12 s | 0.02–0.03 s | 14,060–14,876 KiB |
| Ghidra 12.1.4 | 4.35–5.22 s | 6.88–8.77 s | 288,132–378,820 KiB |

The fixture SHA-256 was `bf06fbbf267293922f7c4e1a5d48f490f770db51300f6872e9c02d80f6e04baf`. The installed class digests were `44bc6d0e77a7f4965c2fa6bcecc9af63b841ef94eace398fcbc1f954c3835179` for Integer, `ce789482df27afe0c23804d1c903bebbb708355b8269c708b06ada7f365ccad2` for CRC32, and `492c25e4010be6e34e7f3ccb541258d4419abee093d2df4f58076c47a6fdf996` for ArrayList. The Cuts Anything MCP release SHA-256 was `a02cc42679d38f5524d9117cad313d460b0c08da9248ffd3c7e4d5249f510024`.

The fixture source, JVM oracle, saved rows, and verification scripts are under `/tmp/cuts-jvm-final-20261119`. The paired fixture exports and timing logs are under `/tmp/cuts-jvm-ghidra-20261119`.

## Resumable class and archive sweeps

Gson 2.11.0 contained 224 class members and 1,210 declared methods. The sweep accounted for every member in central-directory order and reproduced all targeted statuses and artifact pins. It saved 1,170 complete methods and 40 with absent bodies. The verifier compared the two workflows' saved pack hashes and checked 141 ordered exception entries against an independent class-file reader. All 22,829 saved instruction rows and their 46,458 source bytes matched the class files and OpenJDK 21 `javap`. The JAR SHA-256 was `57928d6e5a6edeb2abd3770a8f95ba44dce45f3b23b7a9dc2b309c581552a78b`.

Three alternating pairs used four loopback MCP clients, CPUs 12, 14, 16, and 18 on WSL2 ext4, fresh servers and stores, and a warm OS cache. The clock starts after importing the JAR and stops after collecting every pin. The targeted workflow pages the ZIP directory, materializes and inventories each class, and issues individual method builds. The sweep prepares the archive, runs up to four simultaneous slices of 32 methods, and pages both the class and method inventories.

| Median for 1,210 artifacts | Targeted | Sweep |
| --- | ---: | ---: |
| Wall time | 3.51 s | 3.18 s |
| Server CPU time | 2.10 s | 1.70 s |
| Peak server RSS through the measured interval | 16,460 KiB | 17,820 KiB |
| Retained logical store bytes | 6,760,621 | 7,110,422 |

The targeted wall range was 3.39–3.53 s and the sweep range was 3.14–3.23 s. The sweep cut median wall time by 9.6% and CPU time by 19.0%, with 8.3% higher peak RSS and 5.2% more retained bytes. All six runs reproduced the same statuses and pins.

For recovery, the harness materialized the Gson JAR from a ZIP. It stopped one server after 11 rows had committed and another during the next slice, once one method pack existed and before the batch committed. Four clients across two fresh servers finished the remaining 1,199 rows exactly once and reused the existing pack. Another server reopened both inventories and a page for every pin with the archive and class snapshots moved.

The installed OpenJDK 21 `java.logging.jmod` replay accounted for all 66 class members and 535 methods. An independent parser matched every class path, central-directory index, content digest, and method count. The JVM profile recorded 481 complete methods, 44 partial, and 10 absent bodies. The JMOD SHA-256 was `e24d5116341561beeaa378ce9c4c4cea568ba286cd21be9767e0b1928afa3bf9`. The 4,096-member budget applies to large archives, including the 7,616-class `java.base.jmod` on this installation.

On native Windows, two CLI processes finished all 42 method rows in an archive containing duplicate class paths, a multi-release variant, a malformed member, and a zero-method module descriptor. The two duplicate paths retained distinct member indexes. Identical class bytes shared method pins. The malformed member retained its class inventory diagnostic, and a saved handler page reopened with the archive and class snapshots moved.

The timed targeted server SHA-256 was `a02cc42679d38f5524d9117cad313d460b0c08da9248ffd3c7e4d5249f510024` and the sweep server SHA-256 was `29764e86a1670c866e1049a43a7baaf5ca8771e7487523b07200bf5b282fe308`. The harness and reports are `verify_sweeps.py`, `timing.json`, and `recovery.json` under `/tmp/cuts-jvm-sweep-final-20261119`. The independent instruction replay is under `/tmp/cuts-gson-javap`. The JMOD script and report are `/tmp/cuts-jvm-jmod-replay.py` and `/tmp/cuts-jvm-jmod-replay-2mueljyf/report.json`.

## Dynamic JVM linkage

Profile v2 completed 525 of the installed `java.logging.jmod` methods. The other ten had absent bodies. Profile v1 had reported 481 complete and 44 partial methods on the same input. Each of the 12,344 rows matched the previous profile on instruction offset, source file offset, byte length, opcode, mnemonic, and original bytes. An independent class-file reader identified 58 `StringConcatFactory.makeConcatWithConstants` and 37 `LambdaMetafactory.metafactory` instructions and checked the rendered bootstrap handle identities and offsets. A fresh server reopened all 535 method records and sampled pages from all 44 formerly partial methods after the archive and class snapshots were moved.

A separate Java fixture checked symbolic captured lambdas, `altMetafactory` flags, a virtual method reference, and concatenation recipes with escaped dynamic and static markers. A generated class distinguished a complete standard `nullConstant` from a typed partial custom bootstrap. An earlier release saved two methods in a v1 sweep, and the new release resumed it and independently prepared its v2 replacement. All 20 pins across the two ten-method plans reopened with the stored input moved. These checks cover decoded and symbolic linkage metadata. [JVM class-file format](https://docs.oracle.com/javase/specs/jvms/se26/html/jvms-4.html) · [LambdaMetafactory](https://docs.oracle.com/en/java/javase/26/docs/api/java.base/java/lang/invoke/LambdaMetafactory.html) · [StringConcatFactory](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/lang/invoke/StringConcatFactory.html)

The verification scripts and Java fixtures are in `/tmp/cuts-jvm-dynamic-final-20261119`. The replay reports are `/tmp/cuts-jvm-dynamic-gate-4o9uw_92/report.json` and `/tmp/cuts-jvm-v1-compat-o19_0bsj/report.json`.
