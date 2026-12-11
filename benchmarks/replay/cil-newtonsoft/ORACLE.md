# Independent CIL oracle

`Oracle.cs` uses .NET's `System.Reflection.Metadata` to enumerate MethodDef rows and read method bodies and exception regions. The decoder uses the framework's `System.Reflection.Emit.OpCodes` table for opcode names and operand widths. It reads the target as PE bytes through `PEReader`, without loading it as an assembly or executing its code.

The replay input is `lib/netstandard2.0/Newtonsoft.Json.dll` from [Newtonsoft.Json 13.0.3](https://www.nuget.org/packages/Newtonsoft.Json/13.0.3). The NuGet package SHA-256 is `872fc189e638ab1056555b03aaa38f68bcb54286e221aa646eb1129babf63c77`. The DLL is 705,296 bytes with SHA-256 `8c1dd5c184b4e2e7ead06971ff3ebcb46783be972292d1deb1061744369b4d80`.

From the repository root, with the extracted DLL and .NET SDK 8.0.422 available, run the following in a Linux shell. Set `dll` to the extracted path. The SDK used for the recorded run was the Linux x64 archive verified against Microsoft's SHA-512. [SDK archive](https://dotnetcli.blob.core.windows.net/dotnet/Sdk/8.0.422/dotnet-sdk-8.0.422-linux-x64.tar.gz) · [SHA-512](https://dotnetcli.blob.core.windows.net/dotnet/Sdk/8.0.422/dotnet-sdk-8.0.422-linux-x64.tar.gz.sha512)

```sh
dll=/tmp/cuts-cil-public-sweep/Newtonsoft.Json.dll
build=$(mktemp -d)
dotnet build benchmarks/replay/cil-newtonsoft/Oracle.csproj -c Release --artifacts-path "$build"
dotnet "$build/bin/Oracle/release/Oracle.dll" "$dll" /tmp/cuts-cil-public-sweep/oracle.json
```

The JSON reports the input hash and one entry per MethodDef in token order. RVAs and file offsets are zero-based byte locations in their respective address spaces. Instruction and exception region offsets are relative to the start of the method's CIL code. The `body` value is null when a MethodDef has no RVA. Method bodies with a non-CIL implementation RVA, malformed method bodies, and unrecognized instruction encodings fail the command.

The public DLL yielded 4,185 MethodDefs, including 4,064 with CIL bodies and 121 without bodies. Its 260,321 code bytes contain 98,733 instructions spanning 134 opcode names, including 166 switches. It has 2,882 tiny and 1,182 fat headers. Its 251 methods with exception handling contain 168 finally, 131 catch, and 14 fault clauses.
