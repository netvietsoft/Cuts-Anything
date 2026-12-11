# CIL object and array runtime replay

Assemble the benign fixture with Windows ILAsm and build the verifier with the .NET 8 SDK. The replay checks every saved row against CLR reflection and original file bytes. It re-emits each method from the saved pseudocode, checks the ordered stack operands, then compares return values, exception types, and argument mutations with the original fixture. It also compares all pages before and after making both analyzed input copies unavailable.

```powershell
$fixture = Join-Path $env:TEMP 'ObjectFixture.dll'
& "$env:WINDIR/Microsoft.NET/Framework64/v4.0.30319/ilasm.exe" /dll /quiet "/output=$fixture" benchmarks/replay/cil-object-runtime/Fixture.il
```

From WSL, set `fixture` to the mounted path of that DLL and `cuts` to the Linux executable.

```sh
work=$(mktemp -d)
dotnet build benchmarks/replay/cil-object-runtime/Verifier.csproj -c Release --artifacts-path "$work/verifier"
python3 -B benchmarks/replay/cil-object-runtime/replay.py "$cuts" "$(command -v dotnet)" \
  "$work/verifier/bin/Verifier/release/Verifier.dll" "$fixture" "$work/replay"
```
