// Built-in packer, protector, and artifact signatures for Cuts Anything DFIR Suite.
// Pure declarative YARA-syntax subset consumed by `src/yara_scan.rs` (and compatible with `yara-x`).

rule Packer_UPX
{
    meta:
        family = "packer"
        description = "UPX section markers"
    strings:
        $u0 = "UPX0" ascii
        $u1 = "UPX1" ascii
        $u2 = "UPX!" ascii
    condition:
        2 of ($u*)
}

rule Packer_VMProtect
{
    meta:
        family = "protector"
        description = "VMProtect section markers"
    strings:
        $v0 = ".vmp0" ascii
        $v1 = ".vmp1" ascii
        $v2 = "VMProtect" ascii
    condition:
        any of ($v*)
}

rule Packer_Themida_Oreans
{
    meta:
        family = "protector"
        description = "Themida / WinLicense / Oreans markers"
    strings:
        $t0 = ".themida" ascii
        $t1 = "Themida" ascii
        $t2 = "Oreans" ascii
    condition:
        any of ($t*)
}

rule Packer_ConfuserEx_DotNet
{
    meta:
        family = "obfuscator"
        description = "ConfuserEx .NET obfuscation markers"
    strings:
        $c0 = "ConfuserEx" ascii
        $c1 = "Confuser.Core" ascii
    condition:
        any of ($c*)
}

rule Packer_PyInstaller_Or_PyArmor
{
    meta:
        family = "bundler"
        description = "PyInstaller archive cookie or PyArmor header"
    strings:
        $p0 = "MEI\x0c\x0b\x0a\x0b\x0e" ascii
        $p1 = "PYARMOR" ascii
        $p2 = "pyarmor_runtime" ascii
    condition:
        any of ($p*)
}

rule Packer_MPRESS
{
    meta:
        family = "packer"
        description = "MPRESS executable packer markers"
    strings:
        $m0 = "MPRESS1" ascii
        $m1 = "MPRESS2" ascii
    condition:
        any of ($m*)
}

rule Artifact_PE_In_Payload
{
    meta:
        family = "artifact"
        description = "Embedded PE header markers"
    strings:
        $mz = { 4D 5A }
        $dos = "This program cannot be run in DOS mode" ascii
    condition:
        all of ($mz, $dos)
}

rule Artifact_Synthetic_Test_Marker
{
    meta:
        family = "synthetic_fixture"
        description = "Safe synthetic test marker for DFIR verification"
    strings:
        $s0 = "CUTS_SYNTHETIC_DFIR_MARKER" ascii
    condition:
        $s0
}
