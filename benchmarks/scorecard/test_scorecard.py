"""Unit tests of the scorecard's text metrics and verdicts (standard library only)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import metrics as M  # noqa: E402
from metrics import Image  # noqa: E402

CUTS = '''// assumes: sysv_amd64 at 1 calls with inferred arguments
uint64_t sub_1000(uint64_t rdi, const char *rsi) {
    uint64_t v1, v2;
    v1 = sub_2000((uint64_t)(uint32_t)rdi) /* arguments inferred */;
    if ((int32_t)v1 < 0) {
        *(uint64_t*)0x5000 = unknown_rsi_1;
        goto label_1;
    }
    v2 = puts("hello %d" /* 0x6000 */);
    __shift_arithmetic_right64(v1 << 0x20, 0x20);
label_1:
    return 0x6000;
}
'''

GHIDRA = '''
void FUN_00101000(undefined8 param_1,char *param_2)

{
  int iVar1;
  long lVar2;

  iVar1 = FUN_00102000((ulong)param_1 & 0xffffffff);
  if (iVar1 < 0) {
    DAT_00105000 = in_RSI;
  }
  puts("hello %d");
  return;
}
'''


class Metrics(unittest.TestCase):
    def setUp(self):
        data = {0x6000: b"hello %d\0", 0x5000: b"\x01\x02\0"}
        self.image = Image([(0x1000, 0x7000)], {0x2000}, lambda va, n: data.get(va, b"")[:n])

    def test_cuts(self):
        m = M.measure(CUTS, self.image)
        self.assertEqual(m["gotos"], 1)
        self.assertEqual(m["labels"], 1)
        self.assertEqual(m["untyped_params"], 1)          # rdi; rsi is const char *
        self.assertEqual(m["untyped_return"], 1)
        self.assertEqual(m["untyped_locals"], 2)          # v1, v2 on one line
        self.assertEqual(m["unknowns"], 1)
        self.assertEqual(m["helper_calls"], 1)
        self.assertEqual(m["named_callees"], 1)           # puts
        self.assertEqual(m["anonymous_callees"], 1)       # sub_2000
        self.assertEqual(m["raw_addresses"], 2)           # 0x5000 store, 0x6000 return; the comment does not count
        self.assertEqual(m["raw_named_addresses"], 1)     # 0x6000 is a string
        self.assertEqual(m["string_literals"], 1)
        self.assertEqual(m["max_nesting"], 1)
        self.assertGreaterEqual(m["casts"], 4)

    def test_ghidra(self):
        m = M.measure(GHIDRA, self.image, delta=0x100000)
        self.assertEqual(m["untyped_params"], 1)          # undefined8
        self.assertEqual(m["untyped_return"], 0)          # void
        self.assertEqual(m["untyped_locals"], 2)          # int, long
        self.assertEqual(m["unknowns"], 1)                # in_RSI
        self.assertEqual(m["anonymous_data_names"], 1)
        self.assertEqual(m["anonymous_callees"], 1)
        self.assertEqual(m["casts"], 1)
        self.assertEqual(m["gotos"], 0)

    def test_frame_locals_are_counted_apart(self):
        z = ("uint64_t sub_1(uint64_t rdi) {\n    uint64_t local_28, local_30, v1;\n"
             "    extern uint32_t g_6b094;\n    uint8_t *v2 = 0;\n    local_28 = rdi;\n    return local_28;\n}\n")
        m = M.measure(z)
        self.assertEqual(m["untyped_locals"], 5)          # local_28, local_30, v1, g_6b094, v2
        self.assertEqual(m["untyped_frame_locals"], 3)    # local_28, local_30, g_6b094
        g = "void f(void)\n{\n  undefined8 local_28;\n  undefined auStack_418 [1024];\n  int iVar1;\n  return;\n}\n"
        m = M.measure(g)
        self.assertEqual(m["untyped_frame_locals"], 2)    # local_28, auStack_418
        self.assertEqual(m["untyped_locals"], 3)

    def test_width_only_types_are_classified_alike(self):
        # The same C meaning is untyped for both tools: Cuts Anything's widths and Ghidra's names.
        for t in ("uint8_t", "int8_t", "uint32_t *", "char", "const char", "signed char", "unsigned char",
                  "short", "int", "long", "long long", "unsigned long long", "long int", "unsigned_int",
                  "uint", "ulonglong", "undefined8", "undefined *", "byte", "uchar *", "signed char *"):
            self.assertTrue(M.is_untyped(t), t)
        for t in ("char *", "const char *", "char **", "bool", "void *", "size_t", "wchar_t", "HANDLE",
                  "code *", "struct stat *", "float", "double"):
            self.assertFalse(M.is_untyped(t), t)
        m = M.measure("void f(char param_1,char *param_2)\n{\n  char cVar1;\n  char *pcVar2;\n  return;\n}\n")
        self.assertEqual((m["untyped_params"], m["untyped_locals"]), (1, 1))

    def test_type_definitions_are_not_function_text(self):
        # Cuts Anything defines the structures it recovers above the function; Ghidra prints none. The
        # function's text is measured alike, and the definitions are counted apart.
        body = "uint64_t sub_1(struct s_1_1 *rdi) {\n    return rdi->field_8;\n}\n"
        z = "struct s_1_1 {\n    uint8_t pad_0[8];\n    uint64_t field_8;\n};\n" + body
        m, plain = M.measure(z), M.measure(body)
        self.assertEqual((m["type_definitions"], m["type_definition_lines"]), (1, 4))
        for k in M.COMPOSITE + ("statements", "untyped_locals", "params", "locals"):
            self.assertEqual(m[k], plain[k], k)
        self.assertEqual((m["untyped_params"], m["untyped_return"], m["lines"]), (0, 1, 3))
        self.assertEqual(M.measure("void f(struct s_1_1 *p)\n{\n  return;\n}\n")["anonymous_data_names"], 0)
        self.assertEqual(M.measure("void f(void)\n{\n  g(s_hello_00401000);\n}\n")["anonymous_data_names"], 1)

    def test_compare(self):
        z = dict.fromkeys(M.COMPOSITE, 0)
        g = dict(z)
        z["lines"], g["lines"] = 100, 105                 # inside the 10% margin: no point
        z["gotos"], g["gotos"] = 0, 3
        z["casts"], g["casts"] = 9, 1
        score, per, deficit = M.compare(z, g)
        self.assertEqual(per["lines"], 0)
        self.assertEqual((per["gotos"], per["casts"]), (1, -1))
        self.assertEqual(score, 0)
        self.assertAlmostEqual(deficit, 8.0)

    def test_anonymous_callees_are_scored(self):
        # Version 5: a call to sub_<hex> or FUN_<hex> costs the tool that prints it.
        self.assertEqual(M.METRICS_VERSION, 5)
        self.assertIn("anonymous_callees", M.COMPOSITE)
        z = M.measure("void f(void)\n{\n  sub_2000();\n  puts(0);\n}\n")
        g = M.measure("void f(void)\n{\n  operator_new();\n  puts(0);\n}\n")
        self.assertEqual((z["anonymous_callees"], g["anonymous_callees"]), (1, 0))
        score, per, _ = M.compare(z, g)
        self.assertEqual(per["anonymous_callees"], -1)
        self.assertEqual(score, -1)

    def test_strip_keeps_lines(self):
        self.assertEqual(M.strip_code('a /* x\ny */ "q;r" // c\nb').count("\n"), 2)
        self.assertNotIn(";", M.strip_code('"q;r"'))


if __name__ == "__main__":
    unittest.main()
