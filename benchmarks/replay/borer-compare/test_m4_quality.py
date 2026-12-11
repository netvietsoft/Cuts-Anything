"""Tests of metric 4's call parser, rule 2 (python3 -m unittest
test_m4_quality from this directory).

The fixture strings are authored examples of the supported output dialects.
The expected counts follow from C expression syntax and the scoring rules.

A postfix parenthesis group invokes its expression. A type group before an
expression is a cast.
parser."""
import sys
import types
import unittest

# m4_quality imports the tool drivers; the parser needs none of them.
for name, attrs in (("mcpclient", {"McpError": Exception}),
                    ("tools", {"Borer": object, "Cuts Anything": object, "borer_has_body": lambda lines: bool(lines)})):
    if name not in sys.modules:
        module = types.ModuleType(name)
        module.__dict__.update(attrs)
        sys.modules[name] = module

import m4_quality as m  # noqa: E402


def count(*lines, known=frozenset()):
    return m.c_calls(list(lines), known)


class CallRule2(unittest.TestCase):
    def test_deeply_nested_arguments_are_one_named_call(self):
        # One call, three levels of parentheses inside its argument list.
        line = "uint32_t v9 = RecordBinding(anchor, (uint32_t)((entry + (bits & 5)) ^ high), 11);"
        self.assertEqual(count(line), (1, 1, 1))
        # Rule 1 balanced two levels only and missed it.
        self.assertEqual(m.c_calls_rule1([line]), (0, 0, 0))

    def test_operations_spelled_as_calls_are_not_calls(self):
        self.assertEqual(count("v9 = NtCurrentTeb()->sample_member;"), (0, 0, 0))
        self.assertEqual(count("return syscall(19);"), (0, 0, 0))
        self.assertEqual(count("v2 = cmpxchg32(&a2->field_0x20, 2, 5);"), (0, 0, 0))
        self.assertEqual(count("v = __x86_shift_left32(a, 3);"), (0, 0, 0))
        self.assertEqual(count("x = umax(a3, var1) + bsr64(a2);"), (0, 0, 0))
        # A real Go function whose name starts like an operation family.
        self.assertEqual(count("internal_runtime_atomic_casPointer(a, b, c);"), (1, 1, 1))
        self.assertEqual(count("atomic_casPointer(a, b, c);"), (1, 1, 1))

    def test_a_symbol_of_the_binary_is_a_call_even_with_two_underscores(self):
        line = "__stack_chk_fail();"
        self.assertEqual(count(line), (0, 0, 0))
        self.assertEqual(count(line, known=frozenset({"__stack_chk_fail"})), (1, 1, 0))
        # An operation name that the binary defines is a call too.
        self.assertEqual(count("min(a, b);", known=frozenset({"min"})), (1, 1, 1))

    def test_attribute_text_and_string_literals_are_ignored(self):
        line = "typedef uint8_t v16 __attribute__((vector_size(16), aligned(1)));"
        self.assertEqual(count(line), (0, 0, 0))
        line = "uint64_t local_10 __attribute__((aligned(16))) = 0;"
        self.assertEqual(count(line), (0, 0, 0))
        # Parentheses inside the format are text.
        line = 'write_sample("example %s(%u)", label, 7);'
        self.assertEqual(count(line), (1, 1, 1))

    def test_calls_through_pointers_count_without_a_name(self):
        # Borer's cast-then-call and cuts's dereference-then-call: one call each.
        self.assertEqual(count("v2 = ((uint32_t (*)(uint32_t, uint32_t))v8)(x, y);"), (1, 0, 1))
        self.assertEqual(count("return ((**(uint32_t*)0x4200)(/* forwarded */));"), (1, 0, 0))
        self.assertEqual(count("if ((int32_t)var8->vtable[7](&local_54, 33) == 0) {"), (1, 0, 1))
        self.assertEqual(count("var8->vtable[3]();"), (1, 0, 0))
        self.assertEqual(count("return 0x61004100();"), (1, 0, 0))
        self.assertEqual(count("a2(var1);"), (1, 0, 1))
        self.assertEqual(count("v3 = obj->Release(obj);"), (1, 0, 1))

    def test_the_guard_dispatcher_is_no_name_for_the_target(self):
        self.assertEqual(count("v3 = _guard_dispatch_icall(r8, 6, v2);"), (1, 0, 1))
        self.assertEqual(count("_guard_check_icall(v3);"), (1, 1, 1))

    def test_casts_conditions_and_definitions_are_not_calls(self):
        self.assertEqual(count("v4 = (uint64_t)(uint32_t)(v2 - v3);"), (0, 0, 0))
        self.assertEqual(count("if ((uint8_t)(v1 & 6) == 0) return 0;"), (0, 0, 0))
        self.assertEqual(count("while ((v9 = *(uint16_t*)(v7 + v8 * 2)) != 0) {"), (0, 0, 0))
        self.assertEqual(count("static inline uint32_t mask_sample(uint32_t x) { return x & 7; }"), (0, 0, 0))
        self.assertEqual(count("uint64_t sub_2400(uint64_t rdx) {"), (0, 0, 0))
        self.assertEqual(count("((uint32_t (*)(void))(*(uint32_t*)(a2 + 0x24)))();"), (1, 0, 0))
        self.assertEqual(count("x = sizeof(struct foo);"), (0, 0, 0))

    def test_names_that_look_like_types_are_calls(self):
        # Review of rule 2 (batch 6): `\w+_t` and all-caps spellings were taken
        # for cast types, which dropped real calls of both tools.
        self.assertEqual(count("v8 = Read_sample_t(v7);"), (1, 1, 1))
        self.assertEqual(count("EXAMPLE_STUB(v2, 17);"), (1, 1, 1))
        # A typedef followed by a function-pointer declarator is a type.
        self.assertEqual(count("var1 = ((DWORD (*)(uint64_t))var2)(a1);"), (1, 0, 1))
        self.assertEqual(count("var1 = ((uint64_t (*)(void))var2)();"), (1, 0, 0))

    def test_go_methods_with_a_package_path_are_named(self):
        # Borer spells Go methods with their package path and receiver; the
        # The parenthesized receiver remains part of the qualified name.
        self.assertEqual(count("var4 = sample/queue.(*queue).push(var1, &local_9, 3);"), (1, 1, 1))
        self.assertEqual(count("var2 = fixture.(*bucket).add(arg_2 + 17);"), (1, 1, 1))
        self.assertEqual(count("sample/pool.(*holder).save(var9, var8 + 48);"), (1, 1, 1))
        # A field of a variable is still a call through a pointer.
        self.assertEqual(count("var3 = var1.fn(var2);"), (1, 0, 1))
        self.assertEqual(count("v3 = a1->f.g(a1);"), (1, 0, 1))

    def test_casts_to_types_the_text_declares_are_not_calls(self):
        # A declared vector type can appear in a sequence of casts.
        lines = ("typedef uint64_t pair_words __attribute__((vector_size(16), aligned(8)));",
                 "if (((pair_words)(uint128_t)(var6 ^ var7) == 0)) {")
        self.assertEqual(count(*lines), (0, 0, 0))
        # Without the declaration the same group reads as a call through a pointer.
        self.assertEqual(count(lines[1]), (1, 0, 1))
        # A helper the text defines for an operation is not the function's code.
        line = "static inline uint64_t sample_mask(uint64_t value) { return value ^ 11; }"
        self.assertEqual(count(line, "var1 = foo(a2);"), (1, 1, 1))

    def test_objc_selector_expressions_are_not_calls(self):
        # The selector names a method without calling it.
        self.assertEqual(count("return objc_msgSendSuper2(&local_58, @selector(saveItem:), arg_1);"), (1, 1, 1))
        self.assertEqual(count("x = @selector(sampleFlag:);"), (0, 0, 0))

    def test_runtime_routines_are_named_without_a_symbol(self):
        # `call __chkstk` is a call instruction to the CRT's stack probe.
        self.assertEqual(count("__chkstk();"), (1, 1, 0))
        self.assertEqual(count("__security_check_cookie(v1 ^ rsp);"), (1, 1, 1))
        # A cuts helper spelled with `__` stays an operation.
        self.assertEqual(count("v1 = __x86_system_rdtsc();"), (0, 0, 0))

    def test_placeholders_and_names(self):
        self.assertEqual(count("sub_4700(a1, a2);"), (1, 0, 1))
        self.assertEqual(count("sub_9200__rdx(a1, 2);"), (1, 0, 1))
        self.assertEqual(count("ReadSample__rdx(h, 0, 12);"), (1, 1, 1))
        self.assertEqual(count("vtable_3230::vfunc_0(v1);"), (1, 1, 1))
        self.assertEqual(count("g64_7aa0();"), (1, 0, 0))
        self.assertEqual(count("v2 = foo(bar(1), baz());"), (3, 3, 2))



def sites(line):
    return list(m.call_sites(line))


class CallSites(unittest.TestCase):
    def test_cuts_indirect_call_through_a_loaded_pointer(self):
        # The expression reads a pointer and invokes it with two arguments.
        self.assertEqual(sites("    v2 = (**(uint32_t*)(rdi + 0x68))(rsi ^ 1, *(uint32_t*)(rdi + 0x48));"),
                         [(None, "rsi ^ 1, *(uint32_t*)(rdi + 0x48)")])
        # A cast of the call's result and an `if` condition around it.
        self.assertEqual(sites("    if ((uint16_t)(**(uint32_t*)(rdi + 0x58))(rdx, 12) == 3) {"),
                         [(None, "rdx, 12")])

    def test_borer_indirect_call_through_a_function_pointer_cast(self):
        # The cast includes its own parameter list.

        self.assertEqual(sites("var2 = ((uint32_t (*)(uint32_t, uint32_t))(a1->field_0x48))(a2, a1->field_0x28 ^ 1);"),
                         [(None, "a2, a1->field_0x28 ^ 1")])
        # The cast to a pointer to a void-argument function carries zero arguments.
        self.assertEqual(sites("return ((uint32_t (*)(void))(*(uint32_t*)(rdx + 9)))();"), [(None, "")])

    def test_prototypes_and_inline_definitions_are_not_calls(self):
        # Both parameter lists and inline definitions are declarations here.
        self.assertEqual(sites("static inline void sub_34d0(void) { return; }"), [])
        self.assertEqual(sites("extern uint32_t sub_2750(uint32_t, uint32_t);"), [])
        self.assertEqual(sites("static inline uint32_t SAMPLE_STUB(void) { return 14; }"), [])

    def test_direct_calls_at_any_depth(self):
        # The call sits inside two groups.
        self.assertEqual(sites("if ((verify_file(flags, &local_14) + 3) == 0) {"), [("verify_file", "flags, &local_14")])
        self.assertEqual(sites("x = f(g(h(y)));"), [("f", "g(h(y))"), ("g", "h(y)"), ("h", "y")])
        # Parentheses inside a string literal are text.
        self.assertEqual(sites('printf("(%d)", x);'), [("printf", '"(%d)", x')])

    def test_a_condition_is_never_a_callee_and_member_calls_are_unnamed(self):
        self.assertEqual(sites("if (c) (*fp)(x);"), [(None, "x")])
        self.assertEqual(sites("a->f(x);"), [(None, "x")])
        self.assertEqual(sites("t[i](x, y);"), [(None, "x, y")])
        self.assertEqual(sites("return (uint32_t)(x + 1);"), [])
        self.assertEqual(sites("while (sizeof(x) > 2) {"), [])

    def test_a_dotted_qualified_name_is_a_named_callee_for_both_tools(self):
        # A qualified DLL ordinal is one callee.

        self.assertEqual(sites("uint32_t v4 = Sample.Records_ordinal_77(r8, rsp - 0x34);"),
                         [("Records_ordinal_77", "r8, rsp - 0x34")])
        # A Go receiver is part of the symbol.
        self.assertEqual(sites("sample.(*walker).finishItem(var4 + 2);"),
                         [("finishItem", "var4 + 2")])
        self.assertEqual(m.c_calls(["Sample.Records_ordinal_10(0x10);",
                                    "sample.(*walker).finishItem(var4 + 2);"]), (2, 2, 2))
        # The cast applies to the result of the qualified call.

        self.assertEqual(sites("if ((uint32_t)Sample.Records_ordinal_10(0x10) == 3) {"),
                         [("Records_ordinal_10", "0x10")])
        self.assertEqual(count("v8 = (int32_t)(uint32_t)Sample.Records_ordinal_72(v3, 6);"), (1, 1, 1))
        # A field of a placeholder after a cast is still a field.
        self.assertEqual(sites("x = (uint64_t)var1.fn(2);"), [(None, "2")])
        # A call through `->` stays a call through a member: unnamed.
        self.assertEqual(sites("return var6->sub_5f00(a2 + 2, a7);"), [(None, "a2 + 2, a7")])

    def test_a_qualified_cplusplus_name_is_one_callee(self):
        # An authored nested template example retains the ABI suffix.

        line = ("v3 = example::array<example::pair<unsigned short, int>, "
                "example::allocator<example::pair<unsigned short, int> > >"
                "::reserveSlot[abi:sample2]();")
        [(callee, arguments)] = sites(line)
        self.assertTrue(callee.startswith("example::array<") and callee.endswith("[abi:sample2]"), callee)
        self.assertEqual(arguments, "")


class TransfersAndFilters(unittest.TestCase):
    def test_an_indirect_tail_jump_is_an_unnamed_call_for_cuts_as_for_borer(self):
        # Two renderings of a tail transfer with an unnamed target.

        self.assertEqual(count("    __jump_indirect(0x61004100);"), (1, 0, 1))
        self.assertEqual(count("    return 0x61004100();"), (1, 0, 0))
        # The target can also be in a register or variable.
        self.assertEqual(count("    __jump_indirect(r13);"), (1, 0, 1))
        self.assertEqual(count("    return r13();"), (1, 0, 0))
        self.assertEqual(count("    __jump_indirect(v4);"), (1, 0, 1))
        self.assertEqual(count("    return ((uint32_t (*)(void))var7)();"), (1, 0, 0))
        # A jump through a loaded pointer that is not a table row.
        self.assertEqual(count("    __jump_indirect(*(uint64_t*)(*(uint64_t*)(rbp + 12) + 0x154));"), (1, 0, 1))

    def test_an_unresolved_jump_table_is_no_call(self):
        # Each destination is selected from a table.

        self.assertEqual(count("    __jump_indirect((uint64_t)*(uint32_t*)(v8 * 4 + 0x1100) + 0x4000);"),
                         (0, 0, 0))
        self.assertEqual(count("    __jump_indirect((uint64_t)(int32_t)*(uint32_t*)(((uint64_t)v2 <= 8 ? "
                               "(uint64_t)v2 : 0) * 4 + 0x4800) + 0x5100);"), (0, 0, 0))
        # This display form folds the adjustment into the pointer expression.
        self.assertEqual(count("    __jump_indirect(*(uint64_t*)((v7 - 2) * 8 + 0x5500));"), (0, 0, 0))

    def test_an_exception_filter_is_not_a_call_of_the_function(self):
        # The exception dispatcher invokes the filter funclet.

        self.assertEqual(count("    } __except (sub_2840::__filter_1()) {"), (0, 0, 0))
        # A filter can also inherit the function's symbol.
        self.assertEqual(count("    } __except (inspectSample::__filter_2()) {"), (0, 0, 0))
        # A call in the handler body still counts.
        self.assertEqual(count("    } __except (sampleReader::__filter_3()) { reportError(a2); }"), (1, 1, 1))


class Statements(unittest.TestCase):
    def test_a_dereference_or_product_at_the_start_of_a_statement_is_code(self):
        self.assertEqual(count("    return *sub_1234(x);"), (1, 0, 1))
        self.assertEqual(count("    v3 * GetFoo(a);"), (1, 1, 1))
        self.assertEqual(count("    x = *GetFoo(a);"), (1, 1, 1))
        # A definition with a pointer return type still declares.
        self.assertEqual(count("    static inline PVOID * GetFoo(void) {"), (0, 0, 0))

    def test_comment_markers_inside_literals_are_text(self):
        # A wide string contains URI punctuation and the apparent comment opening.
        line = 'sub_4201(L"example://fixture/*test" /* source-text comment */);'
        self.assertEqual(m.code_text(line), 'sub_4201(L"example://fixture/*test" );')
        row = m.analyze_cuts_c(["void sub_4170(void) {", "    " + line, "}"], {"instruction_count": 4})
        self.assertEqual((row["calls"], row["named_calls"], row["calls_with_args"]), (1, 0, 1))
        line = '  sub_2(var1, "/* not a comment */"); // a comment (x)'
        self.assertEqual(m.code_text(line), '  sub_2(var1, "/* not a comment */"); ')
        row = m.analyze_borer(["// sub_1 @ 0x1: 4 instructions, 1 blocks", line])
        self.assertEqual((row["calls"], row["named_calls"], row["calls_with_args"]), (1, 0, 1))


class Typedefs(unittest.TestCase):
    def test_a_typedef_is_no_call_and_its_name_casts(self):
        # A vector declarator and compiler helper add no calls.

        lines = ["typedef uint64_t pair_words __attribute__((vector_size(16), aligned(8)));",
                 "a2->field_0x14 = (uint128_t)(__builtin_shufflevector((pair_words)(var5), (pair_words)(var5), 1, 2));",
                 "sub_5810(a2, var3);"]
        self.assertEqual(sites(lines[0]), [])
        self.assertEqual(m.c_calls(lines), (1, 0, 1))  # The unnamed call is sub_5810.


class FunctionCounts(unittest.TestCase):
    def test_both_renderers_count_the_fixture_indirect_calls(self):
        cuts = ["uint64_t sub_7100(uint64_t rdx, uint64_t rcx) {",
                 "    uint64_t wait = (**(uint64_t*)(rdx + 0x18))(rcx + 3, *(uint64_t*)(rdx + 8));",
                 "    if (wait < *(uint64_t*)(rdx + 8)) {",
                 "        signal_error();",
                 "        __trap();",
                 "    }",
                 "    if ((uint8_t)(**(uint64_t*)(rdx + 0x28))(rcx, wait) == 9) {",
                 "    }", "}"]
        row = m.analyze_cuts_c(cuts, {"instruction_count": 37})
        # One named call without arguments and two indirect calls with arguments.
        # __trap is a helper.
        self.assertEqual((row["calls"], row["named_calls"], row["calls_with_args"]), (3, 1, 2))
        borer = ["// sub_7100 @ 0x7100: 37 instructions, 9 blocks",
                 "extern void signal_error(void);",
                 "static inline void sub_9120(void) { if (ready == 0) { signal_error(); } }",
                 "var4 = ((uint64_t (*)(uint64_t, uint64_t))(a2->field_0x18))(a3 + 3, a2->field_0x8);",
                 "var3 = ((uint64_t (*)(uint64_t))(a2->field_0x28))(a3);"]
        row = m.analyze_borer(borer)
        # The two indirect calls; the prototype and the helper's body are
        # not this function's calls, and the helper's `if` is not its
        # control flow.
        self.assertEqual((row["calls"], row["named_calls"], row["calls_with_args"]), (2, 0, 2))
        self.assertFalse(row["control"])


class GhidraCallRule2(unittest.TestCase):
    """Ghidra's C (ghidra-compare) under rule 2: the same parser, with Ghidra's own
    placeholders and operations. Lines written in Ghidra 12.2's spelling."""

    TEXT = ["/* WARNING: Unknown calling convention */",
            "",
            "ulonglong FUN_140002000(longlong param_1,uint param_2)",
            "",
            "{",
            "  ulonglong uVar1;",
            "  code *pcVar2;",
            "  ",
            "  uVar1 = FUN_140001000(param_1,DAT_140003000);",
            "  LOCK();",
            "  uVar1 = CONCAT44((int)(uVar1 >> 0x20),param_2);",
            "  if (param_2 == 0) {",
            "    func_0x140009000();",
            "    HeapFree(DAT_140004000,0,param_1);",
            "  }",
            "  (*pcVar2)(uVar1);",
            "  return uVar1;",
            "}"]

    def test_placeholders_unnamed_operations_dropped(self):
        row = m.analyze_ghidra(self.TEXT, 20, frozenset({"HeapFree"}), ["LOCK"])
        # FUN_ (args), func_0x (no args), HeapFree (named, args), (*pcVar2) (args);
        # LOCK is a user op and CONCAT44 a p-code helper: neither is a call.
        self.assertEqual((row["calls"], row["named_calls"], row["calls_with_args"]), (4, 1, 3))
        # Rule 1 (ghidra-compare-1) counted LOCK and CONCAT44 as named calls.
        self.assertEqual((row["calls_rule1"], row["named_calls_rule1"]), (6, 3))
        self.assertTrue(row["structured"])

    def test_cuts_and_borer_vocabulary_unchanged(self):
        # Ghidra's placeholders are Ghidra's only: for the other tools a FUN_ name is a
        # name, as it was before Ghidra joined.
        self.assertEqual(count("v1 = FUN_140001000(a1);"), (1, 1, 1))
        self.assertEqual(m.ANONYMOUS.pattern, r"(sub|fn|loc|func|j)_[0-9a-f]+")

    def test_casts_to_ghidra_types_are_not_calls(self):
        # Ghidra's own type names in casts; none of these lines calls anything.
        for line in ["  puVar1 = (uint *)((int)puVar4 + uVar6);",
                     "  *(undefined8 *)((longlong)param_1 + 8) = 0;",
                     "  uVar9 = (uint)(sdword)_block_size;",
                     "  y = (ulong)(ushort)(a >> 6);",
                     "  z = (undefined1 [16])(a);",
                     "  IVar2 = (ID)(param_1 + 8);"]:
            self.assertEqual(m.c_calls_ghidra([line], types=frozenset({"ID"})), (0, 0, 0), line)
        # Calls through a cast pointer and calls inside casts stay calls.
        self.assertEqual(m.c_calls_ghidra(["  (**(code **)(param_1 + 8))(param_2);"]), (1, 0, 1))
        self.assertEqual(m.c_calls_ghidra(["  if ((uint)strlen(s) == 0) {"]), (1, 1, 1))
        self.assertEqual(m.c_calls_ghidra(["  f((byte)x, g(y));"]), (2, 2, 2))

    def test_wrapped_call_keeps_its_name(self):
        # Ghidra moves a long argument list to the next line.
        body = ["  uVar3 = ReadSampleDescriptorWithOptions",
                "                    (param_1,param_3,param_4,",
                "                     param_5);"]
        self.assertEqual(m.c_calls_ghidra(body), (1, 1, 1))
        self.assertEqual(len(m.ghidra_statements(body)), 1)

    def test_declared_types_are_collected(self):
        text = ["ID Foo::bar(ID param_1,SEL param_2)", "{", "  class_t *pcStack_18;", "  ID IVar2;", "  ", "}"]
        names = m.ghidra_type_names(text, "typedef qword Cache;\nstruct class_rw_t {\n};")
        self.assertTrue({"ID", "SEL", "class_t", "Cache", "class_rw_t"} <= names)



if __name__ == "__main__":
    unittest.main()
