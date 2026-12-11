"""Tests of score.py on hand-made exports (python3 -m unittest test_score).

Batch 4 scored cuts 0 of 3,936 vectors: its export was the C-like profile
(condensed lines, a provenance document in the SSA slot) and the scorer only
read the legacy SSA listing, so every routine was rejected as
source_evidence_mismatch. These rows are laid out by hand from the fixture's
encodings (`mov w0, #0x29` is 20058052, `ret` c0035fd6, `b .` 00000014; see
llvm-objdump of the fixture) and the documented token and provenance formats
(src/decompile/tokens.rs, src/decompile/provenance.rs)."""
import base64
import unittest

import score

SHA = 'ab' * 32


def instruction(address, raw):
    return dict(address=hex(address), file_offset=address - 0x1000 + 0x100, size=4, bytes=raw)


def truth():
    return dict(sha256=SHA, entry='0x1000', behavior_vectors=2,
                executable_segments=[dict(address='0x1000', file_offset=0x100, size=12)],
                routines={
                    '0x1000': dict(name='_start', address='0x1000', file_offset=0x100, size=4,
                                   instructions=[instruction(0x1000, '00000014')], vectors=[]),
                    '0x1004': dict(name='bench_constant_01', address='0x1004', file_offset=0x104, size=8,
                                   instructions=[instruction(0x1004, '20058052'), instruction(0x1008, 'c0035fd6')],
                                   vectors=[dict(x=0, y=0, initial_memory=0, returned=41, final_memory=0)] * 2)})


def row(address, raws, lines, provenance, ir_extra=None, graph_successors=()):
    insns = [dict(address=hex(address + 4 * i), size=4, bytes=raw) for i, raw in enumerate(raws)]
    ir_insns = [dict(address=address + 4 * i, size=4, bytes=raw, **(ir_extra or {})) for i, raw in enumerate(raws)]
    blob = bytes.fromhex(''.join(raws))
    return dict(candidate=dict(address=hex(address), name={0x1000: '_start', 0x1004: 'bench_constant_01'}[address],
                               evidence=[dict(kind='elf_symbol', dynamic=False, declared_size=len(blob))]),
                result=dict(status='complete'),
                observed=[dict(address=hex(address), binary_id=SHA, file_offset=address - 0x1000 + 0x100,
                               source_index=0, data_base64=base64.b64encode(blob).decode())],
                blocks=[dict(start=hex(address), instructions=insns, successors=list(graph_successors))],
                ir=dict(document=dict(entry=address, blocks=[dict(start=address, instructions=ir_insns,
                                                                  successors=[int(s, 16) for s in graph_successors])])),
                ssa=dict(document=provenance), lines=lines)


def native_capture(with_tokens=True):
    # `uint64_t sub_1004() {` / `    return 0x29;` / `}`: the return line's
    # source is the mov; its `return` keyword token (kind 0) cites origin 2,
    # the ret, and the literal (kind 6) origin 1, the mov.
    tokens = lambda *t: dict(tokens=list(t)) if with_tokens else {}
    constant = row(0x1004, ['20058052', 'c0035fd6'], [
        dict(source=None, text='uint64_t sub_1004() {', **tokens([0, 8, 9, 0, 2])),
        dict(source=dict(address=0x1004, size=4, bytes='20058052'), text='    return 0x29;',
             **tokens([4, 6, 0, 2, 2], [11, 4, 6, 1, 1])),
        dict(source=None, text='}')],
        dict(entry=0x1004, schema_version=9, instructions=[[0x1004, 4, 0], [0x1008, 4, 0]],
             origins=[[], [0], [1]]))
    # The self loop: its branch became the loop's structure (fate 8), which
    # needs no token.
    loop = row(0x1000, ['00000014'], [
        dict(source=None, text='void sub_1000() {'), dict(source=None, text='    while (true) {'),
        dict(source=None, text='    }'), dict(source=None, text='}')],
        dict(entry=0x1000, schema_version=9, instructions=[[0x1000, 4, 8]], origins=[[]]),
        ir_extra=dict(effects=[dict(kind='branch', condition=None, target=dict(kind='direct', address=0x1000))]),
        graph_successors=['0x1000'])
    return dict(rows=[loop, constant], ranges=[], progress=dict(unexplored_range_count=0))


class NativeProfile(unittest.TestCase):
    def setUp(self):
        self.calls = []

        def fake_replay(trial, sources, omitted, adaptations):
            self.calls.append((sources, omitted))
            return dict(status='ran', passed_vectors=2, total_vectors=2,
                        routines={'0x1004': dict(status='passed', passed=2)})
        self.saved, score.replay_text = score.replay_text, fake_replay

    def tearDown(self):
        score.replay_text = self.saved

    def test_condensed_lines_with_tokens_are_evidence_and_their_text_is_replayed(self):
        result = score.score(native_capture(), truth(), dict(reopened_graph_pseudocode_ir_ssa=2), trial='.')
        self.assertEqual(result['issues'], [])
        self.assertEqual(result['source_evidence']['exact_instructions'], 3)
        self.assertEqual(result['coverage']['accounted_executable_bytes'], 12)
        self.assertEqual(result['semantic_correctness'], dict(vectors_passed=2, vectors_total=2, self_loop=True))
        (sources, omitted), = self.calls
        self.assertEqual(omitted, [])
        self.assertEqual(sources['0x1004'], 'unsigned candidate_bench_constant_01(unsigned a1, unsigned a2, '
                                            'volatile unsigned *a3)\n{\n    return 0x29;\n}\n')

    def test_a_ret_no_token_cites_is_not_evidence(self):
        # The batch 4 export read its lines without tokens: the ret is then
        # cited by nothing, and the routine is rejected rather than scored.
        result = score.score(native_capture(with_tokens=False), truth(),
                             dict(reopened_graph_pseudocode_ir_ssa=2), trial='.')
        self.assertEqual([(i['address'], i['reason']) for i in result['issues']],
                         [('0x1004', 'source_evidence_mismatch')])
        self.assertIn('0x1008', result['issues'][0]['value'])

    def test_an_entry_rejected_before_its_loop_is_checked_is_an_issue_not_a_crash(self):
        # The self loop's export has the wrong bytes: its source evidence is
        # rejected before the loop check runs; scoring still completes and
        # says the loop was not verified.
        capture = native_capture()
        capture['rows'][0]['observed'][0]['data_base64'] = base64.b64encode(b'\x1f\x20\x03\xd5').decode()
        result = score.score(capture, truth(), dict(reopened_graph_pseudocode_ir_ssa=2), trial='.')
        self.assertIn(('0x1000', 'source_evidence_mismatch'),
                      [(i['address'], i['reason']) for i in result['issues']])
        self.assertFalse(result['semantic_correctness']['self_loop'])

    def test_an_instruction_cut_by_the_output_limit_is_not_evidence(self):
        # The same constant routine, but the ret's fate is 9 (output limit)
        # and no token cites it: the text never printed its statement.
        capture = native_capture()
        constant = capture['rows'][1]
        constant['ssa']['document']['instructions'][1][2] = 9
        constant['lines'][1]['tokens'] = [[11, 4, 6, 1, 1]]
        result = score.score(capture, truth(), dict(reopened_graph_pseudocode_ir_ssa=2), trial='.')
        self.assertEqual([(i['address'], i['reason']) for i in result['issues']],
                         [('0x1004', 'source_evidence_mismatch')])

    def test_text_adaptation_binds_registers_and_marks_a_missing_return(self):
        lines = [dict(text='void sub_2000(uint64_t x0, uint64_t x1, uint64_t x2) {'),
                 dict(text='    *(uint32_t*)x2 = (uint32_t)x0 + 0x29;'), dict(text='    return;'), dict(text='}')]
        source, omitted, notes = score.cuts_source('bench_store_01', lines)
        self.assertTrue(omitted)
        self.assertIn('    uint64_t x0 = (uint64_t)a1; (void)x0;', source)
        self.assertIn('    uint64_t x2 = (uint64_t)(uintptr_t)a3; (void)x2;', source)
        self.assertIn('return 0; /* harness placeholder */', source)
        self.assertEqual(len(notes), 2)
        with self.assertRaises(AssertionError):
            score.cuts_source('f', [dict(text='int f(int a) {'), dict(text='}')])


if __name__ == '__main__':
    unittest.main()
