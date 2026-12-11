import base64
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

MASK = (1 << 32) - 1
RETURN = 0x70002000
POINTER = 0x70001000

def mask(bits):
    return (1 << bits) - 1


def execute(ir, ssa, vector):
    registers = dict(x0=vector['x'], x1=vector['y'], x2=POINTER, x30=RETURN)
    memory = {POINTER - 4: 0x13579bdf, POINTER: vector['initial_memory'], POINTER + 4: 0x2468ace0}
    before = memory.copy()
    definitions, latest = {}, {}
    for definition in ssa['definitions']:
        origin, variable, index = definition['origin'], definition['variable'], definition['id']
        key = variable.get('root', variable['kind'])
        definitions[index] = (origin, key)
        if origin['kind'] == 'live_in':
            latest[key] = index
    carry = None

    def read_register(register):
        return (registers[register['root']] >> register['low_bit']) & mask(register['bits'])

    def addr(a):
        assert a['absolute'] is None and a['index'] is None and a['segment'] is None
        return (read_register(a['base']) + a['displacement']) & mask(a['address_bits'])

    def expression(e):
        match e['kind']:
            case 'constant':
                return e['value'] & mask(e['bits'])
            case 'read':
                location = e['location']
                if location['kind'] == 'register':
                    return read_register(location['slice'])
                assert location['kind'] == 'memory' and location['bits'] == 32
                return memory[addr(location['address'])]
            case 'binary':
                left, right = expression(e['left']), expression(e['right'])
                match e['op']:
                    case 'add': value = left + right
                    case 'xor': value = left ^ right
                    case 'multiply': value = left * right
                    case 'shift_right': value = left >> right
                    case _: raise ValueError(e)
                return value & mask(e['bits'])
            case 'select':
                assert e['condition'] == {'kind': 'aarch64', 'code': 3} and carry is not None
                choice = 'when_false' if carry else 'when_true'
                return expression(e[choice]) & mask(e['bits'])
            case _:
                raise ValueError(e)

    assert ir['status'] == ssa['status'] == 'complete'
    assert len(ir['blocks']) == len(ssa['blocks']) == 1
    ir_block, ssa_block = ir['blocks'][0], ssa['blocks'][0]
    assert not ir_block['successors'] and not ssa_block['phis'] and not ssa['issues']
    assert ir_block['start'] == ssa_block['start'] == ir['entry'] == ssa['entry']
    instructions = list(zip(ir_block['instructions'], ssa_block['instructions'], strict=True))
    assert instructions
    for i, (instruction, versioned) in enumerate(instructions):
        assert instruction['status'] == 'exact' and not versioned['clobbers']
        assert instruction['address'] == versioned['address']
        for index, (effect, bindings) in enumerate(zip(instruction['effects'], versioned['effects'], strict=True)):
            assert bindings['effect_index'] == index
            for used in bindings['reads']:
                assert latest[definitions[used][1]] == used
            match effect['kind']:
                case 'write':
                    location, value = effect['destination'], expression(effect['value'])
                    if location['kind'] == 'register':
                        reg = location['slice']
                        written = reg['root']
                        assert reg['low_bit'] == 0
                        assert reg['bits'] == 64 or effect['zero_extend_upper']
                        registers[written] = value & mask(reg['bits'])
                    else:
                        assert location['kind'] == 'memory' and location['bits'] == 32
                        location_address = addr(location['address'])
                        assert location_address in memory
                        memory[location_address] = value & MASK
                        written = 'memory'
                case 'flags':
                    assert (effect['bits'], effect['op'], effect['rule']) == (32, 'subtract', 'aarch64_subtract')
                    carry = expression(effect['left']) >= expression(effect['right'])
                    written = 'nzcv'
                case 'register_return':
                    assert i == len(instructions) - 1 and expression(effect['target']) == RETURN
                    assert not bindings['writes']
                    assert versioned['integer_return_register'] == latest['x0']
                    assert versioned.get('memory_at_return') == latest.get('memory')
                    return (registers['x0'] & MASK, memory[POINTER],
                            memory[POINTER - 4] == before[POINTER - 4] and
                            memory[POINTER + 4] == before[POINTER + 4])
                case _:
                    raise ValueError(effect)
            version, = bindings['writes']
            origin, variable = definitions[version]
            assert variable == written and origin == dict(kind='effect', block=ir_block['start'],
                instruction=instruction['address'], effect_index=index)
            latest[variable] = version
    raise ValueError('missing return')


def instruction_tuples(records):
    return [(hex(r['address']) if isinstance(r['address'], int) else r['address'], r['size'], r['bytes'])
            for r in records]


def native_profile(row):
    """The C-like profile stores its provenance document (the instruction
    table and the origin sets tokens cite) where the legacy profile stores
    SSA; its lines are C, not the SSA listing the executor below reads."""
    document = row.get('ssa', {}).get('document', {})
    return 'definitions' not in document and {'instructions', 'origins'} <= document.keys()


# Fate codes of the provenance table (src/decompile/provenance.rs, an
# append-only stored format) that record an instruction no token needs to
# cite: it had no effect, was unreachable, or was eliminated for a recorded
# reason (dead, forwarded, never executed, unobserved, became the structure
# of a loop or branch). Lowered (0) and opaque (2) must be cited, and so must
# an instruction cut by the output limit (9): its statement was never printed,
# so the text does not account for it.
FATES_WITHOUT_TOKEN = {1: 'no_effect', 3: 'unreachable', 4: 'dead', 5: 'forwarded', 6: 'never_executed',
                       7: 'unobserved', 8: 'structured'}


def cited_addresses(row):
    """Instructions the pseudocode accounts for: every line's source span,
    every instruction a token of the line cites through the provenance
    document's origin sets, and every instruction whose recorded fate needs
    no token."""
    provenance = row['ssa']['document']
    table, origins = provenance['instructions'], provenance['origins']
    cited = {address for address, _, fate in table if fate in FATES_WITHOUT_TOKEN}
    for line in row['lines']:
        if line['source']:
            cited.add(line['source']['address'])
        for token in line.get('tokens') or []:
            for member in origins[token[3]]:
                cited.add(table[member][0])
    return cited


# The definition is `sub_<entry>`, or the function's own symbol name when
# the binary has one (cuts's callee-names-v7 and later).
HEADER = re.compile(r'^(uint64_t|void) (sub_[0-9a-f]+|[A-Za-z_~][\w:~]*)\(([^)]*)\) \{$')
ARGUMENTS = {'x0': 'a1', 'x1': 'a2', 'x2': 'a3'}


def cuts_source(name, lines):
    """cuts's text for one routine as a candidate of the oracle's C ABI
    (`unsigned f(unsigned, unsigned, volatile unsigned *)`), adapted as
    Borer's text is (adapt_competitors.py): the AArch64 argument registers
    the text names are bound to the ABI's arguments, zero-extended; a `void`
    result is a missing return, scored on memory alone and given no credit.
    Returns (source, return_omitted, adaptations)."""
    text = [line['text'] for line in lines if not line['text'].lstrip().startswith('//')]
    header = HEADER.fullmatch(text[0])
    assert header and text[-1] == '}', text[:1]
    result, _, params = header.groups()
    bound = []
    for param in filter(None, (p.strip() for p in params.split(','))):
        declared = re.fullmatch(r'uint64_t (x[0-2])', param)
        assert declared, param
        register = declared[1]
        value = f'(uint64_t)(uintptr_t){ARGUMENTS[register]}' if register == 'x2' else f'(uint64_t){ARGUMENTS[register]}'
        bound.append(f'    uint64_t {register} = {value}; (void){register};')
    adaptations = ['bind the AArch64 argument registers the text names (x0, x1, x2) to the '
                   'original 32-bit unsigned / volatile pointer ABI, zero-extended']
    body = text[1:-1]
    omitted = result == 'void'
    if omitted:
        body = [re.sub(r'\breturn;', 'return 0; /* harness placeholder */', line) for line in body]
        body.append('    return 0; /* harness placeholder; omitted return receives no credit */')
        adaptations.append('return absent; adapt void for the harness and score memory alone')
    source = '\n'.join([f'unsigned candidate_{name}(unsigned a1, unsigned a2, volatile unsigned *a3)',
                        '{', *bound, *body, '}', ''])
    return source, omitted, adaptations


def check_loop_native(row, expected):
    addr = int(expected['address'], 16)
    ir = row['ir']['document']
    block, = ir['blocks']
    instruction, = block['instructions']
    graph, = row['blocks']
    text = '\n'.join(line['text'] for line in row['lines'])
    return (ir['entry'] == block['start'] == instruction['address'] == addr
            and block['successors'] == [addr] and graph['successors'] == [hex(addr)]
            and instruction['effects'] == [dict(kind='branch', condition=None,
                                                target=dict(kind='direct', address=addr))]
            and re.search(r'(?m)^\s*while \(true\) \{\s*\}\s*\}?\s*$', text) is not None)


def check_loop(row, expected):
    addr = int(expected['address'], 16)
    target = dict(kind='direct', address=addr)
    ir = row['ir']['document']
    block, = ir['blocks']
    instruction, = block['instructions']
    graph, = row['blocks']
    text = '\n'.join(line['text'] for line in row['lines'])
    return (ir['entry'] == block['start'] == instruction['address'] == addr
            and block['successors'] == [addr] and graph['successors'] == [hex(addr)]
            and instruction['effects'] == [dict(kind='branch', condition=None, target=target)]
            and re.search(rf'(?m)^L_{addr:x}:\s+goto L_{addr:x};$', text) is not None)


def score(capture, truth, reopening, trial=None):
    routines = truth['routines']
    rows = capture['rows']
    actual = {row['candidate']['address']: row for row in rows}
    counts = Counter(row['result']['status'] for row in rows)
    behavioral_pass = 0
    loop = False
    tuples = []
    records = []
    issues = []
    # The C-like profile's text is compiled and run against the oracle, as
    # Borer's is (score_c.py); the legacy profile is executed from its IR and
    # SSA below. Both must first account for every instruction.
    sources, omitted, adaptations = {}, [], {}
    profiles = Counter()
    for addr, specimen in routines.items():
        row = actual.get(addr)
        if row is None:
            issues.append(dict(address=addr, reason='missing'))
            continue
        native = row['observed']
        is_native = False
        try:
            observed, = native
            assert observed['address'] == addr and observed['binary_id'] == truth['sha256']
            assert observed['file_offset'] == specimen['file_offset'] and observed['source_index'] == 0
            raw = base64.b64decode(observed['data_base64'])
            assert len(raw) == specimen['size']
            original = instruction_tuples(specimen['instructions'])
            ir = row['ir']['document']
            ssa = row['ssa']['document']
            is_native = native_profile(row)
            assert instruction_tuples(i for b in row['blocks'] for i in b['instructions']) == original
            assert instruction_tuples(i for b in ir['blocks'] for i in b['instructions']) == original
            spans = sorted(set(instruction_tuples(l['source'] for l in row['lines'] if l['source'])))
            if is_native:
                # A line may condense several instructions (`mov w0, #41;
                # ret` is `return 0x29;`): its source span is one of them and
                # its tokens cite the others. Every span is an original
                # instruction, the provenance table lists exactly the
                # original instructions, and together the lines cite all.
                assert set(spans) <= set(original), 'a line cites an instruction outside the routine'
                assert ssa['entry'] == int(addr, 16)
                assert [(hex(a), s) for a, s, _ in ssa['instructions']] == [(i[0], i[1]) for i in original]
                missing = {i[0] for i in original} - {hex(a) for a in cited_addresses(row)}
                assert not missing, f'instructions no line or token cites: {sorted(missing)}'
            else:
                assert spans == original
            assert row['candidate']['name'] == specimen['name']
            assert {'kind':'elf_symbol', 'dynamic':False, 'declared_size':specimen['size']} in row['candidate']['evidence']
            assert raw.hex() == ''.join(i[2] for i in original)
            tuples.extend([[i['address'], i['file_offset'], i['size'], i['bytes']] for i in specimen['instructions']])
        except (AssertionError, KeyError, ValueError, IndexError, TypeError) as e:
            issues.append(dict(address=addr, reason='source_evidence_mismatch', value=str(e)))
            continue
        profiles['native' if is_native else 'legacy'] += 1

        if is_native:
            try:
                if addr == truth['entry']:
                    loop = check_loop_native(row, specimen)
                    assert loop, 'missing or incorrect self-loop'
                else:
                    sources[addr], void, adaptations[addr] = cuts_source(specimen['name'], row['lines'])
                    if void:
                        omitted.append(addr)
            except (AssertionError, IndexError, KeyError, TypeError, ValueError) as error:
                issues.append(dict(address=addr, reason='rendered_text_unusable', value=str(error)))
            continue

        passed = 0
        try:
            if addr == truth['entry']:
                loop = check_loop(row, specimen)
                assert loop, 'missing or incorrect self-loop'
            else:
                return_line, = [line for line in row['lines'] if 'return_to_address' in line['text']]
                return_instruction = ir['blocks'][-1]['instructions'][-1]
                return_ssa = ssa['blocks'][-1]['instructions'][-1]
                assert return_line['source']['address'] == return_instruction['address']
                assert f"x0 = d{return_ssa['integer_return_register']} at return" in return_line['text']
                if 'memory_at_return' in return_ssa:
                    assert f"memory = d{return_ssa['memory_at_return']} at return" in return_line['text']
                for i, vector in enumerate(specimen['vectors']):
                    expected_result = vector['returned'], vector['final_memory'], True
                    try:
                        result = execute(ir, ssa, vector)
                        assert result == expected_result, result
                        passed += 1
                    except (KeyError, ValueError, AssertionError) as error:
                        issues.append(dict(address=addr, reason='behavior_mismatch',
                                           vector=i, value=str(error)))
        except (AssertionError, IndexError, KeyError, TypeError, ValueError) as error:
            issues.append(dict(address=addr, reason='rendered_semantics_mismatch',
                               value=str(error)))
        behavioral_pass += passed
        records.append(dict(address=addr, name=specimen['name'], vectors_passed=passed,
                            vectors_expected=len(specimen['vectors']), status=row['result']['status']))
    text_replay = None
    if profiles['native']:
        text_replay = replay_text(trial, sources, omitted, adaptations)
        scored = text_replay.pop('routines', {})
        for addr, specimen in routines.items():
            row = actual.get(addr)
            if row is None or not native_profile(row):
                continue
            result = scored.get(addr)
            if addr == truth['entry']:
                records.append(dict(address=addr, name=specimen['name'], vectors_passed=0,
                                    vectors_expected=0, status=row['result']['status'], self_loop=loop))
                continue
            passed = (result or {}).get('passed', 0)
            behavioral_pass += passed
            records.append(dict(address=addr, name=specimen['name'], vectors_passed=passed,
                                vectors_expected=len(specimen['vectors']), status=row['result']['status'],
                                text_status=(result or {}).get('status', 'not_scored')))
            if result and result.get('status') not in ('passed', None):
                issues.append(dict(address=addr, reason=f"text_{result['status']}",
                                   value=str(result.get('diagnostic') or (result.get('failures') or [])[:1])[:400]))
    assert len(rows) == len(actual), 'duplicate discoveries'
    expected_addresses = set(routines)
    progress = capture['progress']
    assert progress['unexplored_range_count'] == len(capture['ranges'])
    exact_bytes = sum(row[2] for row in tuples)
    return dict(engine='Cuts Anything', tool_version='v40', function_discovery=dict(
        discovered=sorted(actual), missed=sorted(expected_addresses - actual.keys()),
        extra=sorted(actual.keys() - expected_addresses)),
        semantic_correctness=dict(vectors_passed=behavioral_pass, vectors_total=truth['behavior_vectors'],
        self_loop=loop), source_evidence=dict(exact_instructions=len(tuples),
        instruction_tuples_sha256=sha256(json.dumps(tuples, separators=(',', ':')).encode()).hexdigest(),
        exact_file_bytes=exact_bytes), coverage=dict(
        executable_bytes=truth['executable_segments'][0]['size'], accounted_executable_bytes=exact_bytes,
        unexplored_ranges=capture['ranges'], statuses={s:counts[s] for s in ('complete', 'partial', 'unsupported', 'failed')},
        durable_reopened=reopening['reopened_graph_pseudocode_ir_ssa']), records=records, issues=issues,
        profiles=dict(profiles), semantic_basis=(
            'text: cuts pseudocode compiled as C and run on the oracle vectors (score_c.py), as Borer\'s is'
            if profiles['native'] else 'IR and SSA executed, with the rendered return annotation checked'),
        text_replay=text_replay)


def replay_text(trial, sources, omitted, adaptations):
    """Compile and run the adapted text with score_c.py, the scorer Borer's
    text goes through, and return its report."""
    trial = Path(trial)
    normalized = trial / 'normalized.json'
    normalized.write_text(json.dumps(sources, indent=2) + '\n')
    (trial / 'return-omitted.json').write_text(json.dumps(omitted, indent=2) + '\n')
    (trial / 'adaptations.json').write_text(json.dumps(adaptations, indent=2) + '\n')
    behavior = trial / 'behavior.json'
    run = subprocess.run([sys.executable, str(Path(__file__).with_name('score_c.py')), str(normalized),
                          str(behavior), '--return-omitted', str(trial / 'return-omitted.json')],
                         capture_output=True, text=True, timeout=1800)
    if run.returncode or not behavior.exists():
        return dict(status='failed', exit_code=run.returncode, stderr_tail=run.stderr[-1500:], routines={})
    report = json.loads(behavior.read_text())
    return dict(status='ran', passed_vectors=report['passed_vectors'], total_vectors=report['total_vectors'],
                routine_counts=report['routine_counts'], return_omitted=len(omitted),
                compiler_flags=report['compiler_flags'], routines=report['routines'])


if __name__ == '__main__':
    capture_path, oracle_path, reopen_path, output_path = map(Path, sys.argv[1:])
    read = lambda path: json.loads(path.read_text())
    result = score(read(capture_path), read(oracle_path), read(reopen_path), trial=capture_path.parent)
    output_path.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({k:v for k,v in result.items() if k not in ('records','function_discovery')}, indent=2))

