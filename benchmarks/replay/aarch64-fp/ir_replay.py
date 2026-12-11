import re
import struct
from collections import Counter

operations = {
    'add': 'fadd', 'subtract': 'fsub', 'multiply': 'fmul', 'divide': 'fdiv',
    'fused_multiply_add': 'fmadd', 'fused_multiply_subtract': 'fmsub',
    'negated_fused_multiply_add': 'fnmadd', 'negated_fused_multiply_subtract': 'fnmsub',
    'abs': 'fabs', 'negate': 'fneg', 'square_root': 'fsqrt',
    'compare': 'fcmp', 'compare_signaling': 'fcmpe', 'convert': 'fcvt',
}
compares = {'fcmp', 'fcmpe'}
condition_names = 'eq ne hs lo mi pl vs vc hi ls ge lt gt le'.split()
fp_width = {32: 's', 64: 'd'}
gp_width = {32: 'w', 64: 'x'}

def reg_name(slice_, family, width):
    root = slice_['root']
    assert slice_['low_bit'] == 0 and slice_['bits'] == width, slice_
    assert root.startswith(family) and root[1:].isdigit() and 0 <= int(root[1:]) < (32 if family == 'v' else 31), slice_
    return root[1:]

def read_slice(value):
    assert value['kind'] == 'read' and value['location']['kind'] == 'register', value
    return value['location']['slice']

def read_fp(value, width):
    return fp_width[width] + reg_name(read_slice(value), 'v', width)

def write_slice(effect):
    destination = effect['destination']
    assert effect['kind'] == 'write' and destination['kind'] == 'register', effect
    return destination['slice']

def reconstruct(effect):
    if effect['kind'] == 'aarch64_float':
        op = operations[effect['op']]
        width = effect['bits']
        operands = effect['operands']
        if op in compares:
            assert effect['destination'] is None and effect['merge_from'] is None and len(operands) == 2, effect
            rhs = operands[1]
            if rhs['kind'] == 'constant':
                assert rhs['bits'] == width and rhs['value'] == 0, rhs
                rhs_syntax = '#0.0'
            else:
                rhs_syntax = read_fp(rhs, width)
            return f'{op} {read_fp(operands[0], width)}, {rhs_syntax}'

        if op == 'fcvt':
            assert len(operands) == 1
            source_width = 96 - width
        else:
            assert len(operands) == (3 if op in {'fmadd', 'fmsub', 'fnmadd', 'fnmsub'} else 1 if op in {'fabs', 'fneg', 'fsqrt'} else 2), effect
            source_width = width
        output = reg_name(effect['destination'], 'v', 128)
        merge = reg_name(effect['merge_from'], 'v', 128)
        args = [read_fp(value, source_width) for value in operands]
        assert merge == (args[-1][1:] if len(args) == 3 else args[0][1:] if len(args) == 2 else output), effect
        return f'{op} {fp_width[width]}{output}, ' + ', '.join(args)

    destination = write_slice(effect)
    value = effect['value']
    if destination['root'].startswith('x'):
        width = destination['bits']
        output = gp_width[width] + reg_name(destination, 'x', width)
        assert effect['zero_extend_upper'] == (width == 32), effect
        return f'fmov {output}, {read_fp(value, width)}'

    output = reg_name(destination, 'v', 128)
    assert value['kind'] == 'extend' and value['bits'] == 128 and not value['signed'] and not effect['zero_extend_upper'], effect
    value = value['value']
    if value['kind'] == 'read':
        slice_ = read_slice(value)
        width = slice_['bits']
        if slice_['root'].startswith('x'):
            source = gp_width[width] + reg_name(slice_, 'x', width)
        else:
            source = read_fp(value, width)
    elif value['kind'] == 'constant':
        width = value['bits']
        if value['value'] == 0:
            source = gp_width[width] + 'zr'
        else:
            number = struct.unpack({32: '<f', 64: '<d'}[width], value['value'].to_bytes(width//8, 'little'))[0]
            source = f'#{number!r}'
    else:
        assert value['kind'] == 'select', effect
        width = value['bits']
        assert value['condition']['kind'] == 'aarch64', value
        return f"fcsel {fp_width[width]}{output}, {read_fp(value['when_true'], width)}, {read_fp(value['when_false'], width)}, {condition_names[value['condition']['code']]}"
    return f'fmov {fp_width[width]}{output}, {source}'

def register_reads(value):
    if value['kind'] == 'read':
        return {read_slice(value)['root']}
    if value['kind'] == 'constant':
        return set()
    if value['kind'] == 'extend':
        return register_reads(value['value'])
    assert value['kind'] == 'select' and value['condition']['kind'] == 'aarch64', value
    return {'nzcv'} | register_reads(value['when_true']) | register_reads(value['when_false'])

def verify_ssa(effect, binding, definitions):
    assert binding['effect_index'] == 0, binding
    def variables(ids):
        return {definitions[id].get('root', definitions[id]['kind']) for id in ids}
    if effect['kind'] == 'aarch64_float':
        expected_reads = {'fpcr'}.union(*(register_reads(value) for value in effect['operands']))
        expected_writes = {'nzcv'} if effect['destination'] is None else {effect['destination']['root']}
        if effect['merge_from'] is not None:
            expected_reads.add(effect['merge_from']['root'])
        if effect['op'] not in {'abs', 'negate'}:
            expected_reads.add('fpsr')
            expected_writes.add('fpsr')
    else:
        expected_reads = register_reads(effect['value'])
        expected_writes = {effect['destination']['slice']['root']}
    assert variables(binding['reads']) == expected_reads and variables(binding['writes']) == expected_writes, (effect, binding, expected_reads, expected_writes, variables(binding['reads']), variables(binding['writes']))

def source_address(value):
    return int(value, 16) if isinstance(value, str) else value


def load_replay(entries):
    """Reconstruct encoding witnesses using saved IR values and check SSA root bindings."""
    generated = {}
    unique_bytes = {}
    forms = Counter()
    count_ssa = 0
    for entry in entries:
        ir_doc = entry['ir']['document']
        ssa_doc = entry['ssa']['document']
        source = {source_address(i['address']): i for b in entry['blocks'] for i in b['instructions']}
        bindings = {i['address']: i for b in ssa_doc['blocks'] for i in b['instructions']} if ssa_doc else {}
        definitions = {d['id']: d['variable'] for d in ssa_doc['definitions']} if ssa_doc else {}
        assert ir_doc['schema_version'] >= 28, ir_doc['schema_version']
        for block in ir_doc['blocks']:
            for instruction in block['instructions']:
                address = instruction['address']
                actual = source[address]
                asm = actual['text']
                mnemonic = asm.split()[0]
                if mnemonic not in set(operations.values()) | {'fmov', 'fcsel'}:
                    continue
                if not re.fullmatch(r'f\w+ [sdwx](?:[0-9]+|zr)(?:, (?:[sdwx](?:[0-9]+|zr)|#[+-]?[0-9]+(?:\.[0-9]+)?|[a-z]{2}))+',asm):
                    continue
                assert instruction['status'] == 'exact', (actual, instruction)
                assert instruction['bytes'] == actual['bytes'] and len(instruction['effects']) == 1, (actual, instruction)
                effect, = instruction['effects']
                regenerated = reconstruct(effect)
                binding, = bindings[address]['effects']
                verify_ssa(effect, binding, definitions)
                count_ssa += 1
                assert generated.setdefault(address, regenerated) == regenerated, (actual, instruction)
                assert unique_bytes.setdefault(actual['bytes'], regenerated) == regenerated, (actual, instruction)
                forms[mnemonic] += 1
    assert generated and count_ssa, (len(generated), count_ssa)
    print(f'IR {len(generated)} unique addresses, {len(unique_bytes)} unique instruction words, {count_ssa} SSA effect binding checks including overlapping captures')
    print('Per mnemonic including overlapping captures', dict(sorted(forms.items())))
    return generated, unique_bytes
