"""Replay saved CIL pseudocode from a locally assembled test fixture."""

from argparse import ArgumentParser
import json
from pathlib import Path
import shutil
import subprocess


def output(*command):
    return json.loads(subprocess.check_output(command))


def main():
    parser = ArgumentParser(description=__doc__)
    for name in ('cuts', 'dotnet', 'verifier', 'fixture', 'work'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir()
    input_file = work / 'ObjectFixture.dll'
    shutil.copyfile(args.fixture, input_file)
    oracle = (args.dotnet.resolve(), args.verifier.resolve())
    inventory = output(*oracle, input_file)
    store = work / 'store'
    cli = args.cuts.resolve()
    snapshot = output(cli, 'import', input_file, '--store', store)
    binary = inventory['binary_id']
    assert snapshot['binary_id'] == binary
    pins = {
        method['name']: (hex(method['token']), output(cli, 'cil-decompile', binary,
                                                     hex(method['token']), '--store', store))
        for method in inventory['methods']
    }

    def pages():
        results = {}
        for name, (token, pin) in pins.items():
            lines = []
            offset = 0
            while offset is not None:
                page = output(cli, 'cil-read-decompilation', binary, token,
                              pin['artifact_id'], '--store', store, '--offset', str(offset))
                assert page['artifact'] == pin and page['offset'] == offset
                lines.extend(page['lines'])
                offset = page['next_offset']
            assert len(lines) == pin['line_count']
            results[name] = dict(artifact=pin, lines=lines)
        return results

    online = pages()
    input_file.rename(work / 'offline-input.dll')
    Path(snapshot['path']).rename(work / 'offline-snapshot.dll')
    assert pages() == online
    saved = work / 'saved-rows.json'
    saved.write_text(json.dumps(online, indent=2) + '\n')
    report = output(*oracle, args.fixture.resolve(), saved)
    report['offline_reopened'] = len(online)
    (work / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f"Verified {report['instructions']} source rows and {report['runtime_cases']} runtime cases")


if __name__ == '__main__':
    main()
