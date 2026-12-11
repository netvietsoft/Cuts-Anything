import os, subprocess, json, sys

class MCP:

    def __init__(self, engine):
        self.seq = 0
        self.engine = engine
        bor = [os.environ.get('BORER_BIN', 'borer')]
        rea = [os.environ.get('REA_NODE', 'node'), os.path.join(os.environ.get('REA_PACKAGE', ''), 'scripts/rea.mjs'), '--mcp']
        self.proc = subprocess.Popen(rea if engine == 'rea' else bor, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(os.environ.get('BENCH_MCP_ERR', engine + '/mcp.err'), 'w'), text=True)
        self.send('initialize', {'protocolVersion': '2025-03-26', 'capabilities': {}, 'clientInfo': {'name': 'whole', 'version': '1'}})
        self.send('notifications/initialized')

    def send(self, method, params=None):
        req = dict(jsonrpc='2.0', method=method)
        if params is not None:
            self.seq += 1
            req.update(id=self.seq, params=params)
        self.proc.stdin.write(json.dumps(req) + '\n')
        self.proc.stdin.flush()
        if params is None:
            return
        for line in self.proc.stdout:
            r = json.loads(line)
            if r.get('id') == self.seq:
                if 'error' in r:
                    raise RuntimeError(r['error'])
                return r['result']
        raise RuntimeError('eof')

    def call(self, tool, **kwargs):
        return self.send('tools/call', dict(name=tool, arguments=kwargs))

    def close(self):
        self.proc.stdin.close()
        self.proc.wait(timeout=20)
if __name__ == '__main__':
    m = MCP(sys.argv[1])
    with open(m.engine + '/tools.json', 'w') as f:
        json.dump(m.send('tools/list', {}), f, indent=2)
    m.close()
