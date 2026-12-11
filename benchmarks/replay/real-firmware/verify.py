from argparse import ArgumentParser
import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import plistlib
import shutil
from statistics import median
import struct
import sys
from time import perf_counter
import zipfile

parser = ArgumentParser()
parser.add_argument('output', type=Path)
parser.add_argument('--apple-tv', type=Path, required=True)
parser.add_argument('--mac-im4p', type=Path, required=True)
parser.add_argument('--apple-lzfse-reference', type=Path, required=True)
parser.add_argument('--sony-update', type=Path, required=True)
parser.add_argument('--sony-reinstall', type=Path, required=True)
parser.add_argument('--engine', type=Path, required=True)
parser.add_argument('--cpu', default='20,22,24,26')
args = parser.parse_args()
root = args.output.resolve()
root.mkdir()
exe = args.engine.resolve()
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'aarch64-whole'))
from http_mcp import Client, server
from capture import artifact, pages, resource_values

def file_digest(path):
    with path.open('rb') as stream:
        return stream_digest(stream)

def stream_digest(stream):
    h = sha256()
    while chunk := stream.read(1 << 20):
        h.update(chunk)
    return h.hexdigest()

def dump(name, obj):
    (root/name).write_text(json.dumps(obj,indent=2,sort_keys=True)+'\n')

def call(client, name, **arguments):
    started = perf_counter()
    answer,_ = client.send('tools/call',dict(name=name,arguments=arguments))
    elapsed_ms = (perf_counter()-started)*1000
    return answer.get('structuredContent') or dict(status='failed',content=answer['content']),elapsed_ms

def input_link(work, path):
    directory = work/'input'
    directory.mkdir(parents=True)
    result = directory/path.name
    if path.stat().st_dev == directory.stat().st_dev:
        os.link(path,result)
    else:
        shutil.copyfile(path,result)
    return result

def snapshot(store, binary_id):
    return store/'objects'/binary_id[:2]/binary_id/'input.bin'

def number(value):
    return int(value,0) if isinstance(value,str) else value

def timings(samples):
    samples=sorted(samples)
    return dict(count=len(samples),p50_ms=median(samples),
                p95_ms=samples[math.ceil(.95*len(samples))-1])

def restart_origins(work, image, store, origins, snapshots):
    offline = work/'offline'
    offline.mkdir()
    image.rename(offline/image.name)
    for snapshot_file in snapshots:
        snapshot_file.rename(offline/(snapshot_file.parent.name+'.bin'))
    result = {}
    with server(exe,image,store,work/'reopen.time',args.cpu,4,3) as (port,_,_):
        for clients in (1,4,8):
            def read(index):
                with Client(port) as client:
                    samples=[]
                    for iteration in range(64):
                        expected=origins[(13*iteration+7*index)%len(origins)]
                        actual,ms=call(client,'read_child_origin',origin_id=expected['origin_id'])
                        assert actual==expected
                        samples.append(ms)
                    return samples
            with ThreadPoolExecutor(clients) as pool:
                result[str(clients)] = timings([ms for part in pool.map(read,range(clients)) for ms in part])
    return dict(clients=result,resources=resource_values(work/'reopen.time'), verified_origins=len(origins))

def der_tlv(data, offset, bound):
    tag=data[offset]
    length=data[offset+1]
    start=offset+2
    if length&0x80:
        count=length&0x7f
        assert 0<count<=8 and start+count<=bound
        length=int.from_bytes(data[start:start+count],'big')
        start+=count
    assert start+length<=bound
    return tag,start,start+length

def der_children(data, offset, end):
    while offset<end:
        before=offset
        tag,start,offset=der_tlv(data,offset,end)
        yield tag,before,start,offset

def im4p_payload(data):
    tag,start,end = der_tlv(data,0,len(data))
    assert tag==0x30 and end==len(data)
    children=list(der_children(data,start,end))
    header=children[0]
    marker=data[header[2]:header[3]]
    if marker==b'IMG4':
        wrapper=children[1]
        assert wrapper[0]==0x30
        children=list(der_children(data,wrapper[2],wrapper[3]))
        header=children[0]
    assert data[header[2]:header[3]]==b'IM4P'
    assert [c[0] for c in children[:4]]==[0x16,0x16,0x16,0x04]
    return (data[children[1][2]:children[1][3]].decode(),
            children[3][2],children[3][3],children[4:])

def apple_tv():
    work=root/'tv'
    image=input_link(work,args.apple_tv)
    verified=file_digest(image)
    assert verified=='f9eecae070407e72c61251828200193b6ab14daeff7bfeb78e7a333ef78f0d91'
    stores=work/'store'
    origins=[]
    bodies=[]
    with zipfile.ZipFile(args.apple_tv) as oracle, args.apple_tv.open('rb') as parent:
        infos=oracle.infolist()
        manifests = {name:plistlib.loads(oracle.read(name)) for name in ('BuildManifest.plist','Restore.plist')}
        assert manifests['BuildManifest.plist']['ProductBuildVersion']=='13T396'
        assert manifests['BuildManifest.plist']['SupportedProductTypes']==['AppleTV5,3']
        directory=oracle.start_dir
        expected=[]
        for index, info in enumerate(infos):
            parent.seek(directory)
            head=parent.read(46)
            fmt=struct.unpack_from('<4s6H3I5H2I',head)
            assert fmt[0]==b'PK\x01\x02'
            local=info.header_offset
            flags,method,crc=info.flag_bits,info.compress_type,info.CRC
            assert (fmt[3],fmt[4],fmt[7])==(flags,method,crc)
            parent.seek(local)
            fixed=parent.read(30)
            assert fixed[:4]==b'PK\x03\x04'
            lengths=struct.unpack_from('<HH',fixed,26)
            data=local+30+sum(lengths)
            headers=dict(local_header_offset=local,central_directory_offset=directory,
                         flags=flags,compression_method=method,declared_crc32=crc)
            expected.append(dict(index=index,name=info.filename,size=info.file_size,
                compressed_size=info.compress_size,is_directory=info.is_dir(),headers=headers,
                stored_offset=data))
            directory+=46+fmt[10]+fmt[11]+fmt[12]
        with server(exe,image,stores,work/'engine.time',args.cpu,4,3) as (port,argv,_):
            with Client(port) as client:
                imported,import_ms=call(client,'import_artifact',path=image.name)
                assert imported['binary_id']==verified
                members=[]
                current=0
                inventory_ms=0
                while current is not None:
                    result,ms=call(client,'inspect_artifact',binary_id=verified,offset=current,limit=7)
                    inventory_ms+=ms
                    assert result['status']=='complete' and result['observed']['kind']=='zip'
                    archive=result['observed']['archive']
                    assert archive['total_entries']==len(infos)==28
                    members+=archive['entries']
                    current=archive['next_offset']
                assert [{k:v for k,v in entry.items() if k!='stored_offset'} for entry in expected]==members
            def inspect_member(pair):
                expected_row,info=pair
                idx=expected_row['index']
                with Client(port) as client:
                    if info.is_dir():
                        return dict(index=idx,name=info.filename,outer_status='complete',scope='directory')
                    extracted,elapsed=call(client,'materialize_member',binary_id=verified,index=idx,
                                           max_bytes=max(1,info.file_size))
                    output=dict(index=idx,name=info.filename,materialization=extracted,
                                materialization_ms=elapsed)
                    assert extracted['status']=='complete',output
                    assert extracted['zip_member']==dict(name=info.filename,source=dict(
                        headers=expected_row['headers'],stored_offset=expected_row['stored_offset'],
                        stored_size=info.compress_size))
                    with zipfile.ZipFile(args.apple_tv) as independent, independent.open(info.filename) as stream:
                        assert stream_digest(stream)==extracted['binary_id']
                    child=extracted['binary_id']
                    child_report,ms=call(client,'inspect_artifact',binary_id=child,limit=16)
                    output.update(inspection=child_report,inspection_ms=ms)
                    if extracted['kind']=='img4':
                        actual=snapshot(stores,child).read_bytes()
                        tag,start,end,_=im4p_payload(actual)
                        info_result=child_report['observed']['img4']['payload']
                        assert (info_result['offset'],info_result['length'])==(start,end-start)
                        raw,elapsed=call(client,'materialize_img4_payload',binary_id=child,max_bytes=end-start)
                        assert raw['status']=='complete' and raw['source_offset']==start
                        assert raw['binary_id']==sha256(actual[start:end]).hexdigest()
                        output.update(payload_tag=tag,raw_payload=raw,raw_ms=elapsed)
                        expanded,elapsed=call(client,'decode_img4_payload',binary_id=child,
                                               max_bytes=64<<20)
                        output.update(decode=expanded,decode_ms=elapsed)
                    elif extracted['kind']=='dmg':
                        report=child_report['observed']['dmg']
                        output['dmg_status']=report['status']
                    elif info.filename.endswith('.dmg'):
                        with snapshot(stores,child).open('rb') as stream:
                            output['first_eight_bytes']=stream.read(8).hex()
                    return output
            with ThreadPoolExecutor(3) as pool:
                bodies=list(pool.map(inspect_member,zip(expected,infos)))
    for row in bodies:
        for key in ('materialization','raw_payload','decode'):
            if 'origin_id' in row.get(key,{}):
                origins.append(row[key])
    retained=sum(p.stat().st_size for p in stores.rglob('*') if p.is_file())
    inputs={verified}|{o['binary_id'] for o in origins}
    restart=restart_origins(work,image,stores,origins,[snapshot(stores,x) for x in sorted(inputs)])
    types=Counter(row['materialization']['kind'] for row in bodies if 'materialization' in row)
    statuses=Counter(row['inspection']['status'] for row in bodies if 'inspection' in row)
    report=dict(input_sha256=verified,input_bytes=args.apple_tv.stat().st_size,
        build=manifests['BuildManifest.plist']['ProductBuildVersion'],
        product=manifests['BuildManifest.plist']['SupportedProductTypes'],
        archive_rows=members,children=bodies,types=dict(types),inspection_statuses=dict(statuses),
        command=argv,import_ms=import_ms,inventory_ms=inventory_ms,retained_bytes=retained,
        engine_resources=resource_values(work/'engine.time'),offline_restart=restart)
    dump('apple-tv.json',report)
    print('Apple TV',types,statuses,len(origins),flush=True)

def fileset_reference(path):
    entries=[]
    with path.open('rb') as file:
        header=file.read(32)
        magic,cpu,subtype,kind,ncmds,cmdsize,*_=struct.unpack('<8I',header)
        assert magic==0xfeedfacf and kind==12 and subtype&0xff==2
        end=32+cmdsize
        pos=32
        for _ in range(ncmds):
            file.seek(pos)
            command,length=struct.unpack('<II',file.read(8))
            assert length>=8 and pos+length<=end
            data=file.read(length-8)
            if command==0x80000035:
                va,offset,name_offset,_=struct.unpack_from('<QQII',data)
                name=data[name_offset-8:].split(b'\x00',1)[0].decode()
                entries.append(dict(ordinal=len(entries),id=name,command_file_offset=pos,
                                    vmaddr=va,file_offset=offset))
            pos+=length
        assert pos==end
    return entries

def verify_libm_source(file_path, member, captured):
    observed = []
    with file_path.open('rb') as source:
        base = member['entry']['file_offset']
        source.seek(base)
        _, _, _, _, count, length, _, _ = struct.unpack('<8I', source.read(32))
        pos = base + 32
        for _ in range(count):
            source.seek(pos)
            kind, width = struct.unpack('<II', source.read(8))
            assert width >= 8 and pos + width <= base + 32 + length
            encoded = source.read(width - 8)
            if kind == 0x19:  # LC_SEGMENT_64
                name, va, vm_size, file_offset, file_size, _, protection = struct.unpack_from(
                    '<16s4Q2I', encoded)
                observed.append((name.rstrip(b'\x00').decode(), va, vm_size, file_offset,
                                 file_size, protection))
            pos += width
        assert pos == base + 32 + length
        assert observed == [(s['name'], number(s['vmaddr']), s['vmsize'], s['file_offset'],
                             s['file_size'], s['initial_protection']) for s in member['segments']]
        sources = set()
        instructions = 0
        for row in captured:
            for block in row.get('blocks', []):
                for instruction in block['instructions']:
                    va, width = number(instruction['address']), instruction['size']
                    offset, = (at + va - address for _, address, _, at, size, prot in observed
                               if prot & 4 and address <= va and va + width <= address + size)
                    source.seek(offset)
                    observed_bytes = source.read(width)
                    assert observed_bytes.hex() == instruction['bytes']
                    sources.add((va, offset, width, observed_bytes.hex()))
                    instructions += 1
    return dict(graph_instruction_rows=instructions, distinct_instructions=len(sources),
                source_tuple_sha256=sha256(json.dumps(sorted(sources),separators=(',',':')).encode()).hexdigest())


def mac_kernelcache():
    work=root/'mac'
    image=input_link(work,args.mac_im4p)
    stored=work/'store'
    binary=file_digest(image)
    assert binary=='bf8ef63d829e72a0681a9668fb83d287d33aff6ed1d0ade2fb0707d0356258f3'
    expected=file_digest(args.apple_lzfse_reference)
    assert expected=='b9dd1cdf46a499b43fbd2a304ee0da2a2311bfbde5f7bc7bd1cf1e3b9c4b8142'
    oracle=fileset_reference(args.apple_lzfse_reference)
    assert len(oracle)==216
    baseline_bytes=image.read_bytes()
    tag,start,end,tail=im4p_payload(baseline_bytes)
    assert tag=='krnl'
    assert sha256(baseline_bytes[start:end]).hexdigest()=='8497f44fe86c28bd537a236861d08fb1a3fc1956bd23aff63bd1b6e086853175'
    properties=tail[-1]
    assert properties[0]==0xa0 and properties[3]-properties[1]==189
    with server(exe,image,stored,work/'engine.time',args.cpu,4,3) as (port,argv,_):
        with Client(port) as client:
            imported,import_ms=call(client,'import_artifact',path=image.name)
            assert imported['binary_id']==binary
            inspected,inspect_ms=call(client,'inspect_artifact',binary_id=binary)
            img4=inspected['observed']['img4']
            assert inspected['status']=='complete' and not img4['metadata_partial']
            p,= [c for c in img4['components'] if c['kind']=='payload_properties']
            assert (p['offset'],p['length'])==(properties[1],properties[3]-properties[1])
            decoded,decode_ms=call(client,'decode_img4_payload',binary_id=binary,max_bytes=expected_file_size)
            assert decoded['status']=='complete' and decoded['binary_id']==expected,decoded
            assert decoded['size']==expected_file_size
            assert (decoded['decoded']['compressed_offset'],decoded['decoded']['compressed_length'])==(start,end-start)
            raw,raw_ms=call(client,'materialize_img4_payload',binary_id=binary,max_bytes=end-start)
            assert raw['binary_id']==sha256(baseline_bytes[start:end]).hexdigest()
            next_offset=0
            rows=[]
            fileset_ms=0
            while next_offset is not None:
                options,ms=call(client,'inspect_artifact',binary_id=expected,offset=next_offset,limit=32)
                fileset_ms+=ms
                fileset=options['observed']['macho_fileset']
                assert options['status']=='complete' and fileset['entry_count']==216
                rows.extend(fileset['entries'])
                next_offset=fileset['next_offset']
            normalized=[{**r,'vmaddr':number(r['vmaddr']),'file_offset':number(r['file_offset']),
                         'command_file_offset':number(r['command_file_offset'])} for r in rows]
            assert normalized==oracle
            libm, = [r for r in oracle if r['id']=='com.apple.kec.Libm']
            member,member_ms=call(client,'inspect_fileset_image',binary_id=expected,ordinal=libm['ordinal'])
            selected,select_ms=call(client,'select_fileset_image',binary_id=expected,ordinal=libm['ordinal'])
            assert selected['status']=='complete',(member,selected)
            view=selected['binary_id']
            plan,plan_ms=call(client,'prepare_sweep',binary_id=view,max_candidates=1000,
                              max_instructions=250000,max_scan_bytes=0)
            assert plan.get('candidate_count',0)>0,plan
            ident=dict(binary_id=view,sweep_id=plan['sweep_id'])
        def sweep_worker(_):
            n=0
            with Client(port) as c:
                while True:
                    step=c.call('run_sweep_slice',**ident,max_candidates=16)
                    n+=step['processed_this_call']
                    if not step['pending']:
                        return n
        begin=perf_counter()
        with ThreadPoolExecutor(3) as pool:
            counts=list(pool.map(sweep_worker,range(3)))
        sweep_ms=(perf_counter()-begin)*1000
        with Client(port) as client:
            progress=client.call('sweep_progress',**ident)
            entries=list(pages(client,'read_sweep_page','entries',**ident))
            ranges=list(pages(client,'read_sweep_ranges','ranges',**ident))
            assert len(entries)==sum(counts)==progress['candidate_count']
            captured=[]
            for entry in entries:
                captured.append(artifact(client,view,entry))
    doc = dict(input_sha256=binary,expanded_sha256=expected,expanded_size=expected_file_size,
        compression=img4,expanded_origin=decoded,raw_origin=raw,fileset_entries=oracle,
        libm_member=member,libm_selected=selected,libm_status=progress,libm_rows=entries,
        libm_unexplored_ranges=ranges,libm_processed_by_client=counts,
        command=argv,import_ms=import_ms,inspect_wrapper_ms=inspect_ms,raw_ms=raw_ms,
        expand_ms=decode_ms,fileset_inventory_ms=fileset_ms,libm_view_ms=select_ms,
        libm_member_inspection_ms=member_ms,libm_prepare_ms=plan_ms,libm_sweep_ms=sweep_ms,
        resources=resource_values(work/'engine.time'))
    offline=work/'offline'
    offline.mkdir()
    image.rename(offline/image.name)
    for bid in (binary,expected,raw['binary_id'],view):
        snapshot(stored,bid).rename(offline/(bid+'.bin'))
    with server(exe,image,stored,work/'restart.time',args.cpu,4,3) as (port,_,_):
        with Client(port) as client:
            assert client.call('sweep_progress',**ident)==progress
            reopened=list(pages(client,'read_sweep_page','entries',**ident))
            assert reopened==entries
            for row,entry in zip(captured,reopened,strict=True):
                assert artifact(client,view,entry)==row
            for origin in (decoded,raw):
                assert client.call('read_child_origin',origin_id=origin['origin_id'])==origin
    doc['offline_reopened']=len(entries)
    doc['libm_source_verification']=verify_libm_source(args.apple_lzfse_reference, member, captured)
    dump('mac-kernelcache.json',doc)
    dump('mac-libm-artifacts.json',captured)
    print('Mac',len(oracle),progress,flush=True)

def inspect_sony(path, label, size, digest, expected_entries):
    work = root / label
    image = input_link(work, path)
    store = work / 'store'
    assert file_digest(image) == digest and image.stat().st_size == size
    with image.open('rb') as file:
        magic, version, flags, count, blocks = struct.unpack('<4s4I', file.read(20))
        assert magic == b'SLB2' and version == 3 and blocks * 512 == size
        assert count == len(expected_entries)
        entries = []
        for index, (name, offset, size_bytes) in enumerate(expected_entries):
            table_offset = 0x20 + 0x30 * index
            file.seek(table_offset)
            table = file.read(0x30)
            sector, observed_size = struct.unpack_from('<2I', table)
            name_bytes = table[16:48]
            assert (sector * 512, observed_size) == (offset, size_bytes)
            assert name_bytes.partition(b'\x00')[0].decode() == name
            file.seek(offset)
            entries.append(dict(index=index, table_offset=table_offset, start_block=sector,
                                offset=offset, size=size_bytes, name=name, name_bytes=list(name_bytes),
                                independently_read_prefix=file.read(16).hex()))
    observed = []
    with server(exe,image,store,work/'engine.time',args.cpu,4,3) as (port,argv,_):
        with Client(port) as client:
            imported, import_ms = call(client, 'import_artifact', path=image.name)
            assert imported['binary_id'] == digest
            for i, entry in enumerate(entries):
                result, elapsed = call(client, 'inspect_artifact', binary_id=digest, offset=i, limit=1)
                assert result['status'] == 'complete' and result['observed']['kind'] == 'slb2'
                outer = result['observed']['slb2']
                assert outer['payload_status'] == 'unsupported' and outer['total_entries'] == count
                assert outer['flags'] == flags and outer['observed_blocks'] == blocks
                assert outer['next_offset'] == (i + 1 if i + 1 < count else None)
                assert outer['entries'] == [{k:v for k,v in entry.items() if k != 'independently_read_prefix'}]
                observed.append(dict(inventory=result, read_ms=elapsed))
    retained = sum(p.stat().st_size for p in store.rglob('*') if p.is_file())
    dump(label+'.json',dict(input_sha256=digest,input_bytes=size,
        command=argv,import_ms=import_ms,inventory=observed,independent_outer_entries=entries,
        retained_bytes=retained,engine_resources=resource_values(work/'engine.time')))
    print(label, count, 'outer members match', flush=True)


def adversarial():
    work = root / 'adversarial'
    inputs = work / 'input'
    inputs.mkdir(parents=True)
    store = work / 'store'
    with args.sony_update.open('rb') as source:
        truncated = source.read(4096)
    (inputs/'truncated-slb2').write_bytes(truncated)
    (inputs/'unknown-slb2-profile').write_bytes(b'SLB2' + struct.pack('<I',4) + truncated[8:])
    copied = bytearray(args.mac_im4p.read_bytes())
    _, start, end, tail = im4p_payload(copied)
    properties = tail[-1]
    offset = copied.find(b'PAYP', properties[2], properties[3])
    assert offset >= properties[2]
    copied[offset+2] = ord('X')
    (inputs/'unknown-im4p-properties').write_bytes(copied)
    with zipfile.ZipFile(args.apple_tv) as restore:
        manifest = restore.read('BuildManifest.plist')
    zip_path = inputs/'bad-member-crc.zip'
    with zipfile.ZipFile(zip_path, 'w', compression=zipfile.ZIP_STORED) as archive:
        archive.writestr('BuildManifest.plist', manifest)
    with zip_path.open('r+b') as f:
        fixed=f.read(30)
        stored_offset=30+sum(struct.unpack_from('<HH',fixed,26))
        f.seek(stored_offset)
        first = f.read(1)
        f.seek(stored_offset)
        f.write(bytes([first[0] ^ 1]))
    results = []
    with server(exe,zip_path,store,work/'engine.time',args.cpu,4,3) as (port,_,_):
        with Client(port) as client:
            for path, status in ((inputs/'truncated-slb2','failed'),
                                 (inputs/'unknown-slb2-profile','unsupported'),
                                 (inputs/'unknown-im4p-properties','partial'),
                                 (zip_path,'complete')):
                imported=client.call('import_artifact',path=path.name)
                binary=imported['binary_id']
                assert binary == file_digest(path)
                info,_=call(client,'inspect_artifact',binary_id=binary)
                assert info['status']==status, info
                row=dict(fixture=path.name, binary_id=binary, inventory=info,
                         fixture_kind='derived_mutation')
                if path.name=='unknown-im4p-properties':
                    raw=client.call('materialize_img4_payload',binary_id=binary,max_bytes=end-start)
                    assert raw['binary_id'] == sha256(copied[start:end]).hexdigest()
                    decoded,_=call(client,'decode_img4_payload',binary_id=binary)
                    assert decoded['status']=='unsupported' and 'origin_id' not in decoded
                    row.update(raw=raw, decode=decoded)
                elif path == zip_path:
                    failed,_=call(client,'materialize_member',binary_id=binary,index=0,max_bytes=len(manifest))
                    assert failed['status']=='failed' and 'origin_id' not in failed
                    row['materialization']=failed
                results.append(row)
    dump('adversarial.json',results)
    print('Adversarial', len(results),'outcomes verified',flush=True)


expected_file_size=81_674_240
apple_tv()
inspect_sony(args.sony_update,'ps5-update',1266092544,
    '87537cddbf0dcbcc16ae75fb891f889918f7bf87a14fc8c0595a899750828182',
    [('PS5UPDATE1.PUP',1024,1266091133)])
inspect_sony(args.sony_reinstall,'ps5-reinstall',1423698944,
    '6d3a9525a68c349ba52c3e669b719632a5bd3d36cddd26832825b8b37209f0f4',
    [('PS5UPDATE1.PUP',1024,1266091133),('PS5UPDATE2.PUP',1266092544,157606077)])
mac_kernelcache()
adversarial()
