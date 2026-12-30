import sys, struct

path = sys.argv[1]
data = open(path, 'rb').read()
print('file:', path)
print('size_bytes:', len(data))
assert data[:4] == b'\x00asm', 'not wasm'
pos = 8
sections = []
imports = []
def read_uleb(b, i):
    res = 0; shift = 0
    while True:
        byte = b[i]; i += 1
        res |= (byte & 0x7f) << shift
        if not byte & 0x80:
            break
        shift += 7
    return res, i

while pos < len(data):
    sid = data[pos]; pos += 1
    size, pos = read_uleb(data, pos)
    body = data[pos:pos+size]
    pos += size
    sections.append(sid)
    if sid == 2:  # import section
        i = 0
        count, i = read_uleb(body, 0)
        for _ in range(count):
            mlen, i = read_uleb(body, i)
            mod = body[i:i+mlen].decode('utf-8', 'replace'); i += mlen
            nlen, i = read_uleb(body, i)
            name = body[i:i+nlen].decode('utf-8', 'replace'); i += nlen
            kind = body[i]; i += 1
            if kind == 0:
                _, i = read_uleb(body, i)           # typeidx
            elif kind == 1:
                i += 1                               # elemtype
                flags = body[i]; i += 1
                _, i = read_uleb(body, i)           # min
                if flags & 1:
                    _, i = read_uleb(body, i)       # max
            elif kind == 2:
                flags = body[i]; i += 1
                _, i = read_uleb(body, i)
                if flags & 1:
                    _, i = read_uleb(body, i)
            elif kind == 3:
                i += 2                               # valtype + mut
            elif kind == 4:
                i += 1                               # tag attrib
                _, i = read_uleb(body, i)
            imports.append((mod, name, kind))
print('section_ids:', sections)
print('import_count:', len(imports))
for mod, name, kind in imports:
    print('  import kind=%d  %s :: %s' % (kind, mod, name))
print('has_wbindgen_imports:', any('wbindgen' in m or 'wbg' in n or 'wbindgen' in n for m, n, _ in imports))
print('has_js_random_imports:', any('getRandomValues' in n or 'crypto' in n for _, n, _ in imports))
