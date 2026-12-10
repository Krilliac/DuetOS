#!/usr/bin/env python3
# Usage: python3 tools/web/gen_entities.py table|c1|stats
# Output pasted into kernel/web/entities.cpp (named-entity table, C1 remap).
# Generates the WHATWG named-character-reference table for kernel/web/entities.cpp
# from Python's stdlib copy of the spec table (html.entities.html5).
import sys
from html.entities import html5
semi={k[:-1]:v for k,v in html5.items() if k.endswith(';')}
legacy={k for k in html5 if not k.endswith(';')}
assert all(l in semi and semi[l]==html5[l] for l in legacy)
rows=[]
for name in sorted(semi, key=lambda k: k.encode('ascii')):
    v=semi[name]
    assert 1<=len(v)<=2 and name.isalnum()
    cp=ord(v[0]); cp2=ord(v[1]) if len(v)==2 else 0
    assert cp2<=0xFFFF
    rows.append('    {"%s", 0x%X, 0x%X, %s},' % (name, cp, cp2, 'true' if name in legacy else 'false'))
c1=[]
for b in range(0x80,0xA0):
    try: c1.append('0x%04X' % ord(bytes([b]).decode('cp1252')))
    except UnicodeDecodeError: c1.append('0x%04X' % b)
mode=sys.argv[1]
if mode=='table': sys.stdout.write('\n'.join(rows)+'\n')
elif mode=='c1': sys.stdout.write(', '.join(c1)+'\n')
elif mode=='stats':
    print(len(rows), len(legacy), max(len(k) for k in semi), max(len(k) for k in legacy), max(len(v.encode('utf-8')) for v in semi.values()))
    print(sorted(k for k,v in semi.items() if len(v.encode('utf-8'))>len(k)+2))
