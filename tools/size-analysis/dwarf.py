#!/usr/bin/env python3
"""Member sizes of a struct from the DWARF of a firmware ELF (exact for the target).

    dwarfdump --debug-info <elf> > elf.dwarf      # Apple's dwarfdump reads ELF
    python3 dwarf.py elf.dwarf 'Instance<' [depth]

Prints each member (largest first, >= 300 bytes) and recurses into large ones.
"""
import re,sys
dies={}; stack=[]; cur=None
die_re=re.compile(r'^(0x[0-9a-f]+):(\s+)(DW_TAG_\w+|NULL)')
attr_re=re.compile(r'^\s+(DW_AT_\w+)\s+\((.*)\)\s*$')
for line in open(sys.argv[1]):
    m=die_re.match(line)
    if m:
        off=int(m.group(1),16); ind=len(m.group(2)); tag=m.group(3)
        while stack and stack[-1][0]>=ind: stack.pop()
        if tag=='NULL': cur=None; continue
        cur={'tag':tag,'kids':[]}; dies[off]=cur
        if stack: stack[-1][1]['kids'].append(off)
        stack.append((ind,cur)); continue
    if cur is None: continue
    m=attr_re.match(line)
    if m:
        a,v=m.groups()
        if a=='DW_AT_name': cur['name']=v.strip('"')
        elif a=='DW_AT_byte_size': cur['size']=int(v,16)
        elif a=='DW_AT_type': cur['type']=int(v.split()[0].strip('{}'),16)
        elif a=='DW_AT_data_member_location': cur['loc']=int(v,16) if v.startswith('0x') else int(v)
def tsize(o):
    d=dies.get(o); 
    while d is not None and 'size' not in d and 'type' in d: d=dies.get(d['type'])
    return d.get('size',0) if d else 0
def resolve(o):
    d=dies.get(o)
    while d is not None and d['tag'] in('DW_TAG_typedef','DW_TAG_const_type','DW_TAG_volatile_type') and 'type' in d: o=d['type']; d=dies.get(o)
    return o
def members(o):
    d=dies[o]; out=[]
    for k in d['kids']:
        c=dies[k]
        if c['tag']=='DW_TAG_member' and 'type' in c:
            out.append((c.get('name','?'),tsize(c['type']),resolve(c['type'])))
        if c['tag']=='DW_TAG_variant_part':
            # enum/MaybeUninit/Option: walk variants
            for v in c['kids']:
                for m in dies[v]['kids']:
                    mm=dies[m]
                    if mm['tag']=='DW_TAG_member' and 'type' in mm:
                        out.append(('['+mm.get('name','?')+']',tsize(mm['type']),resolve(mm['type'])))
    return out
def show(o,depth,maxd,minsz,ind=''):
    for n,s,t in sorted(members(o),key=lambda x:-x[1]):
        if s<minsz: continue
        tn=dies[t].get('name','?')
        print(f'{ind}{s:7d}  {n}: {tn[:110]}')
        if depth<maxd and s>=minsz*4 and dies[t]['tag'] in('DW_TAG_structure_type','DW_TAG_union_type'):
            show(t,depth+1,maxd,minsz,ind+'    ')
for name in [a for a in sys.argv[2:] if not a.isdigit()]:
    o=[k for k,d in dies.items() if d.get('name','').startswith(name) and 'size' in d and d['tag']=='DW_TAG_structure_type'][0]
    print(f'== {dies[o]["name"][:150]}  size {dies[o]["size"]}'); show(o,0,int(sys.argv[-1]) if sys.argv[-1].isdigit() else 3,300)
