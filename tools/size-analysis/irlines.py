#!/usr/bin/env python3
"""Monomorphized instances per generic function in pre-LTO LLVM IR.

    CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_DEBUG=0 \
      cargo rustc --release --bin <bin> -- --emit=llvm-ir -C codegen-units=1
    python3 irlines.py target/.../deps/<bin>-*.ll [top-n]

Generic code is instantiated in the crate that uses it, so the binary crate's
IR holds every instance: "N x" next to a path is the number of copies.
"""
import os,re,sys,collections
BLOAT=os.path.join(os.path.dirname(os.path.abspath(__file__)),'bloat.py')
exec(open(BLOAT).read().split('def crate_of')[0])  # demangle()
cur=None; lines=collections.Counter(); copies=collections.Counter(); names=[]
fn=collections.Counter()
for l in open(sys.argv[1]):
    if l.startswith('define '):
        m=re.search(r'@"?([^"(]+)"?\(',l); cur=m.group(1); names.append(cur)
    elif l.startswith('}'):
        cur=None
    elif cur: fn[cur]+=1
# demangle with llvm-cxxfilt-less approach: rust legacy _ZN...E
def dm(s):
    if not s.startswith('_ZN'): return s
    i=3; parts=[]
    while i<len(s) and s[i].isdigit():
        j=i
        while s[j].isdigit(): j+=1
        n=int(s[i:j]); parts.append(s[j:j+n]); i=j+n
    if parts and re.match(r'h[0-9a-f]{16}$',parts[-1]): parts=parts[:-1]
    return demangle('::'.join(parts))
def fold(k):
    k=re.sub(r'::\{\{closure\}\}','',k); p=None
    while p!=k: p,k=k,re.sub(r'<[^<>]*>','',k)
    return k
tot=sum(fn.values())
for n,c in fn.items():
    k=dm(n); lines[k]+=c; copies[k]+=1
print('total IR lines',tot,'functions',len(fn))
print('\n-- top by IR lines (copies = monomorphized instances of the same path)')
for k,v in lines.most_common(int(sys.argv[2]) if len(sys.argv)>2 else 45):
    print(f'{v:8d} {copies[k]:4d}x  {k[:160]}')
print('\n-- most copies')
for k,c in copies.most_common(30):
    print(f'{lines[k]:8d} {c:4d}x  {k[:160]}')
cr=collections.Counter()
exec(open(BLOAT).read().split('def load')[0])
for k,v in lines.items(): cr[crate_of(k)]+=v
print('\n-- IR lines by crate'); 
for k,v in cr.most_common(30): print(f'{v:8d} {k}')
