#!/usr/bin/env python3
"""Flash / RAM by crate, duplicated generic instances and largest symbols of a firmware ELF.

    llvm-nm --print-size --size-sort --demangle -t d <elf> > fw.nm   # rustup llvm-tools
    python3 bloat.py fw.nm [top-n]

Legacy Rust mangling leaves generic arguments out of the name, so one path
with several hashes is several monomorphized instances (or distinct closures).
"""
import re, sys, collections

REPL = [("$LT$", "<"), ("$GT$", ">"), ("$C$", ","), ("$u20$", " "), ("$u7b$", "{"),
        ("$u7d$", "}"), ("$RF$", "&"), ("$BP$", "*"), ("$u27$", "'"), ("$u5b$", "["),
        ("$u5d$", "]"), ("$u7e$", "~"), ("$SP$", "@"), ("$u3b$", ";"), ("$u2b$", "+"),
        ("$u22$", '"'), ("$LP$", "("), ("$RP$", ")"), ("$u3d$", "=")]

def demangle(n):
    for a, b in REPL:
        n = n.replace(a, b)
    n = n.replace("..", "::")
    if n.startswith("_<"):
        n = n[1:]
    return re.sub(r"::h[0-9a-f]{16}$", "", n)

def crate_of(n):
    s = n.lstrip("<&*")
    s = re.sub(r"^(impl )?(dyn |mut |const )?", "", s)
    m = re.match(r"([A-Za-z_][A-Za-z0-9_]*)::", s)
    if m:
        c = m.group(1)
        if c == "impl":
            m = re.match(r"impl ([A-Za-z_]\w*)::", s)
            c = m.group(1) if m else c
        return c
    return "[C / nrfxlib / mpsl / sdc]"

def load(path):
    syms = []
    for line in open(path):
        p = line.split(None, 3)
        if len(p) < 4:
            continue
        addr, size, typ, name = int(p[0]), int(p[1]), p[2], p[3].strip()
        syms.append((addr, size, typ, name, demangle(name)))
    return syms

def top(d, n):
    return sorted(d.items(), key=lambda kv: -kv[1])[:n]

def main(path, n=40):
    syms = load(path)
    text = [s for s in syms if s[2] in "tTwW"]
    ram = [s for s in syms if s[2] in "bBdD" and s[0] >= 0x20000000]
    ro = [s for s in syms if s[2] in "rR"]
    print(f"== {path}\ntext symbols: {len(text)}  {sum(s[1] for s in text)} B;  rodata syms {sum(s[1] for s in ro)} B;  ram syms {sum(s[1] for s in ram)} B")

    for title, group in (("FLASH .text by crate", text), ("RAM (.data+.bss) by crate", ram), (".rodata by crate", ro)):
        by = collections.Counter()
        for s in group:
            by[crate_of(s[4])] += s[1]
        print(f"\n-- {title}")
        for c, v in top(by, n):
            print(f"{v:9d}  {c}")

    # Monomorphization: same demangled path, several hashes.
    inst = collections.defaultdict(list)
    for s in text:
        inst[s[4]].append(s[1])
    dup = [(k, len(v), sum(v)) for k, v in inst.items() if len(v) > 1]
    print(f"\n-- duplicated generic functions (same path, multiple instances): {len(dup)} paths, "
          f"{sum(d[1] for d in dup)} instances, {sum(d[2] for d in dup)} B, "
          f"excess over one copy each ~{sum(d[2] - max(inst[d[0]]) for d in dup)} B")
    for k, c, t in sorted(dup, key=lambda d: -d[2])[:n]:
        print(f"{t:8d} B {c:4d}x  {k[:170]}")

    # Same, but folded on the generic *item* (strip <...> of impls and closures).
    def fold(k):
        k = re.sub(r"::\{\{closure\}\}", "", k)
        prev = None
        while prev != k:
            prev, k = k, re.sub(r"<[^<>]*>", "", k)
        return k
    fam = collections.defaultdict(lambda: [0, 0])
    for s in text:
        f = fam[fold(s[4])]
        f[0] += 1; f[1] += s[1]
    print("\n-- by folded item (impl/closure generics erased), >1 instance")
    for k, (c, t) in sorted(((k, v) for k, v in fam.items() if v[0] > 1), key=lambda kv: -kv[1][1])[:n]:
        print(f"{t:8d} B {c:4d}x  {k[:170]}")

    print("\n-- largest text symbols")
    for s in sorted(text, key=lambda s: -s[1])[:n]:
        print(f"{s[1]:8d}  {s[4][:170]}")
    print("\n-- largest RAM symbols")
    for s in sorted(ram, key=lambda s: -s[1])[:n]:
        print(f"{s[1]:8d} {s[2]} {s[4][:170]}")
    print("\n-- largest rodata symbols")
    for s in sorted(ro, key=lambda s: -s[1])[:25]:
        print(f"{s[1]:8d}  {s[4][:170]}")

if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 40)
