import sys, re, collections, pefile
path = sys.argv[1]
pe = pefile.PE(path)
print("sections:", [(s.Name.rstrip(b"\0").decode(), s.SizeOfRawData, round(s.get_entropy(), 2)) for s in pe.sections])
dc = pe.OPTIONAL_HEADER.DllCharacteristics
print("ASLR(dynbase)=%s HighEntropyVA=%s DEP(NX)=%s CFG=%s" % (bool(dc & 0x40), bool(dc & 0x20), bool(dc & 0x100), bool(dc & 0x4000)))
print("imports:")
for imp in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
    names = [i.name.decode() if i.name else "ord%d" % i.ordinal for i in imp.imports]
    print("  %-28s %3d  %s" % (imp.dll.decode(), len(names), ", ".join(names[:14]) + (" ..." if len(names) > 14 else "")))
exps = [e.name.decode() for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name] if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") else []
real = [e for e in exps if "rust_future" not in e and "rustbuffer" not in e]
print("exports: %d total, %d non-plumbing" % (len(exps), len(real)))
for e in real: print("  ", e)
data = open(path, "rb").read()
crates = collections.Counter()
for m in re.finditer(rb"(?:registry[\/]src[\/][^\/]+|git[\/]checkouts[\/][^\/]+[\/][0-9a-f]+)[\/]([A-Za-z0-9_\-]+?)-(\d+\.\d+\.\d+[A-Za-z0-9\.\-\+]*)[\/]", data):
    crates[(m.group(1).decode(), m.group(2).decode())] += 1
print("embedded crate paths: %d distinct" % len(crates))
print("; ".join("%s %s" % k for k in sorted(crates)))
print("rustc:", set(re.findall(rb"rustc[ /](\d+\.\d+\.\d+)", data)) or set(re.findall(rb"rustc/([0-9a-f]{40})", data)))
print("urls/hosts:", sorted(set(x.decode() for x in re.findall(rb"https?://[A-Za-z0-9\.\-/_:%\?=&]{4,80}", data)))[:40])
