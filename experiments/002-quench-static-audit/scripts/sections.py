import sys, pefile
for p in sys.argv[1:]:
    pe = pefile.PE(p, fast_load=True)
    names = [s.Name.rstrip(b"\0").decode() for s in pe.sections]
    print(p.split("/")[-1], names, "cargo-auditable(.dep-v0)=%s" % (".dep-v0" in names))
