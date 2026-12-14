import os, sys, hashlib, json, re
raw = sys.argv[1]; benign_roots = sys.argv[2:]
bh = set()
for r in benign_roots:
    for dp, _, fs in os.walk(r):
        for f in fs:
            if f.lower().endswith(('.php','.phtml','.inc')):
                try: bh.add(hashlib.sha256(open(os.path.join(dp,f),'rb').read()).hexdigest())
                except Exception: pass
out = []; stats = {}
for dp, _, fs in os.walk(raw):
    for f in fs:
        p = os.path.join(dp, f); src = os.path.relpath(p, raw).split(os.sep)[0]
        st = stats.setdefault(src, dict(total=0, nonphp=0, tiny=0, huge=0, benign_hash=0, dup=0, kept=0))
        st['total'] += 1
        if os.path.islink(p): st['nonphp'] += 1; continue
        b = open(p, 'rb').read()
        if len(b) > 3_000_000: st['huge'] += 1; continue
        if len(b) < 40: st['tiny'] += 1; continue
        if not re.search(rb'<\?(php|=|\s)', b[:] , re.I) : st['nonphp'] += 1; continue
        h = hashlib.sha256(b).hexdigest()
        if h in bh: st['benign_hash'] += 1; continue
        out.append((p, src, h, len(b)))
seen = {}; keep = []
for p, src, h, n in sorted(out):
    if h in seen: stats[src]['dup'] += 1; continue
    seen[h] = p; stats[src]['kept'] += 1; keep.append((p, src, h, n))
json.dump(keep, open('/w/vetted.json','w')); json.dump(stats, open('/w/vet_stats.json','w'), indent=1)
print(json.dumps(stats, indent=1))
