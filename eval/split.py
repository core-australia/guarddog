import json, hashlib, collections
v = {x[0]: x for x in json.load(open('vetted.json'))}
byp = {x[0]: x for x in v.values()}
rows = [l.rstrip('\n').split('\t') for l in open('clusters.tsv')]
OLD = {'BlackArch_webshells','JohnTroony_php-webshells','jvoisin_php-malware-finder','tennc_webshell'}
cl = collections.defaultdict(list)
for p, c, d in rows:
    p2 = p
    x = byp[p2]; cl[c].append((p2, x[1], x[2]))
out = []; stat = collections.Counter()
for c, ms in cl.items():
    srcs = {m[1] for m in ms}
    key = hashlib.sha256(min(m[2] for m in ms).encode()).hexdigest()
    if srcs & OLD: side = 'dev'
    else: side = 'dev' if int(key, 16) % 2 == 0 else 'test'
    for p, s, h in ms: out.append(dict(path=p, src=s, cluster=c, side=side)); stat[(s, side)] += 1
json.dump(out, open('split.json', 'w'))
for k, n in sorted(stat.items()): print(k, n)
print('clusters', len(cl), 'dev', sum(1 for o in out if o['side']=='dev'), 'test', sum(1 for o in out if o['side']=='test'))
