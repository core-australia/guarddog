# usage: metrics.py <side> <thr> <mal.jsonl> <ben.jsonl> [cluster]   aggregates only
import sys, json, math, collections
side, thr = sys.argv[1], float(sys.argv[2]); mal = [json.loads(l) for l in open(sys.argv[3])]; ben = [json.loads(l) for l in open(sys.argv[4])]
bycluster = len(sys.argv) > 5
mal = [m for m in mal if m['side'] == side]; ben = [b for b in ben if b['side'] == side]
def mcc(tp, fp, fn, tn):
    d = math.sqrt((tp+fp)*(tp+fn)*(tn+fp)*(tn+fn)); return (tp*tn - fp*fn)/d if d else 0.0
def row(name, m, b):
    if bycluster:
        cl = collections.defaultdict(list)
        for x in m: cl[x['cluster']].append(x['score'] >= thr)
        tp = sum(1 for v in cl.values() if sum(v)*2 >= len(v)); fn = len(cl) - tp
    else:
        tp = sum(x['score'] >= thr for x in m); fn = len(m) - tp
    fp = sum(x['score'] >= thr for x in b); tn = len(b) - fp
    p = tp/(tp+fp) if tp+fp else 0.0; r = tp/(tp+fn) if tp+fn else 0.0; f = 2*p*r/(p+r) if p+r else 0.0
    print(f'{name:44s} TP={tp:5d} FN={fn:5d} FP={fp:4d} TN={tn:4d}  P={p:.3f} R={r:.3f} F1={f:.3f} MCC={mcc(tp,fp,fn,tn):.3f}')
row(f'OVERALL {side} thr>={thr}' + (' (cluster-level)' if bycluster else ''), mal, ben)
for s in sorted({x['src'] for x in mal}):
    ms = [x for x in mal if x['src'] == s]
    tp = sum(x['score'] >= thr for x in ms); print(f'   recall {s:46s} {tp}/{len(ms)} = {tp/len(ms):.3f}')
bs = sorted({x['src'] for x in ben})
for s in bs:
    bb = [x for x in ben if x['src'] == s]; fp = sum(x['score'] >= thr for x in bb); print(f'   FP     {s:46s} {fp}/{len(bb)} units')
