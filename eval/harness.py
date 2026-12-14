# Evaluation harness: runs inside the sandbox image, no network, read-only mounts. Static YARA scanning only.
# usage: harness.py <kind: mal|ben> <list.json|dirs...> <out.jsonl>
import sys, os, json, shutil, tempfile, functools, collections
import yara
_c = yara.compile
@functools.lru_cache(maxsize=None)
def cached(filepath=None, **k): return _c(filepath=filepath)
yara.compile = lambda filepath=None, **k: cached(filepath)
from guarddog.analyzer.analyzer import Analyzer
from guarddog.ecosystems import ECOSYSTEM
from guarddog.analyzer.risk_engine import form_risks_from_findings, calculate_risk_score
try:
    from guarddog.analyzer.php_leads import form_php_risks
except ImportError:
    form_php_risks = None
an = Analyzer(ECOSYSTEM.PHP)
from guarddog.analyzer.sourcecode import get_sourcecode_rules
from guarddog.analyzer.sourcecode import YaraRule
rules_dict = {r.id: r for r in get_sourcecode_rules(an.ecosystem, YaraRule)}

PHPR = {n for n in an.yara_ruleset if '-php-' in n}
print('php rules', len(PHPR), file=sys.stderr)
def score_dir(path):
    res = an.analyze_sourcecode(path, PHPR)
    fs = an._convert_to_findings(res['results'], rules_dict)
    by = collections.defaultdict(list)
    for f in fs: by[f.file_path].append(f)
    files = []
    for fp, g in by.items():
        risks = form_php_risks(g) if form_php_risks else form_risks_from_findings(g)
        if not risks: continue
        rs = calculate_risk_score(risks)
        files.append(dict(file=fp, score=rs.score, rules=sorted({f.rule_name for f in g}), ev=[[f.rule_name, (f.code_snippet or '')[:80]] for f in g][:8], chain=sorted({(r.threat_finding.rule_name, r.capability_finding.rule_name if r.capability_finding else None) for r in risks})[:6]))
    return files

kind, inp, out = sys.argv[1], sys.argv[2], sys.argv[3]
o = open(out, 'w')
if kind == 'mal':
    items = json.load(open(inp))
    for i, it in enumerate(items):
        d = tempfile.mkdtemp(dir='/tmp')
        name = os.path.basename(it['path'])
        try:
            shutil.copyfile(it['path'], os.path.join(d, 'x.php'))
            files = score_dir(d)
        except Exception as e:
            files = []; it = dict(it, err=str(e)[:200])
        sc = max([f['score'] for f in files], default=0.0)
        o.write(json.dumps(dict(path=it['path'], src=it['src'], cluster=it['cluster'], side=it['side'], score=sc, files=files)) + '\n')
        shutil.rmtree(d, ignore_errors=True)
else:
    units = json.load(open(inp))
    for u in units:
        try: files = score_dir(u['path'])
        except Exception as e: files = []
        sc = max([f['score'] for f in files], default=0.0)
        o.write(json.dumps(dict(path=u['path'], src=u['src'], side=u['side'], score=sc, files=files)) + '\n'); o.flush()
