"""PHP chain leads.

GuardDog's stock engine lets one high-specificity threat rule stand alone and pairs by
category across files. For PHP that makes every single regex a verdict. This module is
used for the PHP ecosystem only and is stricter:

* a lead needs a capability finding (the file CAN do something: run commands, fetch a
  remote payload, execute dynamic code, write PHP, create users, run an install hook)
  AND a threat-indicator finding (decoder chains, request-controlled calls, hash
  gates, suspicious endpoints, ...) in the SAME file;
* findings from different files never combine;
* the weighted 0-10 score is the stock calculate_risk_score (max severity, chain
  completeness, specificity, sophistication).

A lead is a second-opinion pointer for a human, not a verdict.
"""

from collections import defaultdict
from typing import List

from guarddog.analyzer.risk_engine import Finding, Risk


def form_php_risks(findings: List[Finding]) -> List[Risk]:
    by_file = defaultdict(list)
    for f in findings:
        by_file[f.file_path].append(f)

    risks: List[Risk] = []
    for file_path in sorted(by_file):
        group = by_file[file_path]
        caps = {}
        threats = {}
        for f in group:
            (caps if f.type == "capability" else threats).setdefault(f.rule_name, f)
        if not caps or not threats:
            continue
        for t_name in sorted(threats):
            t = threats[t_name]
            for c_name in sorted(caps):
                c = caps[c_name]
                risks.append(
                    Risk(
                        category=t.category,
                        detail=t.detail or c.detail,
                        severity=t.severity,
                        mitre_tactics=sorted(set(t.mitre_tactics) | set(c.mitre_tactics)),
                        specificity=t.specificity,
                        sophistication=t.sophistication,
                        threat_finding=t,
                        capability_finding=c,
                    )
                )
    return risks
