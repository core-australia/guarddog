# CIB fork of GuardDog: PHP / Composer ecosystem

Fork of [DataDog/guarddog](https://github.com/DataDog/guarddog) **v3.2.0** at https://github.com/core-australia/guarddog, branch `php-ecosystem` (default branch `v3` tracks upstream). `upstream` is a read-only remote: nothing is pushed to DataDog. The cib dependency sandbox installs this repo at one pinned commit (see `scripts/dep-sandbox/guarddog-php-fork.txt` in the cib repo).

**Second opinion, not protection.** Rules are capability rules ("the file can run commands, fetch remote code, execute dynamic code, write PHP, create users, run an install hook") and threat-indicator rules (decoder chains, request-controlled calls, hash gates, suspicious endpoints, shell plumbing, tool banners, hardcoded admins, install-hook payloads, ...). A **lead** is reported only when a capability and an indicator are in the **same file**; the score is the stock GuardDog weighted 0-10 (max severity, chain completeness, specificity, sophistication) and 5 or more is "suspicious". On a cluster-split, de-duplicated corpus of 2,191 real public webshell files, measured once on a held-out half (890 files, 98.9% from one collection) the recall is **47%** (flat v1 rules: 45.5%) with 8 of 156 clean WordPress.org and Packagist packages flagged. It is a lead, not a verdict, and a clean scan proves nothing. Never tested on real WordPress-plugin or Composer supply-chain malware (only 8 synthetic samples). Details: `docs/spikes/2335-guarddog-php/report.md` in the cib repo.

## What is changed (on top of v3.2.0)

- `ecosystems.py`, `analyzer/analyzer.py`: `ECOSYSTEM.PHP`, `LANGUAGE.PHP`, `.php/.phtml/.inc`. For PHP only: line-leading comment markers count as comments (upstream's 4 KB multi-line look-back lets a `/*` inside a string hide code); findings are de-duplicated per location instead of per snippet; a match that begins on a newline (rules that consume their leading context character) is attributed to the line of the code, not the line above.
- `analyzer/php_leads.py`: `form_php_risks`, the same-file capability + indicator chain used for PHP instead of the stock pairing (stock lets any single high-specificity threat stand alone and pairs across files).
- `analyzer/sourcecode/capability-php-*.yar` (7) and `threat-php-*.yar` (13); `sourcecode/__init__.py` loads them for the PHP ecosystem only, npm/PyPI scans are byte-identical.
- `scanners/packagist_package_scanner.py`, `scanners/composer_project_scanner.py`: `guarddog php scan <vendor/name>` (Packagist dist zip) and `guarddog php verify composer.lock|composer.json`.
- `analyzer/metadata/php/`, `resources/top_php_packages.json`: typosquatting (seed list of about 100 names, refreshed online) and bundled-binary detectors.
- `tests/analyzer/sourcecode/test_php_rules.py`, `tests/samples/php/`: inert synthetic samples only (including `synthetic/`, 8 supply-chain-style samples and 8 benign look-alikes). No real malware is in this repo.
- `pyproject.toml`: version `3.2.0+cib.php2`.
- Tags: `flat-rules-v1` (the 9 flat rules, previous design), `chain-rules-v2` (rules frozen before the held-out run), `chain-rules-v2.1` (line-attribution fix and three capability additions, made after seeing held-out results).

Known limits: `max_hits` is counted per scan, not per file (the PHP rules set none); text rules do not see data flow; trailing `// comment` after code still matches; typosquat seed list is hand-written. Details: `docs/spikes/2335-guarddog-php/report.md` in the cib repo.

## Rebase onto a newer upstream release

```bash
git fetch upstream --tags
git checkout php-ecosystem && git checkout -b php-ecosystem-vX.Y.Z
git rebase --onto vX.Y.Z v3.2.0     # conflicts are likely only in ecosystems.py, analyzer.py (language map), scanners/__init__.py, metadata/__init__.py
# run the tests inside the sandbox image (never on the host), then re-measure:
#   PHP rule tests, plus the held-out split (eval/) and a full installfiles tree (see the report)
git push origin php-ecosystem-vX.Y.Z
```

Then in the cib repo: set the new upstream version in `scripts/dep-sandbox/guarddog-requirements.txt` (the usual 7-day-old, hashed pins), and update `fork_commit` and `fork_tarball_sha256` in `scripts/dep-sandbox/guarddog-php-fork.txt` (`curl -sSL https://codeload.github.com/core-australia/guarddog/tar.gz/<commit> | sha256sum`). The image tag changes with that file. Never force-push a pinned commit.
