# CIB fork of GuardDog: PHP / Composer ecosystem

Local fork of [DataDog/guarddog](https://github.com/DataDog/guarddog) **v3.2.0**, branch `php-ecosystem`. No remote exists: `upstream` is read-only (push URL disabled). It is kept here and consumed by the cib dependency sandbox as a patch (see `scripts/dep-sandbox/guarddog-php-fork.txt` in the cib repo).

**Second opinion, not protection.** On public webshell corpora (573 unique files) the tuned rules flag 421 (73.5%, measured on the files they were tuned on; 59% before tuning). They miss obfuscated one-liners and files without dangerous primitives, and they have never been tested on real WordPress-plugin or Composer supply-chain malware. A clean PHP scan proves nothing.

## What is changed (4 commits on top of v3.2.0, plus this note)

- `ecosystems.py`, `analyzer/analyzer.py`: `ECOSYSTEM.PHP`, `LANGUAGE.PHP`, `.php/.phtml/.inc`. For PHP only, line-leading comment markers count as comments (upstream's 4 KB multi-line look-back lets a `/*` inside a string hide code). For PHP only, findings are de-duplicated per location instead of per snippet.
- `scanners/packagist_package_scanner.py`, `scanners/composer_project_scanner.py`: `guarddog php scan <vendor/name>` (Packagist dist zip) and `guarddog php verify composer.lock|composer.json`.
- `analyzer/metadata/php/`, `resources/top_php_packages.json`: typosquatting (seed list of about 100 names, refreshed online) and bundled-binary detectors.
- `analyzer/sourcecode/threat-php-*.yar`: nine YARA rules (webshell, eval-decoded, eval-variable, exec-dynamic, remote-code-fetch, obfuscation-chain, wp-backdoor-user, composer-scripts, composer-plugin).
- `tests/analyzer/sourcecode/test_php_rules.py`, `tests/samples/php/`: inert synthetic samples only. No real malware is in this repo.
- `pyproject.toml`: version `3.2.0+cib.php1`.

Known limits: `max_hits` is counted per scan, not per file; text rules do not see data flow; trailing `// comment` after code still matches; typosquat seed list is hand-written. Details: `docs/spikes/2335-guarddog-php/report.md` in the cib repo.

## Rebase onto a newer upstream release

```bash
git fetch upstream --tags
git checkout php-ecosystem && git checkout -b php-ecosystem-vX.Y.Z
git rebase --onto vX.Y.Z v3.2.0     # conflicts are likely only in ecosystems.py, analyzer.py (language map), scanners/__init__.py, metadata/__init__.py
# run the tests inside the sandbox image (never on the host), then re-measure:
#   PHP rule tests, plus the public webshell corpora and a full installfiles tree (see the report)
git -C . diff vX.Y.Z -- guarddog > /tmp/php.patch     # then follow the cib steps below
```

Then in the cib repo: set the new upstream version in `scripts/dep-sandbox/guarddog-requirements.txt` (the usual 7-day-old, hashed pins), regenerate `scripts/dep-sandbox/guarddog-php.patch` with `scripts/dep-sandbox/guarddog-php-fork.sh`, and update `guarddog-php-fork.txt` (commit and sha256). The image tag changes with the patch.
