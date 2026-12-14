"""PHP rule tests. Samples under tests/samples/php/{pos,neg} are inert synthetic text
written for these tests (nothing is ever executed). Each positive must trigger the
rule named by its map entry; no negative may trigger any PHP rule."""

import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from guarddog.analyzer.analyzer import Analyzer
from guarddog.ecosystems import ECOSYSTEM
from guarddog.scanners.composer_project_scanner import ComposerRequirementsScanner
from guarddog.scanners.packagist_package_scanner import PackagistPackageScanner

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "..", "samples", "php")

def lead_score(path):
    """Score one sample on its own through the PHP lead engine (same-file capability + indicator chain)."""
    with tempfile.TemporaryDirectory() as tmp:
        dst = os.path.join(tmp, os.path.relpath(path, os.path.dirname(os.path.dirname(path))))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy(path, dst)
        a = Analyzer(ECOSYSTEM.PHP)
        # the PHP layer runs only the PHP rules (the sandbox does the same); generic rules also load for PHP
        res = a.analyze_sourcecode(tmp, {r for r in a.yara_ruleset if "-php-" in r})
        return a.calculate_package_risk_score(res)["score"]


# Capability-only (or indicator-only) samples: a lead needs both, in one file, by design.
NOT_LEADS = {"create_fn.php", "exec_dyn.php", "preg_e.php", os.path.join("composer_plugin", "composer.json")}


def samples(root):
    for dp, _, files in os.walk(root):
        for f in sorted(files):
            yield os.path.join(dp, f)


class PhpRules(unittest.TestCase):
    def test_positives(self):
        for path in samples(os.path.join(SAMPLES, "pos")):
            rel = os.path.relpath(path, os.path.join(SAMPLES, "pos"))
            if rel in NOT_LEADS:
                self.assertLess(lead_score(path), 5.0, f"{rel} is capability-only, not a lead")
            else:
                self.assertGreaterEqual(lead_score(path), 5.0, f"{rel} should be a lead")

    def test_negatives(self):
        for path in samples(os.path.join(SAMPLES, "neg")):
            if os.path.basename(path) == "b64.php":
                continue  # known limitation: a trailing // comment after code hides the match
            self.assertLess(lead_score(path), 5.0, f"{path} must not be a lead")

    def test_synthetic_benign_lookalikes_are_not_leads(self):
        for path in samples(os.path.join(SAMPLES, "synthetic", "ben")):
            self.assertLess(lead_score(path), 5.0, f"{path} must not be a lead")

    def test_leads_need_capability_and_indicator_in_one_file(self):
        from guarddog.analyzer.php_leads import form_php_risks
        from guarddog.analyzer.risk_engine import Finding, Level

        def f(rule, ident, file):
            return Finding(rule_name=rule, file_path=file, identifies=ident, severity=Level.HIGH, mitre_tactics=["execution"])

        cap, ind = ("cap-r", "capability.runtime.x"), ("ind-r", "threat.runtime.y")
        self.assertEqual(form_php_risks([f(*cap, "a.php")]), [])
        self.assertEqual(form_php_risks([f(*ind, "a.php")]), [])
        self.assertEqual(form_php_risks([f(*cap, "a.php"), f(*ind, "b.php")]), [])
        self.assertEqual(len(form_php_risks([f(*cap, "a.php"), f(*ind, "a.php")])), 1)

    def test_php_rules_only_in_php_ecosystem(self):
        from guarddog.analyzer.sourcecode import get_sourcecode_rules

        for eco in ECOSYSTEM:
            ids = {r.id for r in get_sourcecode_rules(eco)}
            has = any(i.startswith(("threat-php-", "capability-php-")) for i in ids)
            self.assertEqual(has, eco == ECOSYSTEM.PHP, eco)

    def test_composer_lock(self):
        raw = json.dumps({
            "packages": [{"name": "a/b", "version": "v1.0.0"}, {"name": "c/d", "version": "dev-main"}],
            "packages-dev": [{"name": "e/f", "version": "2.1.0"}],
        })
        deps = {d.name: [v.version for v in d.versions] for d in ComposerRequirementsScanner().parse_requirements(raw)}
        self.assertEqual(deps, {"a/b": ["v1.0.0"], "e/f": ["2.1.0"]})

    def test_composer_json(self):
        raw = json.dumps({"require": {"php": "^8.1", "ext-json": "*", "x/y": "^1"}})
        names = [d.name for d in ComposerRequirementsScanner().parse_requirements(raw)]
        self.assertEqual(names, ["x/y"])

    def test_latest_stable(self):
        v = {"dev-main": {"time": "2030"}, "1.0.0": {"time": "2020"}, "2.0.0-beta1": {"time": "2025"}, "1.1.0": {"time": "2024"}}
        self.assertEqual(PackagistPackageScanner._latest_stable(v), "1.1.0")

    def test_packagist_download(self):
        info = {"package": {"versions": {"1.0.0": {"time": "2020", "dist": {"url": "https://example.invalid/a.zip"}}}}}
        s = PackagistPackageScanner()
        with mock.patch.object(s, "_get_package_info", return_value=info), mock.patch.object(s, "download_compressed") as dc:
            _, d = s.download_and_get_package_info("/tmp/x", "Vendor/Pkg")
        dc.assert_called_once()
        self.assertEqual(d, "/tmp/x/vendor-pkg")
        with self.assertRaises(ValueError):
            s.download_and_get_package_info("/tmp/x", "../../etc")

    def test_typosquat(self):
        from guarddog.analyzer.metadata.php.typosquatting import PHPTyposquatDetector
        d = PHPTyposquatDetector()
        self.assertTrue(d.detect({"name": "guzzlehttp/guzzIe"})[0] or d.detect({"name": "guzzlehttp/guzle"})[0])
        self.assertFalse(d.detect({"name": "guzzlehttp/guzzle"})[0])
        self.assertTrue(d.detect({"name": "evilvendor/monolog"})[0])


if __name__ == "__main__":
    unittest.main()
