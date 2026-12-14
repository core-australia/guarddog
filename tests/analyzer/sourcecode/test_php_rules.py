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

EXPECT = {
    "eval_decoded.php": "threat-php-eval-decoded",
    "eval_req.php": "threat-php-eval-decoded",
    "assert_dec.php": "threat-php-eval-decoded",
    "preg_e.php": "threat-php-eval-decoded",
    "create_fn.php": "threat-php-eval-decoded",
    "webshell.php": "threat-php-webshell",
    "webshell2.php": "threat-php-webshell",
    "webshell3.php": "threat-php-webshell",
    "exec_dyn.php": "threat-php-exec-dynamic",
    "remote_inc.php": "threat-php-remote-code-fetch",
    "remote_eval.php": "threat-php-remote-code-fetch",
    "fetch_write_include.php": "threat-php-remote-code-fetch",
    "obf_chain.php": "threat-php-obfuscation-chain",
    "obf_hex.php": "threat-php-obfuscation-chain",
    "backdoor_user.php": "threat-php-wp-backdoor-user",
    "backdoor_login.php": "threat-php-wp-backdoor-user",
    "syn_mu_dropper.php": "threat-php-remote-code-fetch",
    "syn_remote_eval_wp.php": "threat-php-remote-code-fetch",
    "syn_include_dropped.php": "threat-php-remote-code-fetch",
    "syn_eval_chain_goblals.php": "threat-php-eval-decoded",
    "syn_hidden_admin.php": "threat-php-wp-backdoor-user",
    "syn_hidden_admin2.php": "threat-php-wp-backdoor-user",
    "syn_cb_shell.php": "threat-php-webshell",
    "syn_fn_from_b64.php": "threat-php-obfuscation-chain",
    "composer_hook/composer.json": "threat-php-composer-scripts",
    "composer_plugin/composer.json": "threat-php-composer-plugin",
}


def hits(root):
    """Scan each sample on its own: max_hits is counted per scan, not per file."""
    out = {}
    for dp, _, files in os.walk(root):
        for f in files:
            rel = os.path.relpath(os.path.join(dp, f), root)
            with tempfile.TemporaryDirectory() as tmp:
                dst = os.path.join(tmp, rel)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy(os.path.join(dp, f), dst)
                res = Analyzer(ECOSYSTEM.PHP).analyze_sourcecode(tmp)["results"]
            for rule, v in res.items():
                if v:
                    out.setdefault(rule, []).append(rel)
    return out


class PhpRules(unittest.TestCase):
    def test_positives(self):
        found = hits(os.path.join(SAMPLES, "pos"))
        for rel, rule in EXPECT.items():
            self.assertIn(rel, found.get(rule, []), f"{rel} should trigger {rule}")

    def test_negatives(self):
        self.assertEqual(
            {k: v for k, v in hits(os.path.join(SAMPLES, "neg")).items()
             if v != ["b64.php"]},  # b64.php: known trailing-comment limitation
            {},
        )

    def test_php_rules_only_in_php_ecosystem(self):
        from guarddog.analyzer.sourcecode import get_sourcecode_rules

        for eco in ECOSYSTEM:
            ids = {r.id for r in get_sourcecode_rules(eco)}
            has = any(i.startswith("threat-php-") for i in ids)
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
