import logging
import os
import re
from typing import Tuple

import requests

from guarddog.analyzer.analyzer import Analyzer
from guarddog.ecosystems import ECOSYSTEM
from guarddog.scanners.scanner import PackageScanner

log = logging.getLogger("guarddog")

PACKAGIST_URL = "https://packagist.org"
_NAME_RE = re.compile(r"^[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*$")


class PackagistPackageScanner(PackageScanner):
    """Scans a Packagist (Composer) package: resolves vendor/name and a version,
    downloads the dist zip and extracts it."""

    def __init__(self) -> None:
        super().__init__(Analyzer(ECOSYSTEM.PHP))

    def download_and_get_package_info(
        self, directory: str, package_name: str, version=None
    ) -> Tuple[dict, str]:
        name = package_name.lower()
        if not _NAME_RE.match(name):
            raise ValueError(f"Not a valid Packagist name (vendor/package): {package_name}")
        info = self._get_package_info(name)
        versions = (info.get("package") or {}).get("versions") or {}
        if version is None:
            version = self._latest_stable(versions)
        entry = versions.get(version) or versions.get(f"v{version}") or versions.get(
            str(version).lstrip("v")
        )
        if not entry:
            raise Exception(f"Version {version} of {name} not found on Packagist")
        dist = entry.get("dist") or {}
        url = dist.get("url")
        if not url:
            raise Exception(f"No dist archive for {name} {version}")
        safe = name.replace("/", "-")
        archive = os.path.join(directory, f"{safe}-{version}.zip")
        extract_dir = os.path.join(directory, safe)
        self.download_compressed(url, archive, extract_dir)
        return info, extract_dir

    def _get_package_info(self, name: str) -> dict:
        # packagist.org/packages/<vendor>/<name>.json lists every version in full
        # (repo.packagist.org/p2 is minified and would need expanding)
        url = f"{PACKAGIST_URL}/packages/{name}.json"
        log.debug(f"Fetching package info from {url}")
        response = requests.get(url, timeout=30)
        response.raise_for_status()
        return response.json()

    @staticmethod
    def _latest_stable(versions: dict) -> str:
        """Newest tagged release (skip dev-*, *-dev branches, and pre-releases)."""
        stable = [
            (v.get("time", ""), k)
            for k, v in versions.items()
            if not k.startswith("dev-")
            and not k.endswith("-dev")
            and not re.search(r"(alpha|beta|rc|dev)", k, re.I)
        ]
        if not stable:
            stable = [(v.get("time", ""), k) for k, v in versions.items()]
        if not stable:
            raise Exception("Package has no versions")
        return max(stable)[1]

    def get_package_version(self, package_info: dict, requested_version=None):
        if requested_version:
            return requested_version
        versions = (package_info.get("package") or {}).get("versions") or {}
        try:
            return self._latest_stable(versions)
        except Exception:
            return None
