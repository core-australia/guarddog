import json
import logging
import os
from typing import List

from guarddog.scanners.packagist_package_scanner import PackagistPackageScanner
from guarddog.scanners.scanner import ProjectScanner, Dependency, DependencyVersion

log = logging.getLogger("guarddog")

# Platform requirements are not Packagist packages
_PLATFORM = ("php", "hhvm", "composer-plugin-api", "composer-runtime-api", "composer")


class ComposerRequirementsScanner(ProjectScanner):
    """Scans every package in a composer.lock (packages and packages-dev) or the
    requirements of a composer.json (version constraints are not resolved)."""

    def __init__(self) -> None:
        super().__init__(PackagistPackageScanner())

    @staticmethod
    def _is_package(name: str) -> bool:
        return "/" in name and name not in _PLATFORM and not name.startswith("ext-")

    def parse_requirements(self, raw_requirements: str) -> List[Dependency]:
        data = json.loads(raw_requirements)
        deps: dict[str, Dependency] = {}
        if "packages" in data or "packages-dev" in data:  # composer.lock
            for section in ("packages", "packages-dev"):
                for pkg in data.get(section) or []:
                    name, ver = pkg.get("name", ""), pkg.get("version")
                    if not name or not ver or ver.startswith("dev-"):
                        continue
                    dep = deps.setdefault(name, Dependency(name=name, versions=set()))
                    dep.versions.add(DependencyVersion(version=ver, location=0))
        else:  # composer.json: no resolved versions, scan the latest stable
            for name in (data.get("require") or {}):
                if self._is_package(name):
                    deps.setdefault(name, Dependency(name=name, versions=set())).versions.add(
                        DependencyVersion(version=None, location=0)  # type: ignore
                    )
        return list(deps.values())

    def find_requirements(self, directory: str) -> list[str]:
        found = []
        for root, dirs, files in os.walk(directory):
            dirs[:] = [d for d in dirs if d not in ("vendor", "node_modules", ".git")]
            if "composer.lock" in files:
                found.append(os.path.join(root, "composer.lock"))
            elif "composer.json" in files:
                found.append(os.path.join(root, "composer.json"))
        return found
