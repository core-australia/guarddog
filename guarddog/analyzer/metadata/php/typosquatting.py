import logging
from typing import Optional

from guarddog.analyzer.metadata.typosquatting import TyposquatDetector

log = logging.getLogger("guarddog")


class PHPTyposquatDetector(TyposquatDetector):
    """
    Typosquatting detector for Packagist. Package names are `vendor/package`, so
    both halves are compared: a lookalike *vendor* with a popular package name is
    the usual attack, e.g. `symfony-core/console` or `guzzIehttp/guzzle`.
    """

    def _get_top_packages(self) -> set:
        url = "https://packagist.org/explore/popular.json?per_page=100"
        return self._get_top_packages_with_refresh(
            packages_filename="top_php_packages.json",
            popular_packages_url=url,
            refresh_days=30,
        )

    def _extract_package_names(self, response_data) -> list:
        # packagist: {"packages": [{"name": "vendor/pkg", ...}, ...]}
        pkgs = response_data.get("packages", []) if isinstance(response_data, dict) else []
        return [p["name"].lower() for p in pkgs if isinstance(p, dict) and "name" in p]

    def detect(
        self,
        package_info,
        path: Optional[str] = None,
        name: Optional[str] = None,
        version: Optional[str] = None,
    ) -> tuple[bool, Optional[str]]:
        pkg = ((package_info or {}).get("package") or package_info or {}).get("name", name)
        if not pkg:
            return False, None
        pkg = pkg.lower()
        log.debug(f"Running typosquatting heuristic on Packagist package {pkg}")
        similar = [s for s in self.get_typosquatted_package(pkg) if s != pkg]
        # Same package name under a different vendor is also a classic squat
        if "/" in pkg:
            short = pkg.split("/", 1)[1]
            similar += [
                p
                for p in self.popular_packages
                if p != pkg and p.split("/", 1)[-1] == short and p not in similar
            ]
        if similar:
            return True, TyposquatDetector.MESSAGE_TEMPLATE % ", ".join(sorted(set(similar)))
        return False, None

    def _get_confused_forms(self, package_name) -> list:
        # php-foo <-> foo, foo-php <-> foo
        forms = []
        vendor, _, pkg = package_name.rpartition("/")
        for variant in {pkg.removeprefix("php-").removesuffix("-php"), "php-" + pkg, pkg + "-php"}:
            if variant != pkg:
                forms.append(f"{vendor}/{variant}" if vendor else variant)
        return forms
