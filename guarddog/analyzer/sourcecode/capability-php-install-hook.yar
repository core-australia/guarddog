rule capability_php_install_hook
{
    meta:
        author = "CIB PHP spike"
        description = "Capability: the package runs a command at install time (composer script hook, or an npm lifecycle script shipped in a PHP package)"
        identifies = "capability.setup.php-install-hook"
        severity = "medium"
        mitre_tactics = "execution"
        specificity = "low"
        sophistication = "low"
        path_include = "composer.json,*/composer.json,package.json,*/package.json"
    strings:
        $c = /"(pre|post)-(install|update|autoload-dump|package-install|package-update|root-package-install|create-project)-cmd"\s*:\s*(\[\s*)?"/ nocase
        $n = /"(pre|post)?install"\s*:\s*"/ nocase
    condition:
        any of them
}
