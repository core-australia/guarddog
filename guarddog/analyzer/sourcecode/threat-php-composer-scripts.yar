rule threat_php_composer_scripts
{
    meta:
        author = "CIB PHP spike"
        description = "Detects composer.json install/update hooks that run commands which download, decode or execute code"
        identifies = "threat.setup.php.composer-script"
        severity = "high"
        mitre_tactics = "execution"
        specificity = "high"
        sophistication = "low"

        max_hits = 2
        path_include = "composer.json,*/composer.json"

    strings:
        $hook = /"(pre|post)-(install|update)-cmd"\s*:\s*(\[[^\]]*|"[^"]*)(curl|wget|php -r|eval|base64|nc |powershell|https?:\/\/)/ nocase
        $hook2 = /"(pre|post)-(autoload-dump|package-install|package-update|root-package-install|create-project-cmd)"\s*:\s*(\[[^\]]*|"[^"]*)(curl|wget|php -r|eval|base64|nc |powershell|https?:\/\/)/ nocase

    condition:
        any of them
}
