rule threat_php_install_hook_payload
{
    meta:
        author = "CIB PHP spike"
        description = "Indicator: an install-time hook that downloads, decodes or pipes into a shell"
        identifies = "threat.setup.php-install-hook-payload"
        severity = "high"
        mitre_tactics = "execution"
        specificity = "high"
        sophistication = "low"
path_include = "composer.json,*/composer.json,package.json,*/package.json"
    strings:
        $c = /"(pre|post)-(install|update|autoload-dump|package-install|package-update|root-package-install|create-project)-cmd"\s*:\s*(\[[^\]]*|"[^"]*)(curl |wget |php -r|eval|base64|nc |powershell|https?:\/\/|sh -c|bash -c|\/tmp\/|file_get_contents)/ nocase
        $n = /"(pre|post)?install"\s*:\s*"[^"]*(curl |wget |\|\s*(ba)?sh|powershell|node -e|https?:\/\/|base64|eval)/ nocase
    condition:
        any of them
}
