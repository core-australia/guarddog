rule threat_php_sensitive_target
{
    meta:
        author = "CIB PHP spike"
        description = "Indicator: reads or plants well-known sensitive or malware file names"
        identifies = "threat.filesystem.php-sensitive-target"
        severity = "medium"
        mitre_tactics = "credential-access"
        specificity = "low"
        sophistication = "low"
        path_include = "*.php,*.phtml,*.inc"
        path_exclude = "*/tests/*,*/test/*,*/Tests/*,*/Test/*,tests/*,test/*"
    strings:
        $passwd = /\/etc\/(passwd|shadow)\b/ nocase
        $ssh = /\.ssh\/(id_rsa|id_ed25519|authorized_keys)/ nocase
        $proc = /\/proc\/self\/environ/ nocase
        $envfile = /file_get_contents\s*\([^)]{0,80}['"\/]\.env['"]/ nocase
        $wpconfig = /(file_get_contents|fopen|readfile|highlight_file|show_source)\s*\([^)]{0,80}wp-config\.php/ nocase
    condition:
        any of ($passwd, $ssh, $proc, $envfile, $wpconfig)
}
