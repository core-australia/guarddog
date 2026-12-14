rule threat_php_hash_gate
{
    meta:
        author = "CIB PHP spike"
        description = "Indicator: hardcoded credential gate (request value hashed and compared to a literal digest, or a literal digest used as a password)"
        identifies = "threat.runtime.php-hash-gate"
        severity = "medium"
        mitre_tactics = "defense-evasion"
        specificity = "high"
        sophistication = "low"
        path_include = "*.php,*.phtml,*.inc"
        path_exclude = "*/tests/*,*/test/*,*/Tests/*,*/Test/*,tests/*,test/*"
    strings:
        $md5cmp = /\b(md5|sha1|crc32)\s*\(\s*(@\s*)?\$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]]+\]\s*\)\s*(={2,3}|!={1,2})\s*['"][0-9a-f]{8,40}['"]/ nocase
        $md5cmp2 = /['"][0-9a-f]{32,40}['"]\s*(={2,3}|!={1,2})\s*\(?\s*(md5|sha1)\s*\(\s*(@\s*)?\$/ nocase
        $pwvar = /\$(auth_pass|admin_pass|pass|password|passwd|pwd|login_pass|shell_pass|hash)[a-z_0-9]*\s*=\s*['"][0-9a-f]{32}['"]\s*;/ nocase
        $cookie_gate = /\$_COOKIE\s*\[[^\]]+\]\s*(={2,3})\s*(md5\s*\()?['"][^'"]{6,}['"]/ nocase
    condition:
        any of them
}
