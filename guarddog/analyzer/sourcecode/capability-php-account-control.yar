rule capability_php_account_control
{
    meta:
        author = "CIB PHP spike"
        description = "Capability: the file can create users, grant roles or log a user in (WordPress)"
        identifies = "capability.system.php-account-control"
        severity = "high"
        mitre_tactics = "persistence"
        specificity = "low"
        sophistication = "low"
        path_include = "*.php,*.phtml,*.inc"
        path_exclude = "*/tests/*,*/test/*,*/Tests/*,*/Test/*,tests/*,test/*"
    strings:
        $mk = /\bwp_(insert|create)_user\s*\(/ nocase
        $role = /->\s*(set_role|add_role)\s*\(\s*['"]administrator['"]\s*\)/ nocase
        $login = /\bwp_set_auth_cookie\s*\(/ nocase
        $cur = /\bwp_set_current_user\s*\(/ nocase
    condition:
        any of them
}
