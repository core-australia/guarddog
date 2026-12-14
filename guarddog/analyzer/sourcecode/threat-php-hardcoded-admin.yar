rule threat_php_hardcoded_admin
{
    meta:
        author = "CIB PHP spike"
        description = "Indicator: hardcoded administrator account (literal password, privileged role, early hook, or login without credentials)"
        identifies = "threat.system.php-hardcoded-admin"
        severity = "high"
        mitre_tactics = "persistence"
        specificity = "high"
        sophistication = "low"
        path_include = "*.php,*.phtml,*.inc"
        path_exclude = "*/tests/*,*/test/*,*/Tests/*,*/Test/*,tests/*,test/*"
    strings:
        $insert = /\bwp_(insert|create)_user\s*\(/ nocase
        $role_admin = /['"]role['"]\s*=>\s*['"]administrator['"]/ nocase
        $set_role = /->\s*set_role\s*\(\s*['"]administrator['"]\s*\)/ nocase
        $lit_pass = /['"]user_pass['"]\s*=>\s*['"][^'"$\s][^'"]{3,}['"]/ nocase
        $lit_create = /\bwp_create_user\s*\(\s*['"][^'"]+['"]\s*,\s*['"][^'"$]{3,}['"]/ nocase
        $set_user_id = /\bwp_set_current_user\s*\(\s*[1-9][0-9]*\s*\)/ nocase
        $auth_cookie = /\bwp_set_auth_cookie\s*\(/ nocase
        $early_hook = /add_action\s*\(\s*['"](init|wp_loaded|plugins_loaded|muplugins_loaded)['"]/ nocase
        $set_user_name = /\bwp_set_current_user\s*\(\s*(0\s*,\s*)?['"][^'"]+['"]\s*\)/ nocase
    condition:
        ($insert and ($role_admin or $set_role) and $lit_pass) or ($lit_create and ($role_admin or $set_role)) or ($set_user_id and $auth_cookie and $early_hook) or $set_user_name
}
