rule threat_php_evasion
{
    meta:
        author = "CIB PHP spike"
        description = "Indicator: at least two stealth moves (silenced errors, no time limit, self-delete, bot cloaking, fake 404)"
        identifies = "threat.runtime.php-evasion"
        severity = "low"
        mitre_tactics = "defense-evasion"
        specificity = "low"
        sophistication = "low"
        path_include = "*.php,*.phtml,*.inc"
        path_exclude = "*/tests/*,*/test/*,*/Tests/*,*/Test/*,tests/*,test/*"
    strings:
        $err = /\berror_reporting\s*\(\s*0\s*\)/ nocase
        $disp = /\bini_set\s*\(\s*['"]display_errors['"]\s*,\s*(0|['"]0['"]|false|['"]off['"])\s*\)/ nocase
        $tl = /\bset_time_limit\s*\(\s*0\s*\)/ nocase
        $ignore = /\bignore_user_abort\s*\(/ nocase
        $selfdel = /\bunlink\s*\(\s*(@\s*)?__FILE__\s*\)/ nocase
        $bot = /HTTP_USER_AGENT['"]\s*\][^;]{0,100}(googlebot|bingbot|yandex|baiduspider|slurp)/ nocase
        $f404 = /header\s*\(\s*['"]HTTP\/1\.[01] 404/ nocase
        $touch = /\b(touch|chmod)\s*\(\s*__FILE__/ nocase
        $silent = /@\s*(system|shell_exec|passthru|exec|eval|file_put_contents|fwrite)\s*\(/ nocase
    condition:
        2 of them
}
