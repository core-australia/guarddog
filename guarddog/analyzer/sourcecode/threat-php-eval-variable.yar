rule threat_php_eval_variable
{
    meta:
        author = "CIB PHP spike"
        description = "Detects PHP eval/assert of a bare variable or a concatenation with one (a lead: legitimate template engines and test code also do this)"
        identifies = "threat.runtime.php.eval-variable"
        severity = "low"
        mitre_tactics = "execution"
        specificity = "low"
        sophistication = "low"

        max_hits = 3
        path_include = "*.php,*.phtml,*.inc"
        path_exclude = "*/tests/*,*/test/*,tests/*,test/*"

    strings:
        $ev = /(^|[^>:\w$])(eval|assert)\s*\(\s*(@\s*)?\$[a-z_0-9]+(\s*\.\s*(""|''))?\s*\)/ nocase
        $ev_close = /(^|[^>:\w$])eval\s*\(\s*['"]\?>['"]\s*\.\s*\(?\s*(@\s*)?\$/ nocase
        $ev2 = /(^|[^>:\w$])eval\s*\(\s*"[^"\n]{0,60}\$[a-z_0-9]+/ nocase

    condition:
        any of them
}
