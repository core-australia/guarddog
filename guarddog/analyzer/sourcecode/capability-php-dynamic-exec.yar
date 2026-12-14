rule capability_php_dynamic_exec
{
    meta:
        author = "CIB PHP spike"
        description = "Capability: the file can execute PHP code built at runtime (eval/assert of a non-literal, create_function, preg_replace /e)"
        identifies = "capability.runtime.php-dynamic-exec"
        severity = "high"
        mitre_tactics = "execution"
        specificity = "low"
        sophistication = "low"
        path_include = "*.php,*.phtml,*.inc"
        path_exclude = "*/tests/*,*/test/*,*/Tests/*,*/Test/*,tests/*,test/*"
    strings:
        $ev = /(^|[^>:\w$])eval\s*\(\s*(@\s*)?[^)'"\s]/ nocase
        $assert = /(^|[^>:\w$])assert\s*\(\s*(@\s*)?(\$[a-z_0-9]+\s*\)|\$_|base64_decode|gzinflate|str_rot13|stripslashes|file_get_contents)/ nocase
        $ev_wrap = /(^|[^>:\w$])(eval|assert)\s*\(\s*['"]\?>['"]/ nocase
        $ev_interp = /(^|[^>:\w$])eval\s*\(\s*(@\s*)?"[^"\n]{0,80}[^\\"]\$[a-z_]/ nocase
        $varfn_req = /(^|[^>:\w$\\])\$[a-z_0-9]+\s*\(\s*(@\s*)?\$_(GET|POST|REQUEST|COOKIE|FILES)\b/ nocase
        $create_fn = /\bcreate_function\s*\(/ nocase
        $preg_e = /\bpreg_replace\s*\(\s*['"][^'"\n]{1,200}[\/#~|@!%][a-df-z]*e[a-z]*['"]\s*,/ nocase
    condition:
        any of them
}
