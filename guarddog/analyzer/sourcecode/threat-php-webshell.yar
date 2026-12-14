rule threat_php_webshell
{
    meta:
        author = "CIB PHP spike"
        description = "Detects PHP webshell patterns: command or code execution driven by request data"
        identifies = "threat.process.spawn.php-webshell"
        severity = "high"
        mitre_tactics = "execution"
        specificity = "high"
        sophistication = "medium"

        max_hits = 3
        path_include = "*.php,*.phtml,*.inc"

    strings:
        $cmd_req = /\b(system|shell_exec|passthru|exec|popen|proc_open|pcntl_exec)\s*\(\s*(@\s*)?(stripslashes\s*\(\s*)?\$_(GET|POST|REQUEST|COOKIE)\s*\[/ nocase
        $backtick_req = /`[^`\n]{0,40}\$_(GET|POST|REQUEST|COOKIE)\s*\[[^`\n]*`/
        // $_REQUEST[..] used as a function name: $_GET['f']($_GET['x'])
        $var_fn = /\$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,40}\]\s*\(\s*\$?/ nocase
        $call_user = /\b(call_user_func|call_user_func_array|array_map|array_filter|usort|uasort|uksort|array_walk)\s*\(\s*(@\s*)?\$_(GET|POST|REQUEST|COOKIE)\s*\[/ nocase
        // variable used as a function name, called with request data: $a($_POST['x'])
        $varfn_req = /(^|[^>:\w$\\])\$[a-z_0-9]+\s*\(\s*(@\s*)?\$_(GET|POST|REQUEST|COOKIE)\s*\[/ nocase
        // local file inclusion backdoor
        $inc_req = /\b(include|require)(_once)?\s*\(?\s*(@\s*)?\$_(GET|POST|REQUEST|COOKIE)\s*\[/ nocase
        // extract($_REQUEST) lets the request set any variable, a classic one-liner shell setup
        $extract_req = /\bextract\s*\(\s*(@\s*)?\$_(GET|POST|REQUEST|COOKIE)\b/ nocase
        // callbacks that run assert/eval-like functions
        $cb_assert = /\b(call_user_func(_array)?|array_map|array_filter|array_walk(_recursive)?|usort|uasort|uksort|register_shutdown_function|register_tick_function)\s*\(\s*(['"](assert|system|exec|shell_exec|passthru)['"]|assert\b)/ nocase
        $cb_assert2 = /\barray_(map|filter)\s*\([^;]{0,80},\s*['"]assert['"]/ nocase
        // upload handler writing to a request-chosen path
        $upload = /\bmove_uploaded_file\s*\([^;]{0,80}\$_(GET|POST|REQUEST)\s*\[/ nocase
        $put_req = /\bfile_put_contents\s*\(\s*\$_(GET|POST|REQUEST)\s*\[[^\]]*\]\s*,\s*\$_(GET|POST|REQUEST)/ nocase
        // known webshell families
        $f1 = "c99shell" nocase
        $f2 = "r57shell" nocase
        $f3 = "FilesMan" fullword
        $f4 = "b374k" nocase
        $f5 = "WSO_VERSION" nocase
        $f6 = "Mini Shell" nocase
        $f7 = "IndoXploit" nocase

    condition:
        any of them
}
