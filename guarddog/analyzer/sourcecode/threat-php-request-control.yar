rule threat_php_request_control
{
    meta:
        author = "CIB PHP spike"
        description = "Indicator: request data chooses the function, command, file or code that runs (webshell-style control flow)"
        identifies = "threat.runtime.php-request-control"
        severity = "high"
        mitre_tactics = "initial-access"
        specificity = "medium"
        sophistication = "low"
        path_include = "*.php,*.phtml,*.inc"
        path_exclude = "*/tests/*,*/test/*,*/Tests/*,*/Test/*,tests/*,test/*"
    strings:
        $cmd_req = /\b(system|shell_exec|passthru|exec|popen|proc_open|pcntl_exec)\s*\(\s*(@\s*)?(stripslashes\s*\(\s*)?\$_(GET|POST|REQUEST|COOKIE)\s*\[/ nocase
        $eval_req = /\b(eval|assert)\s*\(\s*(@\s*)?(stripslashes\s*\(\s*|base64_decode\s*\(\s*|gzinflate\s*\(\s*)*\$_(GET|POST|REQUEST|COOKIE|SERVER)\b/ nocase
        $backtick_req = /[=(,]\s*`[^`\n"']{0,40}\$_(GET|POST|REQUEST|COOKIE)\s*\[[^`\n]{0,60}`\s*[;)]/
        $var_fn = /\$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,40}\]\s*\(\s*\$?/ nocase
        $call_user = /\b(call_user_func|call_user_func_array|array_map)\s*\(\s*(@\s*)?\$_(GET|POST|REQUEST|COOKIE)\s*\[/ nocase
        $varfn_req = /(^|[^>:\w$\\])\$[a-z_0-9]+\s*\(\s*(@\s*)?\$_(GET|POST|REQUEST|COOKIE)\s*\[/ nocase
        $inc_req = /\b(include|require)(_once)?\s*\(?\s*(@\s*)?\$_(GET|POST|REQUEST|COOKIE)\s*\[/ nocase
        $extract_req = /\bextract\s*\(\s*(@\s*)?\$_(GET|POST|REQUEST|COOKIE)\b/ nocase
        $cb_assert = /\b(call_user_func(_array)?|array_map|array_filter|array_walk(_recursive)?|usort|uasort|uksort|register_shutdown_function|register_tick_function)\s*\(\s*(['"](assert|system|exec|shell_exec|passthru)['"]|assert\b)/ nocase
        $upload = /\bmove_uploaded_file\s*\([^;]{0,80}\$_(GET|POST|REQUEST)\s*\[/ nocase
        $put_req = /\bfile_put_contents\s*\(\s*\$_(GET|POST|REQUEST)\s*\[[^\]]*\]\s*,\s*\$_(GET|POST|REQUEST)/ nocase
        $html_cmd = /<input[^>]{0,80}name\s*=\s*['"]?(cmd|command|shell|exec|execute)['"]?[ >]/ nocase
        $req = /\$_(GET|POST|REQUEST|COOKIE)\b/
        $sink = /(^|[^>:\w$])(eval|assert|system|shell_exec|passthru|exec|popen|proc_open|create_function|pcntl_exec)\s*\(/ nocase
        $guard = /\b(wp_verify_nonce|check_ajax_referer|check_admin_referer|current_user_can|escapeshellarg|escapeshellcmd|filter_input|sanitize_text_field)\s*\(/ nocase
        $magic = /\$_(GET|POST|REQUEST|COOKIE)\s*\[\s*['"](cmd|exec|shell|command|execute|passthru|sh|eval|evalcode|php_code|code_exec|mycmd|c99|bash)['"]\s*\]/ nocase
    condition:
        any of ($cmd_req, $eval_req, $backtick_req, $var_fn, $call_user, $varfn_req, $inc_req, $extract_req, $cb_assert, $upload, $put_req, $magic, $html_cmd) or
        (not $guard and for any s in (1..#sink) : (for any r in (1..#req) : (@req[r] < @sink[s] and @sink[s] - @req[r] < 300)))
}
