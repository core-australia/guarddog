rule threat_php_eval_decoded
{
    meta:
        author = "CIB PHP spike"
        description = "Detects PHP eval/assert/create_function/preg_replace /e applied to decoded, remote or request data"
        identifies = "threat.runtime.php.eval-decoded"
        severity = "high"
        mitre_tactics = "defense-evasion"
        specificity = "high"
        sophistication = "medium"

        max_hits = 2
        path_include = "*.php,*.phtml,*.inc"
        path_exclude = "*/tests/*,*/test/*,tests/*,test/*"

    strings:
        // eval/assert of a decoder or a fetch result, directly
        $eval_dec = /\b(eval|assert)\s*\(\s*(@\s*)?(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|convert_uudecode|hex2bin|pack|strrev|rawurldecode|urldecode|file_get_contents|curl_exec|wp_remote_retrieve_body|stripslashes)\s*\(/ nocase
        // eval/assert of request data
        $eval_req = /\b(eval|assert)\s*\(\s*(@\s*)?(stripslashes\s*\(\s*)?\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)\b/ nocase
        // create_function (removed in PHP 8, only used for dynamic code) with a computed body
        $create_fn = /\bcreate_function\s*\(\s*['"][^'"]*['"]\s*,\s*(\$|[a-z_0-9]+\s*\()/ nocase
        // eval("?>" . decoded) and <?=eval(...) wrappers around a payload
        $eval_close = /\b(eval|assert)\s*\(\s*['"]\?>['"]\s*\.\s*\(?\s*(@\s*)?(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|convert_uudecode|hex2bin|rawurldecode|urldecode)\s*\(/ nocase
        // eval of a computed function call: eval($decode($blob)), @eval($a69($x))
        $eval_varfn = /\beval\s*\(\s*(@\s*)?\$[a-z_0-9]+\s*\(/ nocase
        // eval of an environment or header value
        $eval_env = /\b(eval|assert)\s*\(\s*(@\s*)?(getenv|getallheaders|apache_request_headers|\$_SESSION|\$_SERVER)\b/ nocase
        // eval with its argument split across string pieces
        $eval_split = /\beval\s*\(\s*"[^"\n]{0,40}"\s*\.\s*"[^"\n]{0,40}"\s*\./ nocase
        // preg_replace with the /e modifier (code execution), any delimiter
        $preg_e = /\bpreg_replace\s*\(\s*['"][^'"\n]{1,200}[\/#~|@!%][a-df-z]*e[a-z]*['"]\s*,/ nocase

    condition:
        any of them
}
