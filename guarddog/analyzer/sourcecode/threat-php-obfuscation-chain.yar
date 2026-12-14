rule threat_php_obfuscation_chain
{
    meta:
        author = "CIB PHP spike"
        description = "Detects chained PHP decoding functions (base64/gzinflate/str_rot13) and hex-escaped function names"
        identifies = "threat.runtime.php.obfuscation"
        severity = "high"
        mitre_tactics = "defense-evasion"
        specificity = "high"
        sophistication = "medium"

        max_hits = 2
        path_include = "*.php,*.phtml,*.inc"

    strings:
        // two decoders nested: gzinflate(base64_decode(...
        $exec = /\b(eval|assert|create_function)\s*\(/ nocase
        $chain = /\b(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|convert_uudecode)\s*\(\s*(@\s*)?(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|convert_uudecode)\s*\(/ nocase
        // function name assembled from hex/octal escapes, then called
        $hexname = /"(\\x[0-9a-f]{2}){4,}"\s*\(/ nocase
        $hexname2 = /\$[a-z_0-9]+\s*=\s*"(\\x[0-9a-f]{2}){4,}"\s*;\s*\$[a-z_0-9]+\s*\(/ nocase
        // chr() concatenation building a function name
        $chrs = /(chr\s*\(\s*\d+\s*\)\s*\.\s*){4,}chr\s*\(\s*\d+\s*\)\s*;\s*\$[a-z_0-9]+\s*\(/ nocase
        // dangerous function names assembled from string pieces: 'gz'.'inflate', 'base'.'64_decode', 'e'.'v'.'a'.'l'
        $split_b64 = /base["'\s.]{1,12}64["'\s.]{0,12}_["'\s.]{0,12}de["'\s.]{0,12}code/ nocase
        $split_gz = /gz["'\s.]{1,12}in["'\s.]{0,12}fl["'\s.]{0,12}ate/ nocase
        $split_eval = /['"]e['"]\s*\.\s*['"]v['"]\s*\.\s*['"]a['"]\s*\.\s*['"]l/ nocase
        $split_eval2 = /\b(ev|eva)['"]\s*\.\s*['"](al|l)['"]/ nocase
        // base64 of assert/eval/system/exec/shell_exec/passthru used as a function name
        $b64_fn = /base64_decode\s*\(\s*['"](YXNzZXJ0|ZXZhbA|c3lzdGVt|c2hlbGxfZXhlYw|cGFzc3RocnU|ZXhlYw)/ nocase
        // urldecode of a percent-encoded blob
        $urldec = /urldecode\s*\(\s*['"](%[0-9a-f]{2}){8,}/ nocase
        // very long base64 literal passed to a decoder
        $b64lit = /base64_decode\s*\(\s*['"][A-Za-z0-9+\/=]{500,}['"]/ nocase

    condition:
        ($chain and $exec) or any of ($hexname, $hexname2, $chrs, $b64lit, $split_b64, $split_gz, $split_eval, $split_eval2, $urldec, $b64_fn)
}
