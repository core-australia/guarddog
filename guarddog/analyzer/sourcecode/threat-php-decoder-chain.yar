rule threat_php_decoder_chain
{
    meta:
        author = "CIB PHP spike"
        description = "Indicator: layered or hidden decoding (nested decoders, assembled function names, huge encoded literals)"
        identifies = "threat.runtime.php-decoder-chain"
        severity = "high"
        mitre_tactics = "defense-evasion"
        specificity = "high"
        sophistication = "medium"
        path_include = "*.php,*.phtml,*.inc"
        path_exclude = "*/tests/*,*/test/*,*/Tests/*,*/Test/*,tests/*,test/*"
    strings:
        $chain = /\b(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|convert_uudecode)\s*\(\s*(@\s*)?(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|convert_uudecode)\s*\(/ nocase
        $hexname = /"(\\x[0-9a-f]{2}){4,}"\s*\(/ nocase
        $hexname2 = /\$[a-z_0-9]+\s*=\s*"(\\x[0-9a-f]{2}){4,}"\s*;\s*\$[a-z_0-9]+\s*\(/ nocase
        $chrs = /(chr\s*\(\s*\d+\s*\)\s*\.\s*){4,}chr\s*\(\s*\d+\s*\)\s*;\s*\$[a-z_0-9]+\s*\(/ nocase
        $split_b64 = /base["'\s.]{1,12}64["'\s.]{0,12}_["'\s.]{0,12}de["'\s.]{0,12}code/ nocase
        $split_gz = /gz["'\s.]{1,12}in["'\s.]{0,12}fl["'\s.]{0,12}ate/ nocase
        $split_eval = /['"]e['"]\s*\.\s*['"]v['"]\s*\.\s*['"]a['"]\s*\.\s*['"]l/ nocase
        $split_eval2 = /\b(ev|eva)['"]\s*\.\s*['"](al|l)['"]/ nocase
        $b64_fn = /base64_decode\s*\(\s*['"](YXNzZXJ0|ZXZhbA|c3lzdGVt|c2hlbGxfZXhlYw|cGFzc3RocnU|ZXhlYw)/ nocase
        $rot_fn = /str_rot13\s*\(\s*['"](onfr64_qrpbqr|riny|tmvasyngr|nffreg|flfgrz|furyy_rkrp|cnffgueh)['"]/ nocase
        $idxchain = /(\$[a-z_0-9]+\s*\[\s*\d+\s*\]\s*\.\s*){20,}/ nocase
        $onechar = /=\s*['"][a-z_]['"]\s*\.\s*['"][a-z_]['"]\s*\.\s*['"][a-z_]['"]\s*\.\s*['"][a-z_]['"]/ nocase
        $eval_dec = /\b(eval|assert)\s*\(\s*(@\s*)?(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|convert_uudecode|hex2bin|strrev|pack)\s*\(/ nocase
        $eval_varfn = /\beval\s*\(\s*(@\s*)?\$[a-z_0-9]+\s*\(\s*['"\$]/ nocase
        $esc_mixed = /\$[a-z_0-9]+\s*=\s*"(\\[0-7]{3}|\\x[0-9a-f]{2}){4,}"\s*;[^;]{0,120}\$[a-z_0-9]+\s*\(/ nocase
        $idx_brace = /(\$[a-z_0-9]+\s*\{\s*\d+\s*\}\s*\.\s*){8,}/ nocase
        $urldec = /urldecode\s*\(\s*['"](%[0-9a-f]{2}){8,}/ nocase
        $b64lit = /base64_decode\s*\(\s*['"][A-Za-z0-9+\/=]{400,}['"]/ nocase
        $b64var = /\$[a-z_0-9]+\s*=\s*['"][A-Za-z0-9+\/=]{600,}['"]\s*;/ nocase
    condition:
        any of them
}
