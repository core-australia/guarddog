rule capability_php_write_code
{
    meta:
        author = "CIB PHP spike"
        description = "Capability: the file can write PHP code to disk (upload handler, or a write aimed at a .php path / PHP open tag)"
        identifies = "capability.filesystem.php-write-code"
        severity = "medium"
        mitre_tactics = "persistence"
        specificity = "low"
        sophistication = "low"
        path_include = "*.php,*.phtml,*.inc"
        path_exclude = "*/tests/*,*/test/*,*/Tests/*,*/Test/*,tests/*,test/*"
    strings:
        $upload = /\bmove_uploaded_file\s*\(/ nocase
        $put_php = /\b(file_put_contents|fopen|rename|copy)\s*\([^;]{0,160}\.(php|phtml|phar|inc)\b/ nocase
        $put_req = /\b(file_put_contents|fopen)\s*\(\s*(@\s*)?\{?\s*\$_(GET|POST|REQUEST)\s*\[/ nocase
        $tag = /\b(fwrite|fputs|file_put_contents)\s*\([^;]{0,80}['"]<\?(php|=)/ nocase
    condition:
        any of them
}
