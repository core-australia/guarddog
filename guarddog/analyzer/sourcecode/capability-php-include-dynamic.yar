rule capability_php_include_dynamic
{
    meta:
        author = "CIB PHP spike"
        description = "Capability: the file can include code chosen at runtime (a bare variable, or a stream wrapper)"
        identifies = "capability.runtime.php-include-dynamic"
        severity = "medium"
        mitre_tactics = "execution"
        specificity = "low"
        sophistication = "low"
        path_include = "*.php,*.phtml,*.inc"
        path_exclude = "*/tests/*,*/test/*,*/Tests/*,*/Test/*,tests/*,test/*"
    strings:
        $inc = /\b(include|require)(_once)?\s*\(?\s*(@\s*)?\$[a-z_0-9]+\s*\)?\s*;/ nocase
        $wrap = /\b(include|require)(_once)?\s*\(?\s*['"](php|data|phar|zip|expect):\/\// nocase
        $inc_url = /\b(include|require)(_once)?\s*\(?\s*['"]https?:\/\// nocase
    condition:
        any of them
}
