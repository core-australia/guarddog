rule capability_php_fetch_remote
{
    meta:
        author = "CIB PHP spike"
        description = "Capability: the file can fetch data from a remote host"
        identifies = "capability.network.php-fetch-remote"
        severity = "medium"
        mitre_tactics = "command-and-control"
        specificity = "low"
        sophistication = "low"
        path_include = "*.php,*.phtml,*.inc"
        path_exclude = "*/tests/*,*/test/*,*/Tests/*,*/Test/*,tests/*,test/*"
    strings:
        $fgc = /\bfile_get_contents\s*\(\s*(['"]https?:|\$[a-z_0-9]*(url|link|remote|host|src)\b)/ nocase
        $curl = /\bcurl_exec\s*\(/ nocase
        $wp = /\bwp_(safe_)?remote_(get|post|request)\s*\(/ nocase
        $sock = /\b(fsockopen|pfsockopen|stream_socket_client)\s*\(/ nocase
        $copy = /\b(copy|fopen)\s*\(\s*['"]https?:/ nocase
    condition:
        any of them
}
