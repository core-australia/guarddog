rule threat_php_remote_code_fetch
{
    meta:
        author = "CIB PHP spike"
        description = "Detects PHP that fetches remote content and then executes, includes or writes it"
        identifies = "threat.runtime.php.remote-code"
        severity = "high"
        mitre_tactics = "command-and-control"
        specificity = "high"
        sophistication = "medium"

        max_hits = 3
        path_include = "*.php,*.phtml,*.inc"

    strings:
        $fetch = /\b(file_get_contents\s*\(\s*(['"]https?:|\$[a-z_]*url|\$_)|curl_exec\s*\(|wp_remote_get\s*\(|wp_remote_post\s*\(|wp_safe_remote_get\s*\(|fopen\s*\(\s*['"]https?:)/ nocase
        $write = /\b(file_put_contents|fwrite|fputs|copy|rename)\s*\(/ nocase
        // include/require of a variable, a constant (WPMU_PLUGIN_DIR, ABSPATH...) or a concatenation, not a plain string literal
        $inc_dyn = /\b(include|require)(_once)?\s*\(?\s*(\$|[A-Z][A-Z_]{3,}|dirname\s*\(|__DIR__|__FILE__)/
        $eval_dyn = /\b(eval|assert)\s*\(\s*(@\s*)?\$/ nocase
        // include of a URL
        $inc_url = /\b(include|require)(_once)?\s*\(?\s*['"]https?:\/\// nocase
        // eval of a fetch result
        $eval_fetch = /\b(eval|assert)\s*\(\s*(@\s*)?(file_get_contents|curl_exec|wp_remote_retrieve_body|wp_remote_fetch_body)\s*\(/ nocase

    condition:
        $inc_url or $eval_fetch or
        // fetch, then eval of a variable, within 1500 bytes
        (for any f in (1..#fetch) : (for any e in (1..#eval_dyn) : (@eval_dyn[e] > @fetch[f] and @eval_dyn[e] - @fetch[f] < 1500))) or
        // fetch and write close together (either order), then include within 1500 bytes of both
        (for any i in (1..#inc_dyn) : (
            for any f in (1..#fetch) : (@fetch[f] < @inc_dyn[i] and @inc_dyn[i] - @fetch[f] < 1500 and
                for any w in (1..#write) : (@write[w] < @inc_dyn[i] and @inc_dyn[i] - @write[w] < 1500))))
}
