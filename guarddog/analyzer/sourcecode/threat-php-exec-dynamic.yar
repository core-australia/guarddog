rule threat_php_exec_dynamic
{
    meta:
        author = "CIB PHP spike"
        description = "Detects PHP shell-exec functions called with a variable (non-literal) command"
        identifies = "threat.process.spawn.php-dynamic"
        severity = "medium"
        mitre_tactics = "execution"
        specificity = "low"
        sophistication = "low"

        max_hits = 5
        path_include = "*.php,*.phtml,*.inc"
        path_exclude = "*/tests/*,*/test/*,*/Tests/*,*/Test/*,tests/*,test/*"

    strings:
        $dyn = /\b(shell_exec|system|passthru|popen|pcntl_exec)\s*\(\s*(@\s*)?\$[a-zA-Z_]/ nocase
        $dyn_interp = /\b(shell_exec|system|passthru|popen|pcntl_exec)\s*\(\s*(@\s*)?"[^"\n]{0,80}\$[a-z_]/ nocase
        $exec_dyn = /(^|[^>:\w$])exec\s*\(\s*(@\s*)?\$[a-zA-Z_]/ nocase
        $safe = /\bescapeshellarg\s*\(/ nocase
        $safe2 = /\bescapeshellcmd\s*\(/ nocase

    condition:
        any of ($dyn, $dyn_interp, $exec_dyn) and not any of ($safe, $safe2)
}
