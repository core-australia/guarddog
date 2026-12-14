rule capability_php_run_command
{
    meta:
        author = "CIB PHP spike"
        description = "Capability: the file can run operating system commands"
        identifies = "capability.process.php-run-command"
        severity = "high"
        mitre_tactics = "execution"
        specificity = "low"
        sophistication = "low"
        path_include = "*.php,*.phtml,*.inc"
        path_exclude = "*/tests/*,*/test/*,*/Tests/*,*/Test/*,tests/*,test/*"
    strings:
        $f = /(^|[^>:\w$\\])(system|shell_exec|passthru|popen|proc_open|pcntl_exec|exec)\s*\(/ nocase
        $bt = /[=(,]\s*`[^`\n"']{0,60}\$[a-z_][^`\n]{0,60}`\s*[;)]/ nocase
    condition:
        any of them
}
