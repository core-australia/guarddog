rule threat_php_shell_binary
{
    meta:
        author = "CIB PHP spike"
        description = "Indicator: hardcoded interactive shell or reverse-shell plumbing"
        identifies = "threat.process.php-shell-binary"
        severity = "high"
        mitre_tactics = "command-and-control"
        specificity = "high"
        sophistication = "low"
        path_include = "*.php,*.phtml,*.inc"
        path_exclude = "*/tests/*,*/test/*,*/Tests/*,*/Test/*,tests/*,test/*"
    strings:
        $rs1 = /\/dev\/tcp\/[0-9$a-z.{}]+\/[0-9$a-z{}]+/ nocase
        $rs2 = /\b(nc|ncat|netcat)\s+(-[a-z]*e[a-z]*\s+)?\/bin\/(ba)?sh/ nocase
        $rs3 = /bash\s+-i\s*>&/ nocase
        $sh_proc = /proc_open\s*\([^;]{0,60}['"]\/bin\/(ba)?sh/ nocase
        $backc = /back[ -]?connect/ nocase
        $sock_sh = /(fsockopen|stream_socket_client|socket_create)\s*\([^;]{0,200}\/bin\/(ba)?sh/ nocase
        $perl_rs = /perl\s+-e\s+['"][^'"]{0,40}socket/ nocase
    condition:
        any of them
}
