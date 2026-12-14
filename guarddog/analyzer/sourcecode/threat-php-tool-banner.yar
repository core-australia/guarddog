rule threat_php_tool_banner
{
    meta:
        author = "CIB PHP spike"
        description = "Indicator: names or banner text of well-known webshell and defacement tool families"
        identifies = "threat.process.php-tool-banner"
        severity = "high"
        mitre_tactics = "execution"
        specificity = "high"
        sophistication = "low"
        path_include = "*.php,*.phtml,*.inc"
        path_exclude = "*/tests/*,*/test/*,*/Tests/*,*/Test/*,tests/*,test/*"
    strings:
        $f1 = /c99(shell|madshell)?\b/ nocase
        $f2 = /r57(shell)?\b/ nocase
        $f3 = "FilesMan" fullword
        $f4 = /b374k/ nocase
        $f5 = /WSO[ _]?(VERSION|shell)|wso\.php/ nocase
        $f6 = /mini ?shell|php ?shell|safe_?mode ?bypass|priv8|mass deface|hacked by|backdoor by|shell by|web ?shell/ nocase
        $f7 = /indoxploit|alfa ?team|anonymousfox|andela|aspxspy|webadmin\.php|zehir|ironshell|sadrazam|lamashell/ nocase
        $f8 = /(uname -a|php_uname\s*\(\)).{0,200}(\$_SERVER\s*\[\s*['"]SERVER_SOFTWARE|disable_functions)/ nocase
    condition:
        any of them
}
