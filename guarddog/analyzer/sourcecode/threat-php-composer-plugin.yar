rule threat_php_composer_plugin
{
    meta:
        author = "CIB PHP spike"
        description = "Detects a Composer plugin package, which runs PHP at install time with the installing user's rights"
        identifies = "threat.setup.php.composer-plugin"
        severity = "low"
        mitre_tactics = "execution"
        specificity = "low"
        sophistication = "low"

        max_hits = 1
        path_include = "composer.json,*/composer.json"

    strings:
        $plugin = /"type"\s*:\s*"composer-plugin"/ nocase

    condition:
        $plugin
}
