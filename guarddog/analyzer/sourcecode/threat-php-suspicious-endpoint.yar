rule threat_php_suspicious_endpoint
{
    meta:
        author = "CIB PHP spike"
        description = "Indicator: hardcoded endpoint typical of staging or exfiltration (bare IP, paste site, tunnel, bot API, free TLD)"
        identifies = "threat.network.php-suspicious-endpoint"
        severity = "medium"
        mitre_tactics = "command-and-control"
        specificity = "medium"
        sophistication = "low"
        path_include = "*.php,*.phtml,*.inc"
        path_exclude = "*/tests/*,*/test/*,*/Tests/*,*/Test/*,tests/*,test/*"
    strings:
        $ip = /https?:\/\/[1-9][0-9]{0,2}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}[:\/'"?]/ nocase
        $paste = /https?:\/\/[a-z0-9.-]*(pastebin\.com|paste\.ee|hastebin\.com|ghostbin|transfer\.sh|0bin|rentry\.co|pastie)[^a-z]/ nocase
        $tunnel = /https?:\/\/[a-z0-9.-]*(ngrok|trycloudflare\.com|duckdns\.org|serveo\.net|localtunnel|loca\.lt|webhook\.site|requestbin|interact\.sh)|[a-z0-9]{8,}\.oast\.(pro|live|site|online|fun|me)/ nocase
        $bot = /api\.telegram\.org\/bot|discord(app)?\.com\/api\/webhooks/ nocase
        $tld = /https?:\/\/[a-z0-9.-]+\.(tk|ml|ga|cf|gq)[\/:'"]/ nocase
        $priv = /https?:\/\/(127\.|10\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)/ nocase
    condition:
        ($ip and not $priv) or any of ($paste, $tunnel, $bot, $tld)
}
