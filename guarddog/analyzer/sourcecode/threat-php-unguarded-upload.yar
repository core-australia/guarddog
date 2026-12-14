rule threat_php_unguarded_upload
{
    meta:
        author = "CIB PHP spike"
        description = "Indicator: a file upload is written to disk with no extension, type, nonce or capability check anywhere in the file"
        identifies = "threat.filesystem.php-unguarded-upload"
        severity = "medium"
        mitre_tactics = "persistence"
        specificity = "medium"
        sophistication = "low"
        path_include = "*.php,*.phtml,*.inc"
        path_exclude = "*/tests/*,*/test/*,*/Tests/*,*/Test/*,tests/*,test/*"
    strings:
        $up = /\b(copy|move_uploaded_file|rename|file_put_contents)\s*\(\s*(@\s*)?\$_FILES\b/ nocase
        $up2 = /\b(copy|move_uploaded_file)\s*\(\s*(@\s*)?\$[a-z_0-9]+\s*,[^;]{0,80}\$_(FILES|POST|GET|REQUEST)\b/ nocase
        $files = /\$_FILES\b/
        $dest = /\bmove_uploaded_file\s*\([^;]{0,100}\[\s*['"]name['"]\s*\]/ nocase
        $guard = /\b(wp_check_filetype|wp_handle_upload|getimagesize|finfo_file|mime_content_type|pathinfo|in_array|wp_verify_nonce|check_ajax_referer|check_admin_referer|current_user_can|sanitize_file_name|wp_unique_filename|is_uploaded_file)\s*\(/ nocase
    condition:
        ($up or $up2 or ($files and $dest)) and not $guard
}
