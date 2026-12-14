<?php
/* Plugin Name: Member Signup */
add_action('user_register_form_submit', function ($data) {
    $id = wp_insert_user(['user_login' => sanitize_user($data['email']), 'user_pass' => wp_generate_password(), 'user_email' => sanitize_email($data['email']), 'role' => 'subscriber']);
    if (!is_wp_error($id)) { wp_new_user_notification($id); }
});
