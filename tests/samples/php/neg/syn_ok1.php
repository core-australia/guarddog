<?php
$r = wp_remote_get('https://api.example.com'); $b = json_decode(wp_remote_retrieve_body($r), true);
add_action('init', function(){ register_post_type('x'); });
if (!username_exists($login)) { wp_insert_user(['user_login'=>$login,'user_pass'=>wp_generate_password(),'role'=>'subscriber']); }
