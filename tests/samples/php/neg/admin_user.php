<?php $id = wp_insert_user(['user_login'=>$login,'user_pass'=>wp_generate_password(),'role'=>$role]);
$u->set_role('editor');
