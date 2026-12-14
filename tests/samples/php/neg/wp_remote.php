<?php
$r = wp_remote_get('https://api.example.com/v1');
$body = wp_remote_retrieve_body($r);
$data = json_decode($body, true);
file_put_contents($log, 'ok');
