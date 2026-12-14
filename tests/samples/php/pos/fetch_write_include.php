<?php
$code = file_get_contents($url);
file_put_contents($tmp, $code);
include $tmp;
