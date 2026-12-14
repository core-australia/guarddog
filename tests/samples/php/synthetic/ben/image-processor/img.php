<?php
function acme_convert($in, $out) {
    $cmd = 'convert ' . escapeshellarg($in) . ' -resize 800x600 ' . escapeshellarg($out);
    exec($cmd, $o, $rc);
    return $rc === 0;
}
