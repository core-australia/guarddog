<?php $o = shell_exec('git rev-parse HEAD'); exec(escapeshellcmd($cmd), $out);
$p = proc_open('ls', $d, $pipes);
