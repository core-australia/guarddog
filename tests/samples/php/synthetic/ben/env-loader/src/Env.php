<?php
namespace Acme\Config;
class Env {
    public static function load(string $dir): void {
        foreach (file($dir . '/.env', FILE_IGNORE_NEW_LINES) as $line) {
            if (strpos($line, '=') !== false) { [$k, $v] = explode('=', $line, 2); putenv(trim($k) . '=' . trim($v)); }
        }
    }
}
