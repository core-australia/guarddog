<?php
namespace Acme\Http;
class Client {
    public function get(string $url): string {
        $ch = curl_init($url);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        $body = curl_exec($ch);
        curl_close($ch);
        file_put_contents($this->cacheDir . '/' . md5($url) . '.json', $body);
        return $body;
    }
}
