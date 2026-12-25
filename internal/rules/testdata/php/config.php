<?php
// ruleid: wdr-php-xxe
$dom->loadXML($xml, LIBXML_NOENT | LIBXML_DTDLOAD);
// ok: wdr-php-xxe
$dom->loadXML($xml, LIBXML_NONET);

// ruleid: wdr-php-weak-password-hash
$h = md5($password);
// ruleid: wdr-php-weak-password-hash
$h = hash('sha256', $user->password);
// ok: wdr-php-weak-password-hash
$h = password_hash($password, PASSWORD_DEFAULT);
// ok: wdr-php-weak-password-hash
$etag = md5($content);

// ruleid: wdr-php-weak-hash
hash_hmac('sha1', $data, $key);
// ok: wdr-php-weak-hash
hash_hmac('sha256', $data, $key);

// ruleid: wdr-php-weak-cipher
openssl_encrypt($data, 'aes-256-ecb', $key);
// ruleid: wdr-php-weak-cipher
openssl_encrypt($data, 'des-ede3-cbc', $key, 0, $iv);
// ok: wdr-php-weak-cipher
openssl_encrypt($data, 'aes-256-gcm', $key, 0, $iv, $tag);

// ruleid: wdr-php-insecure-random-secret
$reset_token = md5(uniqid(mt_rand(), true));
// ok: wdr-php-insecure-random-secret
$api_token = bin2hex(random_bytes(32));
// ok: wdr-php-insecure-random-secret
$delay = rand(1, 10);

// ruleid: wdr-php-tls-verification-disabled
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
// ok: wdr-php-tls-verification-disabled
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);

// ruleid: wdr-php-insecure-cookie
ini_set('session.cookie_httponly', '0');
// ruleid: wdr-php-insecure-cookie
setcookie('session_token', $id, time() + 3600);
// ok: wdr-php-insecure-cookie
ini_set('session.cookie_httponly', '1');
// ok: wdr-php-insecure-cookie
setcookie('session_token', $id, ['httponly' => true, 'secure' => true]);
// ok: wdr-php-insecure-cookie
setcookie('theme', 'dark', time() + 3600);

// ruleid: wdr-php-cors-reflected-origin
header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);
if (in_array($_SERVER['HTTP_ORIGIN'], $trusted, true)) {
    // ok: wdr-php-cors-reflected-origin
    header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);
}

// ruleid: wdr-php-display-errors
ini_set('display_errors', '1');
// ok: wdr-php-display-errors
ini_set('display_errors', '0');
