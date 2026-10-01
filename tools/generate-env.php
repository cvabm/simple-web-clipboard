<?php
declare(strict_types=1);

$password = rtrim((string) stream_get_contents(STDIN), "\r\n");
if (strlen($password) < 8) {
    fwrite(STDERR, "Password must contain at least 8 characters.\n");
    exit(1);
}

$salt = random_bytes(16);
$digest = hash_pbkdf2('sha256', $password, $salt, 200000, 64, false);

echo "APP_PREFIX=\n";
echo "WEBCLIP_BIND=0.0.0.0\n";
echo "WEBCLIP_PORT=8080\n";
echo 'CLIPBOARD_PASSWORD_SALT=' . bin2hex($salt) . "\n";
echo 'CLIPBOARD_PASSWORD_DIGEST=' . $digest . "\n";
echo 'CLIPBOARD_SESSION_SECRET=' . bin2hex(random_bytes(32)) . "\n";
echo 'CLIPBOARD_CONFIG_VERSION=' . bin2hex(random_bytes(16)) . "\n";
