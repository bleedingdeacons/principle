<?php

declare(strict_types=1);

// Rewrites vectors/envelope-v1-php.json: envelopes sealed by PHP, for the C#
// tests to open. Only for a change to the format, which is a new version of it.
//
//     php tests/Support/write-php-vectors.php

use Principle\EnvelopeSealer;
use Principle\Purpose;
use Principle\Testing\TestDevice;
use Principle\Tests\Support\Vectors;

require_once dirname(__DIR__, 2) . '/vendor/autoload.php';

$seed = random_bytes(32);
$device = TestDevice::fromSeed($seed);
$payloads = [
    Purpose::LINK_MESSAGE => ['subject' => 'Tuesday/Wednesday', 'body' => "Can anyone cover 6–9pm? £5 for the tea ☕\n"],
    Purpose::FREEDOM_VALUE => ['key' => 'smtp.password', 'version' => 7, 'value' => 'not a real one'],
    Purpose::MONITOR_ALERT => ['title' => 'Error on the test site', 'lines' => array_fill(0, 200, 'the same line'), 'level' => 'critical'],
];
$opens = [];

foreach ($payloads as $purpose => $payload) {
    $envelope = (new EnvelopeSealer())->seal($payload, $device->publicKey(), $purpose);
    $opens[] = ['purpose' => $purpose, 'plaintext' => $device->open($envelope, $purpose), 'envelope' => $envelope];
}

file_put_contents(Vectors::path('envelope-v1-php.json'), json_encode([
    'source' => "Principle's own, sealed by PHP: made by tests/Support/write-php-vectors.php. The seed is hex; the rest is base64, as it travels.",
    'seed' => bin2hex($seed),
    'opens' => $opens,
], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR) . "\n");
