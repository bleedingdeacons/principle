<?php

declare(strict_types=1);

use Principle\Testing\TestDevice;
use Principle\XWingPublicKey;

covers(XWingPublicKey::class);

it('survives travelling', function () {
    $key = TestDevice::generate()->publicKey();

    expect(XWingPublicKey::tryParse($key->toBase64())?->bytes)->toBe($key->bytes)
        ->and(strlen($key->bytes))->toBe(XWingPublicKey::BYTES)
        ->and(strlen($key->toBase64()))->toBe(1624);
});

it('is nothing else', function (string $base64) {
    expect(XWingPublicKey::tryParse($base64))->toBeNull();
})->with([
    'nothing' => '',
    'an RSA key' => "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END PUBLIC KEY-----\n",
    'one byte short' => fn () => base64_encode(str_repeat('k', 1215)),
    'one byte long' => fn () => base64_encode(str_repeat('k', 1217)),
    'padded with a space' => fn () => base64_encode(str_repeat('k', 1216)) . ' ',
    'missing its padding' => fn () => rtrim(base64_encode(str_repeat('k', 1216)), '='),
    'URL-safe base64' => fn () => strtr(base64_encode(str_repeat("\xff", 1216)), '+/', '-_'),
]);
