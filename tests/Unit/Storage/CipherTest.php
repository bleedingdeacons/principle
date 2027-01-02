<?php

declare(strict_types=1);

use Principle\Storage\Cipher;
use Principle\Storage\EncryptionException;
use Principle\Storage\SiteKey;

covers(Cipher::class, SiteKey::class, EncryptionException::class);

require_once __DIR__ . '/../../Support/wp-salt.php';

// Written by Freedom 0.6.2, before this class existed. Never to be regenerated.
const STORED_BY_FREEDOM = 'qKl5x4ttVNTO377HIibtziX3Im6PyoXhlTpaine4b30ssr+4PAY9xCuKU0w=';

afterEach(function () {
    unset($GLOBALS['principle_test_salt']);
});

it('opens what it encrypted', function (string $plaintext) {
    $cipher = Cipher::forSite('a-label');
    $stored = $cipher->encrypt($plaintext);

    expect($stored)->not->toBe('')
        ->and($cipher->decrypt($stored))->toBe($plaintext);
})->with([
    'a secret' => 'a-client-secret',
    'nothing, which is not the same as unreadable' => '',
    'any bytes' => "\x00\xff\n\u{1F512}",
    'something long' => fn () => str_repeat('0123456789', 20_000),
]);

it('opens what the plugins stored before it existed', function () {
    expect(Cipher::forSite('freedom-values')->decrypt(STORED_BY_FREEDOM))->toBe('mail.example.org');
});

it('stores an IV, a tag and the ciphertext, which the plugins can already open', function () {
    $raw = (string) base64_decode(Cipher::forSite('a-label')->encrypt('a-client-secret'), true);
    $key = hash('sha256', 'stored-format-test-salt|a-label', true);

    expect(strlen($raw))->toBe(12 + 16 + strlen('a-client-secret'))
        ->and(openssl_decrypt(substr($raw, 28), 'aes-256-gcm', $key, OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, 12, 16)))
        ->toBe('a-client-secret');
});

it('never stores the same thing twice', function () {
    $cipher = Cipher::forSite('a-label');

    expect($cipher->encrypt('same'))->not->toBe($cipher->encrypt('same'));
});

it('takes a key from anywhere', function () {
    $key = hash_hmac('sha256', 'tamar/password/v2', 'an-auth-key', true);
    $cipher = new Cipher(static fn (): string => $key);

    expect($cipher->decrypt($cipher->encrypt('a-password')))->toBe('a-password')
        ->and(Cipher::forSite('a-label')->decrypt($cipher->encrypt('a-password')))->toBeNull();
});

it('does not open under another label', function () {
    expect(Cipher::forSite('another')->decrypt(Cipher::forSite('a-label')->encrypt('secret')))->toBeNull();
});

it('does not open once the salt has changed', function () {
    $cipher = Cipher::forSite('a-label');
    $stored = $cipher->encrypt('secret');
    $GLOBALS['principle_test_salt'] = 'rotated';

    expect($cipher->decrypt($stored))->toBeNull();
});

it('asks for the key only when it is needed', function () {
    $asked = 0;
    $cipher = new Cipher(static function () use (&$asked): string {
        $asked++;

        return str_repeat('k', 32);
    });

    expect($asked)->toBe(0);
    $cipher->encrypt('secret');
    expect($asked)->toBe(1);
});

it('does not open anything that was altered', function (int $byte) {
    $cipher = Cipher::forSite('a-label');
    $raw = (string) base64_decode($cipher->encrypt('a-client-secret'), true);
    $raw[$byte] = $raw[$byte] ^ "\x01";

    expect($cipher->decrypt(base64_encode($raw)))->toBeNull();
})->with(['the IV' => 0, 'the tag' => 12, 'the ciphertext' => 28]);

it('does not open what was never encrypted', function (string $stored) {
    expect(Cipher::forSite('a-label')->decrypt($stored))->toBeNull();
})->with([
    'nothing' => '',
    'not base64' => 'not-base64!',
    'too short' => fn () => base64_encode(str_repeat('x', 27)),
    'rubbish' => fn () => base64_encode(str_repeat('x', 60)),
    'a marked value' => 'gcm:' . STORED_BY_FREEDOM,
]);

it('says so when the site has no key, and opens nothing', function () {
    $cipher = new Cipher(static fn (): ?string => null);

    expect($cipher->decrypt(STORED_BY_FREEDOM))->toBeNull()
        ->and(fn () => $cipher->encrypt('secret'))->toThrow(EncryptionException::class);
});

it('refuses a key of the wrong length, which OpenSSL would quietly pad or cut', function (int $length) {
    $cipher = new Cipher(static fn (): string => str_repeat('k', $length));

    expect(fn () => $cipher->encrypt('secret'))->toThrow(LogicException::class)
        ->and(fn () => $cipher->decrypt(STORED_BY_FREEDOM))->toThrow(LogicException::class);
})->with(['none' => 0, 'short' => 31, 'long' => 33]);

it('needs a label', function () {
    expect(fn () => SiteKey::derive(''))->toThrow(InvalidArgumentException::class);
});
