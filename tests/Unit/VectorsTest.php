<?php

declare(strict_types=1);

use Principle\Testing\TestDevice;
use Principle\Tests\Support\Vectors;

covers(TestDevice::class, \Principle\EnvelopeFormat::class);

// What PHP and C# must agree on. The C# tests read the same files.

it("matches the X-Wing draft's vectors", function (array $vector) {
    $keyPair = sodium_crypto_kem_seed_keypair(hex2bin($vector['seed']));
    $sharedSecret = sodium_crypto_kem_dec(hex2bin($vector['ciphertext']), sodium_crypto_kem_secretkey($keyPair));

    expect(bin2hex(sodium_crypto_kem_publickey($keyPair)))->toBe($vector['publicKey'])
        ->and(bin2hex($sharedSecret))->toBe($vector['sharedSecret']);
})->with(fn () => array_map(fn (array $vector) => [$vector], Vectors::read('xwing-draft-11.json')['vectors']));

it('opens what C# sealed', function (array $vector) {
    $vectors = Vectors::read('envelope-v1.json');
    $device = TestDevice::fromSeed(hex2bin($vectors['seed']));

    expect($device->publicKey()->toBase64())->toBe($vectors['publicKey'])
        ->and($device->open($vector['envelope'], $vector['purpose']))->toBe($vector['plaintext']);
})->with(fn () => array_map(fn (array $vector) => [$vector], Vectors::read('envelope-v1.json')['opens']));

it('refuses what must not open', function (array $vector) {
    $device = TestDevice::fromSeed(hex2bin(Vectors::read('envelope-v1.json')['seed']));

    expect($device->open($vector['envelope'], $vector['purpose']))->toBeNull($vector['reason']);
})->with(fn () => array_column(
    array_map(fn (array $vector) => [$vector['reason'], [$vector]], Vectors::read('envelope-v1.json')['refused']),
    1,
    0,
));

it('opens what PHP sealed', function (array $vector) {
    $device = TestDevice::fromSeed(hex2bin(Vectors::read('envelope-v1-php.json')['seed']));

    expect($device->open($vector['envelope'], $vector['purpose']))->toBe($vector['plaintext']);
})->with(fn () => array_map(fn (array $vector) => [$vector], Vectors::read('envelope-v1-php.json')['opens']));

it('refuses half an envelope', function () {
    expect(TestDevice::generate()->open(['v' => 1], 'link-message'))->toBeNull();
});
