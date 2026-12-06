<?php

declare(strict_types=1);

use Principle\EnvelopeLimits;
use Principle\EnvelopeSealer;
use Principle\Purpose;
use Principle\SealingException;
use Principle\Testing\TestDevice;
use Principle\XWingPublicKey;

covers(EnvelopeSealer::class, EnvelopeLimits::class, \Principle\EnvelopeFormat::class, TestDevice::class);

it('seals what the device can open', function () {
    $device = TestDevice::generate();
    $payload = ['subject' => 'Tea', 'body' => 'Can anyone cover 6–9pm? £5 ☕', 'nested' => ['list' => [1, 2], 'url' => 'https://example.org/']];

    $envelope = (new EnvelopeSealer())->seal($payload, $device->publicKey(), Purpose::LINK_MESSAGE);

    expect(array_keys($envelope))->toBe(['v', 'c', 'p'])
        ->and($envelope['v'])->toBe(1)
        ->and(strlen(base64_decode($envelope['c'], true)))->toBe(1120)
        ->and(json_decode($device->open($envelope, Purpose::LINK_MESSAGE), true))->toBe($payload);
});

it('seals to that device and that purpose alone', function () {
    $device = TestDevice::generate();
    $envelope = (new EnvelopeSealer())->seal(['a' => 1], $device->publicKey(), Purpose::LINK_MESSAGE);

    expect($device->open($envelope, Purpose::FREEDOM_VALUE))->toBeNull()
        ->and(TestDevice::generate()->open($envelope, Purpose::LINK_MESSAGE))->toBeNull();
});

it('never seals the same thing the same way twice', function () {
    $key = TestDevice::generate()->publicKey();
    $sealer = new EnvelopeSealer();

    $first = $sealer->seal(['a' => 1], $key, Purpose::LINK_MESSAGE);
    $second = $sealer->seal(['a' => 1], $key, Purpose::LINK_MESSAGE);

    expect($first['c'])->not->toBe($second['c'])
        ->and($first['p'])->not->toBe($second['p']);
});

it('refuses a key that is the right length and still not valid', function () {
    $key = XWingPublicKey::tryParse(base64_encode(str_repeat("\xff", XWingPublicKey::BYTES)));

    (new EnvelopeSealer())->seal(['a' => 1], $key, Purpose::LINK_MESSAGE);
})->throws(SealingException::class, 'not a valid X-Wing public key');

it('refuses a payload that is not JSON', function () {
    (new EnvelopeSealer())->seal(['a' => "\xff"], TestDevice::generate()->publicKey(), Purpose::LINK_MESSAGE);
})->throws(SealingException::class, 'cannot be encoded as JSON');

it('seals a payload at the ceiling and refuses one over it', function () {
    $device = TestDevice::generate();
    $sealer = new EnvelopeSealer();
    $largest = ['a' => str_repeat('x', EnvelopeLimits::MAX_PAYLOAD_BYTES - strlen('{"a":""}'))];

    $envelope = $sealer->seal($largest, $device->publicKey(), Purpose::LINK_MESSAGE);
    expect($device->open($envelope, Purpose::LINK_MESSAGE))->toBe(json_encode($largest));

    $largest['a'] .= 'x';
    expect(fn () => $sealer->seal($largest, $device->publicKey(), Purpose::LINK_MESSAGE))
        ->toThrow(SealingException::class, 'at most 524288 bytes');
});

it('wants a plain name for a purpose', function (string $purpose) {
    (new EnvelopeSealer())->seal([], TestDevice::generate()->publicKey(), $purpose);
})->with(['', 'Link-Message', 'link message', 'link/message', "link-message\n", str_repeat('a', 65)])
    ->throws(InvalidArgumentException::class);

it('knows what fits in a push', function () {
    expect(EnvelopeLimits::fitsPush(['v' => 1, 'c' => str_repeat('c', 1496), 'p' => str_repeat('p', 2404)]))->toBeTrue()
        ->and(EnvelopeLimits::fitsPush(['v' => 1, 'c' => str_repeat('c', 1496), 'p' => str_repeat('p', 2405)]))->toBeFalse();
});

it('knows this PHP can seal', function () {
    expect(EnvelopeSealer::isAvailable())->toBeTrue();
});
