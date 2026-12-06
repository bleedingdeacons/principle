<?php

declare(strict_types=1);

namespace Principle\Testing;

use Principle\EnvelopeFormat;
use Principle\EnvelopeLimits;
use Principle\XWingPublicKey;
use RuntimeException;
use SodiumException;

/**
 * A stand-in for a handset, for tests: it has a key and opens what is sealed
 * to it. Nothing but a test should have one, because no server holds a
 * device's private key.
 *
 * Here rather than in tests/ so that the plugins' own tests can use it.
 */
final readonly class TestDevice
{
    private function __construct(private string $keyPair)
    {
    }

    public static function generate(): self
    {
        return new self(sodium_crypto_kem_keypair());
    }

    /** The device with this 32-byte private key. */
    public static function fromSeed(string $seed): self
    {
        return new self(sodium_crypto_kem_seed_keypair($seed));
    }

    public function publicKey(): XWingPublicKey
    {
        return XWingPublicKey::tryParse(base64_encode(sodium_crypto_kem_publickey($this->keyPair)))
            ?? throw new RuntimeException('libsodium made a key of the wrong length.');
    }

    /**
     * Opens an envelope.
     *
     * @param array<array-key, mixed> $envelope
     * @return string|null The JSON, or null when it cannot be opened.
     */
    public function open(array $envelope, string $purpose): ?string
    {
        ['v' => $version, 'c' => $c, 'p' => $p] = $envelope + ['v' => null, 'c' => null, 'p' => null];

        if ($version !== EnvelopeFormat::VERSION || !is_string($c) || !is_string($p)) {
            return null;
        }

        $ciphertext = base64_decode($c, true);
        $packed = base64_decode($p, true);

        if ($ciphertext === false || $packed === false) {
            return null;
        }

        try {
            $sharedSecret = sodium_crypto_kem_dec($ciphertext, sodium_crypto_kem_secretkey($this->keyPair));
        } catch (SodiumException) {
            return null;
        }

        $compressed = openssl_decrypt(
            substr($packed, EnvelopeFormat::NONCE_BYTES + EnvelopeFormat::TAG_BYTES),
            EnvelopeFormat::CIPHER,
            EnvelopeFormat::key($sharedSecret, $purpose),
            OPENSSL_RAW_DATA,
            substr($packed, 0, EnvelopeFormat::NONCE_BYTES),
            substr($packed, EnvelopeFormat::NONCE_BYTES, EnvelopeFormat::TAG_BYTES),
            EnvelopeFormat::associatedData($purpose, $ciphertext),
        );

        if ($compressed === false) {
            return null;
        }

        $json = @gzdecode($compressed, EnvelopeLimits::MAX_PAYLOAD_BYTES);

        // gzdecode() may go some way past the length it is given.
        if ($json === false || strlen($json) > EnvelopeLimits::MAX_PAYLOAD_BYTES) {
            return null;
        }

        return preg_match('//u', $json) === 1 ? $json : null;
    }
}
