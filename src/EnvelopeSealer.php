<?php

declare(strict_types=1);

namespace Principle;

use JsonException;
use SensitiveParameter;
use SodiumException;

/**
 * Seals a payload to one device, so that only that device can read it.
 */
final class EnvelopeSealer
{
    /**
     * Whether this server can seal at all.
     *
     * ext-sodium has X-Wing from PHP 8.6, but only when it was built against
     * libsodium 1.0.22 or later, which Composer cannot check.
     */
    public static function isAvailable(): bool
    {
        return function_exists('sodium_crypto_kem_enc');
    }

    /**
     * Seals a payload.
     *
     * @param array<array-key, mixed> $payload What to seal, encoded as JSON.
     * @param string $purpose What it is for; see Purpose.
     * @return array{v: int, c: string, p: string} The envelope to send.
     * @throws SealingException When this server cannot seal, the key is not a
     *                          valid one, or the payload cannot be sent.
     */
    public function seal(#[SensitiveParameter] array $payload, XWingPublicKey $key, string $purpose): array
    {
        $compressed = $this->compress($payload);
        [$ciphertext, $sharedSecret] = $this->encapsulate($key);
        $nonce = random_bytes(EnvelopeFormat::NONCE_BYTES);
        $tag = '';

        $sealed = openssl_encrypt(
            $compressed,
            EnvelopeFormat::CIPHER,
            EnvelopeFormat::key($sharedSecret, $purpose),
            OPENSSL_RAW_DATA,
            $nonce,
            $tag,
            EnvelopeFormat::associatedData($purpose, $ciphertext),
            EnvelopeFormat::TAG_BYTES,
        );

        if ($sealed === false) {
            throw new SealingException('The payload could not be encrypted.');
        }

        return [
            'v' => EnvelopeFormat::VERSION,
            'c' => base64_encode($ciphertext),
            'p' => base64_encode($nonce . $tag . $sealed),
        ];
    }

    /**
     * @param array<array-key, mixed> $payload
     */
    private function compress(#[SensitiveParameter] array $payload): string
    {
        try {
            $json = json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        } catch (JsonException $e) {
            throw new SealingException('The payload cannot be encoded as JSON: ' . $e->getMessage(), 0, $e);
        }

        if (strlen($json) > EnvelopeLimits::MAX_PAYLOAD_BYTES) {
            throw new SealingException(sprintf(
                'A payload may be at most %d bytes; this is %d.',
                EnvelopeLimits::MAX_PAYLOAD_BYTES,
                strlen($json),
            ));
        }

        $compressed = gzencode($json, 9);

        if ($compressed === false) {
            throw new SealingException('The payload could not be compressed.');
        }

        return $compressed;
    }

    /**
     * @return array{string, string} The ciphertext, then the shared secret.
     */
    private function encapsulate(XWingPublicKey $key): array
    {
        if (!self::isAvailable()) {
            throw new SealingException('This server\'s PHP has no X-Wing: ext-sodium needs libsodium 1.0.22 or later.');
        }

        try {
            /** @var array{string, string} $encapsulated */
            $encapsulated = sodium_crypto_kem_enc($key->bytes);
        } catch (SodiumException $e) {
            throw new SealingException('That is not a valid X-Wing public key.', 0, $e);
        }

        return $encapsulated;
    }
}
