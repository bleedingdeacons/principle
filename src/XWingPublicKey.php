<?php

declare(strict_types=1);

namespace Principle;

/**
 * A device's public key: what something is sealed to.
 */
final readonly class XWingPublicKey
{
    /** ML-KEM-768's public key, then X25519's. */
    public const int BYTES = 1216;

    private function __construct(public string $bytes)
    {
    }

    /**
     * Reads a key as it travels: base64 of exactly 1,216 bytes.
     *
     * Null for anything else, a retired RSA key included. A key of the right
     * length can still be an invalid one, which only shows when something is
     * sealed to it.
     */
    public static function tryParse(string $base64): ?self
    {
        $bytes = base64_decode($base64, true);

        // Re-encoded, so that one key has one spelling.
        if ($bytes === false || strlen($bytes) !== self::BYTES || base64_encode($bytes) !== $base64) {
            return null;
        }

        return new self($bytes);
    }

    /** The key as it travels. */
    public function toBase64(): string
    {
        return base64_encode($this->bytes);
    }
}
