<?php

declare(strict_types=1);

namespace Principle;

use InvalidArgumentException;

/**
 * The part of the format that sealing and opening share.
 *
 * @internal
 */
final class EnvelopeFormat
{
    public const int VERSION = 1;
    public const string CIPHER = 'aes-256-gcm';
    public const int NONCE_BYTES = 12;
    public const int TAG_BYTES = 16;

    private const int KEY_BYTES = 32;

    /** The AES key: HKDF-SHA256 of the shared secret, with an empty salt, for this purpose. */
    public static function key(#[\SensitiveParameter] string $sharedSecret, string $purpose): string
    {
        return hash_hkdf('sha256', $sharedSecret, self::KEY_BYTES, self::context($purpose));
    }

    /** What the tag also covers: the purpose, then the X-Wing ciphertext's bytes. */
    public static function associatedData(string $purpose, string $ciphertext): string
    {
        return self::context($purpose) . $ciphertext;
    }

    private static function context(string $purpose): string
    {
        if (preg_match('/\A[a-z0-9-]{1,64}\z/', $purpose) !== 1) {
            throw new InvalidArgumentException('A purpose is lower-case letters, digits and hyphens.');
        }

        return 'principle/envelope/v1/' . $purpose;
    }
}
