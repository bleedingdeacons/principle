<?php

declare(strict_types=1);

namespace Principle\Storage;

use Closure;
use LogicException;
use SensitiveParameter;

/**
 * Encrypts what a site stores for itself and reads back: a client secret, an
 * access token, a password.
 *
 * Not for anything sent to a device. The site holds this key, so it can read
 * everything encrypted here; {@see \Principle\EnvelopeSealer} seals to a key
 * only the device has.
 *
 * What it returns is base64 of IV (12 bytes) ‖ tag (16 bytes) ‖ AES-256-GCM,
 * with nothing in front. A plugin that marks its stored values adds and removes
 * its own prefix.
 */
final class Cipher
{
    private const string CIPHER = 'aes-256-gcm';
    private const int KEY_BYTES = 32;
    private const int IV_BYTES = 12;
    private const int TAG_BYTES = 16;

    /**
     * @param Closure(): ?string $key Gives the 32-byte key, or null when this
     *                                site has none. Called each time it is
     *                                needed, because WordPress's salts are not
     *                                available while plugins are loading.
     */
    public function __construct(private readonly Closure $key)
    {
    }

    /** One that uses this site's key for a label; see {@see SiteKey::derive()}. */
    public static function forSite(string $label): self
    {
        return new self(static fn (): string => SiteKey::derive($label));
    }

    /**
     * @return string What to store. Never the same twice, nor empty.
     * @throws EncryptionException When it could not be encrypted. Keep what is
     *                             stored already; never store the plaintext.
     */
    public function encrypt(#[SensitiveParameter] string $plaintext): string
    {
        $key = $this->key() ?? throw new EncryptionException('This site has no key to encrypt with.');
        $iv = random_bytes(self::IV_BYTES);
        $tag = '';

        $ciphertext = openssl_encrypt(
            $plaintext,
            self::CIPHER,
            $key,
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            '',
            self::TAG_BYTES,
        );

        if ($ciphertext === false) {
            throw new EncryptionException('The value could not be encrypted.');
        }

        return base64_encode($iv . $tag . $ciphertext);
    }

    /**
     * @return string|null The plaintext, which may be empty. Null when it does
     *                     not open: another key, altered, or never encrypted.
     */
    public function decrypt(string $stored): ?string
    {
        $raw = base64_decode($stored, true);

        if ($raw === false || strlen($raw) < self::IV_BYTES + self::TAG_BYTES) {
            return null;
        }

        $key = $this->key();

        if ($key === null) {
            return null;
        }

        $plaintext = openssl_decrypt(
            substr($raw, self::IV_BYTES + self::TAG_BYTES),
            self::CIPHER,
            $key,
            OPENSSL_RAW_DATA,
            substr($raw, 0, self::IV_BYTES),
            substr($raw, self::IV_BYTES, self::TAG_BYTES),
        );

        // False is a tag that does not verify, so this is the check that
        // stands between an altered value and the caller.
        if ($plaintext === false) {
            return null;
        }

        return $plaintext;
    }

    private function key(): ?string
    {
        $key = ($this->key)();

        // OpenSSL pads a short key with zeros and cuts a long one, silently.
        if ($key !== null && strlen($key) !== self::KEY_BYTES) {
            throw new LogicException(sprintf('The key must be %d bytes; this is %d.', self::KEY_BYTES, strlen($key)));
        }

        return $key;
    }
}
