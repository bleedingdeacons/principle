<?php

declare(strict_types=1);

namespace Principle\Storage;

use InvalidArgumentException;

/**
 * A key only this WordPress site has, from its auth salt.
 *
 * The database alone does not give it away. Changing the salt makes everything
 * encrypted with it unreadable, which is what changing one is for.
 */
final class SiteKey
{
    /**
     * The 32-byte key for one use. Another label gives another key, so a value
     * stored for one use cannot be read as another's.
     *
     * Values already stored were encrypted with exactly this key, so neither
     * it nor a label in use can ever change.
     */
    public static function derive(string $label): string
    {
        if ($label === '') {
            throw new InvalidArgumentException('A site key needs a label.');
        }

        return hash('sha256', \wp_salt('auth') . '|' . $label, true);
    }
}
