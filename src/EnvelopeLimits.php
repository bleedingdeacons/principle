<?php

declare(strict_types=1);

namespace Principle;

/**
 * The sizes both ends agree on.
 */
final class EnvelopeLimits
{
    /** The most a payload may be as JSON. A seal refuses more, and so does an open. */
    public const int MAX_PAYLOAD_BYTES = 512 * 1024;

    /** The most characters of `c` and `p` together that a push carries. */
    public const int MAX_PUSH_LENGTH = 3900;

    /**
     * Whether an envelope fits in a push, or has to be fetched instead.
     *
     * @param array{v: int, c: string, p: string} $envelope
     */
    public static function fitsPush(array $envelope): bool
    {
        return strlen($envelope['c']) + strlen($envelope['p']) <= self::MAX_PUSH_LENGTH;
    }
}
