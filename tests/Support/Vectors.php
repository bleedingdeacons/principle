<?php

declare(strict_types=1);

namespace Principle\Tests\Support;

/**
 * The vectors in vectors/, which the C# tests read too.
 */
final class Vectors
{
    /**
     * @return array<string, mixed>
     */
    public static function read(string $name): array
    {
        return json_decode((string) file_get_contents(self::path($name)), true, 512, JSON_THROW_ON_ERROR);
    }

    public static function path(string $name): string
    {
        return dirname(__DIR__, 2) . '/vectors/' . $name;
    }
}
