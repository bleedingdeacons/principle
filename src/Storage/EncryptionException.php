<?php

declare(strict_types=1);

namespace Principle\Storage;

use RuntimeException;

/**
 * Something could not be encrypted, so there is nothing to store.
 */
final class EncryptionException extends RuntimeException
{
}
