<?php

declare(strict_types=1);

if (!function_exists('wp_salt')) {
    /** WordPress's, answering with a salt a test can change. */
    function wp_salt(string $scheme = 'auth'): string
    {
        return ($GLOBALS['principle_test_salt'] ?? 'stored-format-test-salt') . ($scheme === 'auth' ? '' : '-' . $scheme);
    }
}
