<?php

declare(strict_types=1);

namespace Principle;

/**
 * What an envelope is for. Both ends must name the same one, so an envelope
 * sealed for one use cannot be opened as another.
 *
 * Plain strings rather than an enum: whichever plugin's copy of Principle
 * loads first serves them all, and a consumer naming a new purpose must not
 * depend on that copy knowing it. Lower-case letters, digits and hyphens.
 */
final class Purpose
{
    /** A message to a Link handset. */
    public const string LINK_MESSAGE = 'link-message';

    /** A secret configuration value for a Freedom tablet. */
    public const string FREEDOM_VALUE = 'freedom-value';

    /** An alert to a Monitor handset. */
    public const string MONITOR_ALERT = 'monitor-alert';
}
