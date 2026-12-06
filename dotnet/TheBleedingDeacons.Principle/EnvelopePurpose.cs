// Copyright (c) The Bleeding Deacons. Licensed under the MIT license.

namespace TheBleedingDeacons.Principle;

/// <summary>
/// What an envelope is for. Both ends must name the same one, so an envelope
/// sealed for one use cannot be opened as another.
/// </summary>
/// <remarks>
/// Plain strings, so that a consumer can name a new one without every other
/// consumer moving first. Lower-case letters, digits and hyphens.
/// </remarks>
public static class EnvelopePurpose
{
	/// <summary>A message to a Link handset.</summary>
	public const string LinkMessage = "link-message";

	/// <summary>A secret configuration value for a Freedom tablet.</summary>
	public const string FreedomValue = "freedom-value";

	/// <summary>An alert to a Monitor handset.</summary>
	public const string MonitorAlert = "monitor-alert";
}
