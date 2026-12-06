// Copyright (c) The Bleeding Deacons. Licensed under the MIT license.

namespace TheBleedingDeacons.Principle;

/// <summary>
/// The sizes both ends agree on.
/// </summary>
public static class EnvelopeLimits
{
	/// <summary>The most a payload may be once decompressed. A seal refuses more, and so does an open.</summary>
	public const int MaxPayloadBytes = 512 * 1024;

	/// <summary>The most characters of <c>c</c> and <c>p</c> together that a push carries.</summary>
	public const int MaxPushLength = 3900;

	/// <summary>Whether an envelope fits in a push, or has to be fetched instead.</summary>
	/// <param name="envelope">The envelope.</param>
	/// <returns>True when it fits.</returns>
	public static bool FitsPush(Envelope envelope) => envelope.C.Length + envelope.P.Length <= MaxPushLength;
}
