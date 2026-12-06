// Copyright (c) The Bleeding Deacons. Licensed under the MIT license.

using System.Text.Json.Serialization;

namespace TheBleedingDeacons.Principle;

/// <summary>
/// Something sealed to one device, as it travels.
/// </summary>
/// <param name="V">The format. Only <see cref="Version"/> exists.</param>
/// <param name="C">The X-Wing ciphertext, base64.</param>
/// <param name="P">The sealed payload, base64: nonce(12), tag(16), then AES-256-GCM over gzipped JSON.</param>
public sealed record Envelope(
	[property: JsonPropertyName("v")] int V,
	[property: JsonPropertyName("c")] string C,
	[property: JsonPropertyName("p")] string P)
{
	/// <summary>The format this library seals and opens.</summary>
	public const int Version = 1;
}
