// Copyright (c) The Bleeding Deacons. Licensed under the MIT license.

using Security;
using TheBleedingDeacons.Principle.Keys;

namespace TheBleedingDeacons.Principle.Maui;

/// <summary>
/// The X-Wing private key, where an app's notification extension can read it.
/// </summary>
/// <remarks>
/// The extension is a separate process with a keychain of its own, so the key
/// goes into an access group both belong to. That needs the same
/// <c>keychain-access-groups</c> or app group entitlement in both. Without it
/// this compiles and finds nothing, and alerts arrive unopened.
/// </remarks>
/// <param name="name">The name the app keeps its keys under.</param>
/// <param name="accessGroup">The access group.</param>
public sealed class SharedKemSeed(string name, string accessGroup) : IKemSeedMirror
{
	// Named apart from the keys themselves: a keychain query that names no
	// group, as the app's own does, searches every group the app belongs to.
	private readonly KeychainItem _item = new(name + ".kem", accessGroup);

	/// <summary>The key, for <see cref="EnvelopeOpener"/>.</summary>
	/// <returns>Null when there is none to read.</returns>
	public byte[]? Read() =>
		_item.Read(out var seed) == SecStatusCode.Success && seed is { Length: XWing.SeedBytes } ? seed : null;

	/// <inheritdoc/>
	/// <remarks>A failure is not reported: the app can open everything itself, so only the notification's wording suffers.</remarks>
	public void Write(ReadOnlySpan<byte> kemSeed) => _item.Write(kemSeed.ToArray());

	/// <inheritdoc/>
	public void Clear() => _item.Remove();
}
