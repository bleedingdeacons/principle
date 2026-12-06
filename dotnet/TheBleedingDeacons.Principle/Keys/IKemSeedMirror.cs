// Copyright (c) The Bleeding Deacons. Licensed under the MIT license.

namespace TheBleedingDeacons.Principle.Keys;

/// <summary>
/// A second place the X-Wing private key is kept, for a process that cannot
/// reach the first: Monitor's iOS notification extension.
/// </summary>
public interface IKemSeedMirror
{
	/// <summary>Stores the key, replacing any already there.</summary>
	/// <param name="kemSeed">The 32-byte private key.</param>
	void Write(ReadOnlySpan<byte> kemSeed);

	/// <summary>Removes the key.</summary>
	void Clear();
}
