// Copyright (c) The Bleeding Deacons. Licensed under the MIT license.

namespace TheBleedingDeacons.Principle.Keys;

/// <summary>
/// Somewhere that keeps short secrets: a phone's secure storage.
/// </summary>
public interface ISecretVault
{
	/// <summary>Reads a secret.</summary>
	/// <param name="name">Its name.</param>
	/// <returns>The secret, or null when there is definitely none.</returns>
	/// <exception cref="SecretUnavailableException">There may be one, but it cannot be read.</exception>
	Task<string?> GetAsync(string name);

	/// <summary>Stores a secret, replacing any of that name.</summary>
	/// <param name="name">Its name.</param>
	/// <param name="value">The secret.</param>
	/// <returns>When it is stored.</returns>
	Task SetAsync(string name, string value);

	/// <summary>Removes a secret, if there is one.</summary>
	/// <param name="name">Its name.</param>
	/// <returns>When it is gone.</returns>
	Task RemoveAsync(string name);
}
