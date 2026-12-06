// Copyright (c) The Bleeding Deacons. Licensed under the MIT license.

using Microsoft.Maui.Storage;
using TheBleedingDeacons.Principle.Keys;

namespace TheBleedingDeacons.Principle.Maui;

/// <summary>
/// MAUI's SecureStorage, where there is no keychain to use directly.
/// </summary>
/// <param name="storage">The app's secure storage.</param>
internal sealed class SecureStorageVault(ISecureStorage storage) : ISecretVault
{
	/// <inheritdoc/>
	public async Task<string?> GetAsync(string name)
	{
		try
		{
			return await storage.GetAsync(name).ConfigureAwait(false);
		}
		catch (Exception e)
		{
			// What it throws depends on the platform. Whatever it was, it does
			// not mean there is nothing there.
			throw new SecretUnavailableException("This device's secure storage cannot be read.", e);
		}
	}

	/// <inheritdoc/>
	public Task SetAsync(string name, string value) => storage.SetAsync(name, value);

	/// <inheritdoc/>
	public Task RemoveAsync(string name)
	{
		storage.Remove(name);

		return Task.CompletedTask;
	}
}
