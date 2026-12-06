// Copyright (c) The Bleeding Deacons. Licensed under the MIT license.

using System.Text;
using Security;
using TheBleedingDeacons.Principle.Keys;

namespace TheBleedingDeacons.Principle.Maui;

/// <summary>
/// The app's own keychain.
/// </summary>
internal sealed class KeychainVault : ISecretVault
{
	/// <inheritdoc/>
	public Task<string?> GetAsync(string name) => new KeychainItem(name).Read(out var value) switch
	{
		SecStatusCode.Success => Task.FromResult<string?>(Encoding.UTF8.GetString(value ?? [])),
		SecStatusCode.ItemNotFound => Task.FromResult<string?>(null),
		var status => throw new SecretUnavailableException($"The keychain cannot be read: {status}."),
	};

	/// <inheritdoc/>
	public Task SetAsync(string name, string value)
	{
		var status = new KeychainItem(name).Write(Encoding.UTF8.GetBytes(value));

		return status == SecStatusCode.Success
			? Task.CompletedTask
			: throw new SecretUnavailableException($"The keychain cannot be written: {status}.");
	}

	/// <inheritdoc/>
	public Task RemoveAsync(string name)
	{
		var status = new KeychainItem(name).Remove();

		return status is SecStatusCode.Success or SecStatusCode.ItemNotFound
			? Task.CompletedTask
			: throw new SecretUnavailableException($"The keychain cannot be cleared: {status}.");
	}
}
