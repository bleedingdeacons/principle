// Copyright (c) The Bleeding Deacons. Licensed under the MIT license.

namespace TheBleedingDeacons.Principle.Keys;

/// <summary>
/// Where a device keeps its keys.
/// </summary>
public interface IDeviceKeyStore
{
	/// <summary>The keys this device holds.</summary>
	/// <param name="cancellationToken">Cancels waiting for the store.</param>
	/// <returns>Null when there are none, or they cannot be read at the moment.</returns>
	Task<DeviceKeys?> LoadAsync(CancellationToken cancellationToken = default);

	/// <summary>The keys this device holds, made now if it has none.</summary>
	/// <param name="cancellationToken">Cancels waiting for the store.</param>
	/// <returns>The keys.</returns>
	/// <exception cref="SecretUnavailableException">
	/// There are keys but they cannot be read. They are not replaced, because a
	/// phone that has just restarted reads its keychain again once it is unlocked.
	/// </exception>
	Task<DeviceKeys> LoadOrCreateAsync(CancellationToken cancellationToken = default);

	/// <summary>Replaces the keys. Anything sealed to the old ones can no longer be opened.</summary>
	/// <param name="cancellationToken">Cancels waiting for the store.</param>
	/// <returns>The new keys.</returns>
	Task<DeviceKeys> RegenerateAsync(CancellationToken cancellationToken = default);

	/// <summary>Replaces the keys with ones from a backup.</summary>
	/// <param name="keys">The keys to hold.</param>
	/// <param name="cancellationToken">Cancels waiting for the store.</param>
	/// <returns>When they are stored.</returns>
	Task ReplaceAsync(DeviceKeys keys, CancellationToken cancellationToken = default);

	/// <summary>Forgets the keys.</summary>
	/// <param name="cancellationToken">Cancels waiting for the store.</param>
	/// <returns>When they are gone.</returns>
	Task ClearAsync(CancellationToken cancellationToken = default);
}
