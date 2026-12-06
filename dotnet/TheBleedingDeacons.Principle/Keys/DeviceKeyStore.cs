// Copyright (c) The Bleeding Deacons. Licensed under the MIT license.

namespace TheBleedingDeacons.Principle.Keys;

/// <summary>
/// Keeps a device's keys in an <see cref="ISecretVault"/>.
/// </summary>
/// <param name="vault">Where they are kept.</param>
/// <param name="name">The name they are kept under.</param>
/// <param name="signing">Whether this device signs as well: true for Link.</param>
/// <param name="mirror">A second place for the X-Wing private key, if one is needed.</param>
public class DeviceKeyStore(ISecretVault vault, string name, bool signing = false, IKemSeedMirror? mirror = null) : IDeviceKeyStore
{
	// Never disposed: the store lives as long as the app does, and a
	// SemaphoreSlim whose wait handle is never asked for holds nothing.
	private readonly SemaphoreSlim _gate = new(1, 1);
	private DeviceKeys? _held;

	/// <inheritdoc/>
	public Task<DeviceKeys?> LoadAsync(CancellationToken cancellationToken = default) =>
		LockedAsync(
			async () =>
			{
				try
				{
					return await ReadAsync().ConfigureAwait(false);
				}
				catch (SecretUnavailableException)
				{
					return null;
				}
			},
			cancellationToken);

	/// <inheritdoc/>
	public Task<DeviceKeys> LoadOrCreateAsync(CancellationToken cancellationToken = default) =>
		LockedAsync(
			async () => await ReadAsync().ConfigureAwait(false) ?? await WriteAsync(DeviceKeys.Generate(signing)).ConfigureAwait(false),
			cancellationToken);

	/// <inheritdoc/>
	public Task<DeviceKeys> RegenerateAsync(CancellationToken cancellationToken = default) =>
		LockedAsync(() => WriteAsync(DeviceKeys.Generate(signing)), cancellationToken);

	/// <inheritdoc/>
	public Task ReplaceAsync(DeviceKeys keys, CancellationToken cancellationToken = default)
	{
		ArgumentNullException.ThrowIfNull(keys);
		if (signing && !keys.CanSign)
		{
			throw new ArgumentException("This device needs a signing key.", nameof(keys));
		}

		return LockedAsync(() => WriteAsync(keys), cancellationToken);
	}

	/// <inheritdoc/>
	public Task ClearAsync(CancellationToken cancellationToken = default) =>
		LockedAsync(
			async () =>
			{
				_held = null;
				mirror?.Clear();
				await vault.RemoveAsync(name).ConfigureAwait(false);

				return true;
			},
			cancellationToken);

	/// <summary>
	/// What is stored, if it is usable. Anything else under the name, such as a
	/// retired key, counts as nothing.
	/// </summary>
	private async Task<DeviceKeys?> ReadAsync()
	{
		if (_held is not null)
		{
			return _held;
		}

		var keys = DeviceKeys.Import(await vault.GetAsync(name).ConfigureAwait(false));
		if (keys is null || (signing && !keys.CanSign))
		{
			return null;
		}

		// Every start, in case the mirror was lost or never written.
		mirror?.Write(keys.KemSeed);

		return _held = keys;
	}

	private async Task<DeviceKeys> WriteAsync(DeviceKeys keys)
	{
		await vault.SetAsync(name, keys.Export()).ConfigureAwait(false);
		mirror?.Write(keys.KemSeed);

		return _held = keys;
	}

	private async Task<T> LockedAsync<T>(Func<Task<T>> action, CancellationToken cancellationToken)
	{
		await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
		try
		{
			return await action().ConfigureAwait(false);
		}
		finally
		{
			_gate.Release();
		}
	}
}
