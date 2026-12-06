// Copyright (c) The Bleeding Deacons. Licensed under the MIT license.

using TheBleedingDeacons.Principle.Keys;

namespace TheBleedingDeacons.Principle.Maui;

/// <summary>
/// Keeps this device's keys in its secure storage: the keychain on iOS, and
/// MAUI's SecureStorage everywhere else.
/// </summary>
/// <param name="options">What to keep, and where.</param>
public sealed class SecureDeviceKeyStore(SecureDeviceKeyStoreOptions options)
	: DeviceKeyStore(Vault(), options.Name, options.Signing, Mirror(options))
{
#if IOS
	private static KeychainVault Vault() => new();

	private static SharedKemSeed? Mirror(SecureDeviceKeyStoreOptions options) =>
		options.SharedKeychainGroup is { Length: > 0 } group ? new SharedKemSeed(options.Name, group) : null;
#else
	private static SecureStorageVault Vault() => new(Microsoft.Maui.Storage.SecureStorage.Default);

	private static IKemSeedMirror? Mirror(SecureDeviceKeyStoreOptions options)
	{
		_ = options;

		return null;
	}
#endif
}
