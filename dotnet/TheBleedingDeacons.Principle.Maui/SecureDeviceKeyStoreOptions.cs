// Copyright (c) The Bleeding Deacons. Licensed under the MIT license.

namespace TheBleedingDeacons.Principle.Maui;

/// <summary>
/// How an app keeps its keys.
/// </summary>
public sealed class SecureDeviceKeyStoreOptions
{
	/// <summary>Gets the name the keys are stored under.</summary>
	public required string Name { get; init; }

	/// <summary>Gets a value indicating whether the device signs as well as opens: true for Link.</summary>
	public bool Signing { get; init; }

	/// <summary>
	/// Gets the keychain access group an iOS notification extension shares with
	/// the app, if there is one. Both must declare it in their entitlements.
	/// </summary>
	public string? SharedKeychainGroup { get; init; }
}
