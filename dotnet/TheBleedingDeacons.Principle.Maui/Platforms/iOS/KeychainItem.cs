// Copyright (c) The Bleeding Deacons. Licensed under the MIT license.

using Foundation;
using Security;

namespace TheBleedingDeacons.Principle.Maui;

/// <summary>
/// One password in the keychain.
/// </summary>
/// <remarks>
/// <para>Not MAUI's SecureStorage, which answers null both when there is
/// nothing stored and when the phone has not been unlocked since it started.
/// The first means new keys are needed; acting on the second would throw good
/// ones away.</para>
/// <para>Readable after the first unlock, so that a push can be opened on a
/// locked phone, and only on this device, so that the key does not travel in a
/// backup to another one.</para>
/// </remarks>
/// <param name="account">The item's name.</param>
/// <param name="accessGroup">The group it is shared with, or null for the app alone.</param>
internal sealed class KeychainItem(string account, string? accessGroup = null)
{
	private const string Service = "org.thebleedingdeacons.principle";

	/// <summary>Reads the item.</summary>
	/// <param name="value">Its contents, when it was read.</param>
	/// <returns>What the keychain said.</returns>
	public SecStatusCode Read(out byte[]? value)
	{
		using var query = Query();
		using var data = SecKeyChain.QueryAsData(query, wantPersistentReference: false, out var status);
		value = status == SecStatusCode.Success ? data?.ToArray() : null;

		return status;
	}

	/// <summary>Writes the item, replacing any that is there.</summary>
	/// <param name="value">Its contents.</param>
	/// <returns>What the keychain said.</returns>
	public SecStatusCode Write(byte[] value)
	{
		using var data = NSData.FromArray(value);

		// Updated rather than deleted and added, so that a write that fails
		// leaves what was there before.
		using (var query = Query())
		using (var change = new SecRecord { ValueData = data, Accessible = SecAccessible.AfterFirstUnlockThisDeviceOnly })
		{
			var status = SecKeyChain.Update(query, change);
			if (status != SecStatusCode.ItemNotFound)
			{
				return status;
			}
		}

		using var record = Query();
		record.ValueData = data;
		record.Accessible = SecAccessible.AfterFirstUnlockThisDeviceOnly;

		return SecKeyChain.Add(record);
	}

	/// <summary>Removes the item, if it is there.</summary>
	/// <returns>What the keychain said.</returns>
	public SecStatusCode Remove()
	{
		using var query = Query();

		return SecKeyChain.Remove(query);
	}

	private SecRecord Query()
	{
		var record = new SecRecord(SecKind.GenericPassword) { Service = Service, Account = account };
		if (accessGroup is not null)
		{
			record.AccessGroup = accessGroup;
		}

		return record;
	}
}
