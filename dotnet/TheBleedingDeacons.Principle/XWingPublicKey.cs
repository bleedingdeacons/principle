// Copyright (c) The Bleeding Deacons. Licensed under the MIT license.

using System.Diagnostics.CodeAnalysis;

namespace TheBleedingDeacons.Principle;

/// <summary>
/// A recipient's public key: what something is sealed to.
/// </summary>
public sealed class XWingPublicKey
{
	private readonly byte[] _bytes;

	private XWingPublicKey(byte[] bytes) => _bytes = bytes;

	/// <summary>Gets the key's 1,216 bytes.</summary>
	public ReadOnlySpan<byte> Bytes => _bytes;

	/// <summary>Reads a key as it travels: base64 of exactly 1,216 bytes.</summary>
	/// <param name="base64">The key, as a device registered it.</param>
	/// <param name="key">The key, when it is one.</param>
	/// <returns>False for anything else, a retired RSA key included.</returns>
	public static bool TryParse(string? base64, [NotNullWhen(true)] out XWingPublicKey? key)
	{
		key = null;
		if (string.IsNullOrEmpty(base64))
		{
			return false;
		}

		var bytes = new byte[XWing.PublicKeyBytes];
		if (!Convert.TryFromBase64String(base64, bytes, out var written) || written != XWing.PublicKeyBytes)
		{
			return false;
		}

		key = new XWingPublicKey(bytes);

		return true;
	}

	/// <summary>The key as it travels.</summary>
	/// <returns>The key in base64.</returns>
	public override string ToString() => Convert.ToBase64String(_bytes);
}
