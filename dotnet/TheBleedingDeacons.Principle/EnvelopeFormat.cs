// Copyright (c) The Bleeding Deacons. Licensed under the MIT license.

using System.Security.Cryptography;
using System.Text;

namespace TheBleedingDeacons.Principle;

/// <summary>
/// The part of the format that sealing and opening share.
/// </summary>
internal static class EnvelopeFormat
{
	/// <summary>The length of the AES-GCM nonce.</summary>
	public const int NonceBytes = 12;

	/// <summary>The length of the AES-GCM tag.</summary>
	public const int TagBytes = 16;

	private const int KeyBytes = 32;
	private const int MaxPurposeLength = 64;

	/// <summary>The AES key: HKDF-SHA256 of the shared secret, with an empty salt, for this purpose.</summary>
	public static byte[] Key(byte[] sharedSecret, string purpose) =>
		HKDF.DeriveKey(HashAlgorithmName.SHA256, sharedSecret, KeyBytes, salt: [], info: Context(purpose));

	/// <summary>What the tag also covers: the purpose, then the X-Wing ciphertext's bytes.</summary>
	public static byte[] AssociatedData(string purpose, byte[] ciphertext) => [.. Context(purpose), .. ciphertext];

	private static byte[] Context(string purpose)
	{
		ArgumentException.ThrowIfNullOrEmpty(purpose);
		if (purpose.Length > MaxPurposeLength || purpose.AsSpan().ContainsAnyExcept("abcdefghijklmnopqrstuvwxyz0123456789-"))
		{
			throw new ArgumentException("A purpose is lower-case letters, digits and hyphens.", nameof(purpose));
		}

		return Encoding.ASCII.GetBytes("principle/envelope/v1/" + purpose);
	}
}
