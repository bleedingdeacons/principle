// Copyright (c) The Bleeding Deacons. Licensed under the MIT license.

using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace TheBleedingDeacons.Principle;

/// <summary>
/// Seals JSON to one device, so that only that device can read it.
/// </summary>
public static class EnvelopeSealer
{
	/// <summary>Seals a payload.</summary>
	/// <param name="json">The payload, as JSON text.</param>
	/// <param name="recipient">The device's public key.</param>
	/// <param name="purpose">What it is for; see <see cref="EnvelopePurpose"/>.</param>
	/// <returns>The envelope to send.</returns>
	/// <exception cref="ArgumentException">The payload is over <see cref="EnvelopeLimits.MaxPayloadBytes"/>, so nothing could open it.</exception>
	/// <exception cref="CryptographicException">The public key is not a valid one.</exception>
	public static Envelope Seal(string json, XWingPublicKey recipient, string purpose)
	{
		ArgumentNullException.ThrowIfNull(recipient);

		var (ciphertext, sharedSecret) = XWing.Encapsulate(recipient.Bytes);

		return Seal(json, ciphertext, sharedSecret, RandomNumberGenerator.GetBytes(EnvelopeFormat.NonceBytes), purpose);
	}

	/// <summary>With the randomness supplied, for the test vectors.</summary>
	internal static Envelope Seal(string json, byte[] ciphertext, byte[] sharedSecret, byte[] nonce, string purpose)
	{
		ArgumentNullException.ThrowIfNull(json);

		var key = EnvelopeFormat.Key(sharedSecret, purpose);
		try
		{
			var compressed = Compress(json);
			var packed = new byte[EnvelopeFormat.NonceBytes + EnvelopeFormat.TagBytes + compressed.Length];
			nonce.CopyTo(packed, 0);

			using var gcm = new AesGcm(key, EnvelopeFormat.TagBytes);
			gcm.Encrypt(
				nonce,
				compressed,
				packed.AsSpan(EnvelopeFormat.NonceBytes + EnvelopeFormat.TagBytes),
				packed.AsSpan(EnvelopeFormat.NonceBytes, EnvelopeFormat.TagBytes),
				EnvelopeFormat.AssociatedData(purpose, ciphertext));

			return new Envelope(Envelope.Version, Convert.ToBase64String(ciphertext), Convert.ToBase64String(packed));
		}
		finally
		{
			CryptographicOperations.ZeroMemory(key);
			CryptographicOperations.ZeroMemory(sharedSecret);
		}
	}

	private static byte[] Compress(string json)
	{
		var plain = Encoding.UTF8.GetBytes(json);
		if (plain.Length > EnvelopeLimits.MaxPayloadBytes)
		{
			throw new ArgumentException($"A payload may be at most {EnvelopeLimits.MaxPayloadBytes} bytes; this is {plain.Length}.", nameof(json));
		}

		using var output = new MemoryStream();
		using (var gzip = new GZipStream(output, CompressionLevel.SmallestSize, leaveOpen: true))
		{
			gzip.Write(plain);
		}

		return output.ToArray();
	}
}
