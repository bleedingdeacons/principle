// Copyright (c) The Bleeding Deacons. Licensed under the MIT license.

using System.Buffers;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using TheBleedingDeacons.Principle.Keys;

namespace TheBleedingDeacons.Principle;

/// <summary>
/// Opens what was sealed to this device.
/// </summary>
public static class EnvelopeOpener
{
	private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

	/// <summary>Opens an envelope with the device's keys.</summary>
	/// <param name="envelope">The envelope.</param>
	/// <param name="keys">This device's keys.</param>
	/// <param name="purpose">What it should be for; see <see cref="EnvelopePurpose"/>.</param>
	/// <returns>The JSON, or null when it cannot be opened. See the other overload.</returns>
	public static string? Open(Envelope? envelope, DeviceKeys keys, string purpose)
	{
		ArgumentNullException.ThrowIfNull(keys);

		return Open(envelope, keys.KemSeed, purpose);
	}

	/// <summary>Opens an envelope with the private key alone, which is all an iOS notification extension has.</summary>
	/// <param name="envelope">The envelope.</param>
	/// <param name="kemSeed">This device's 32-byte X-Wing private key.</param>
	/// <param name="purpose">What it should be for; see <see cref="EnvelopePurpose"/>.</param>
	/// <returns>
	/// The JSON, or null when it cannot be opened: another format, another
	/// device's, another purpose's, altered on the way, or over
	/// <see cref="EnvelopeLimits.MaxPayloadBytes"/>. They are not told apart,
	/// because there is nothing different to do about them.
	/// </returns>
	public static string? Open(Envelope? envelope, ReadOnlySpan<byte> kemSeed, string purpose)
	{
		if (envelope is not { V: Envelope.Version, C: not null, P: not null })
		{
			return null;
		}

		byte[] ciphertext;
		byte[] packed;
		try
		{
			ciphertext = Convert.FromBase64String(envelope.C);
			packed = Convert.FromBase64String(envelope.P);
		}
		catch (FormatException)
		{
			return null;
		}

		if (ciphertext.Length != XWing.CiphertextBytes || packed.Length <= EnvelopeFormat.NonceBytes + EnvelopeFormat.TagBytes)
		{
			return null;
		}

		var compressed = Decrypt(ciphertext, packed, kemSeed, purpose);

		return compressed is null ? null : Decompress(compressed);
	}

	private static byte[]? Decrypt(byte[] ciphertext, byte[] packed, ReadOnlySpan<byte> kemSeed, string purpose)
	{
		var sharedSecret = XWing.Decapsulate(ciphertext, kemSeed);
		var key = Array.Empty<byte>();
		try
		{
			key = EnvelopeFormat.Key(sharedSecret, purpose);
			var compressed = new byte[packed.Length - EnvelopeFormat.NonceBytes - EnvelopeFormat.TagBytes];

			using var gcm = new AesGcm(key, EnvelopeFormat.TagBytes);
			gcm.Decrypt(
				packed.AsSpan(0, EnvelopeFormat.NonceBytes),
				packed.AsSpan(EnvelopeFormat.NonceBytes + EnvelopeFormat.TagBytes),
				packed.AsSpan(EnvelopeFormat.NonceBytes, EnvelopeFormat.TagBytes),
				compressed,
				EnvelopeFormat.AssociatedData(purpose, ciphertext));

			return compressed;
		}
		catch (CryptographicException)
		{
			return null;
		}
		finally
		{
			CryptographicOperations.ZeroMemory(sharedSecret);
			CryptographicOperations.ZeroMemory(key);
		}
	}

	/// <summary>Stops at the ceiling rather than trusting a small payload to stay small.</summary>
	private static string? Decompress(byte[] compressed)
	{
		var buffer = ArrayPool<byte>.Shared.Rent(16 * 1024);
		try
		{
			using var gzip = new GZipStream(new MemoryStream(compressed), CompressionMode.Decompress);
			using var plain = new MemoryStream();

			int read;
			while ((read = gzip.Read(buffer)) > 0)
			{
				if (plain.Length + read > EnvelopeLimits.MaxPayloadBytes)
				{
					return null;
				}

				plain.Write(buffer, 0, read);
			}

			return StrictUtf8.GetString(plain.GetBuffer(), 0, (int)plain.Length);
		}
		catch (Exception e) when (e is InvalidDataException or DecoderFallbackException)
		{
			return null;
		}
		finally
		{
			ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
		}
	}
}
