using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace TheBleedingDeacons.Principle.Tests;

/// <summary>
/// Rewrites the vectors this library is the source of. Only for a change to the
/// format, which is a new version of it: the committed files are what the PHP
/// side and the Cloud Functions are tested against.
/// </summary>
/// <remarks>Run the test executable with <c>-explicit only</c>.</remarks>
public class VectorWriter
{
	[Fact(Explicit = true)]
	public void WriteEnvelopeVectors()
	{
		var seed = RandomNumberGenerator.GetBytes(XWing.SeedBytes);
		var publicKey = XWing.PublicKey(seed);

		OpensVector Opens(string purpose, string plaintext)
		{
			var encapsulationSeed = RandomNumberGenerator.GetBytes(XWing.EncapsulationSeedBytes);
			var nonce = RandomNumberGenerator.GetBytes(EnvelopeFormat.NonceBytes);
			var (ciphertext, sharedSecret) = XWing.Encapsulate(publicKey, encapsulationSeed);
			var envelope = EnvelopeSealer.Seal(plaintext, ciphertext, sharedSecret, nonce, purpose);

			return new OpensVector(purpose, plaintext, Convert.ToHexStringLower(encapsulationSeed), Convert.ToHexStringLower(nonce), envelope);
		}

		var message = Opens(EnvelopePurpose.LinkMessage, """{"subject":"Tuesday's shift","body":"Can anyone cover 6–9pm? £5 for the tea ☕"}""");
		var value = Opens(EnvelopePurpose.FreedomValue, """{"key":"smtp.password","version":7,"value":"not a real one"}""");
		var alert = Opens(EnvelopePurpose.MonitorAlert, """{"title":"Error on the test site","body":"","level":"critical"}""");

		var raw = message.Envelope;
		Vectors.Write("envelope-v1.json", new EnvelopeVectors(
			"Principle's own, made by VectorWriter.cs. Seeds and nonces are hex; the rest is base64, as it travels.",
			Convert.ToHexStringLower(seed),
			Convert.ToBase64String(publicKey),
			[message, value, alert],
			[
				new("another version", EnvelopePurpose.LinkMessage, raw with { V = 2 }),
				new("sealed for another purpose", EnvelopePurpose.FreedomValue, raw),
				new("ML-KEM half of c altered", EnvelopePurpose.LinkMessage, raw with { C = Flip(raw.C, 0) }),
				new("X25519 half of c altered", EnvelopePurpose.LinkMessage, raw with { C = Flip(raw.C, XWing.CiphertextBytes - 32) }),
				new("nonce altered", EnvelopePurpose.LinkMessage, raw with { P = Flip(raw.P, 0) }),
				new("tag altered", EnvelopePurpose.LinkMessage, raw with { P = Flip(raw.P, EnvelopeFormat.NonceBytes) }),
				new("payload altered", EnvelopePurpose.LinkMessage, raw with { P = Flip(raw.P, EnvelopeFormat.NonceBytes + EnvelopeFormat.TagBytes) }),
				new("c from one envelope, p from another", EnvelopePurpose.LinkMessage, raw with { C = value.Envelope.C }),
				new("c cut short", EnvelopePurpose.LinkMessage, raw with { C = raw.C[..^4] }),
				new("p with nothing sealed in it", EnvelopePurpose.LinkMessage, raw with { P = Convert.ToBase64String(new byte[EnvelopeFormat.NonceBytes + EnvelopeFormat.TagBytes]) }),
				new("c not base64", EnvelopePurpose.LinkMessage, raw with { C = "not base64!" }),
				new("sealed to another device", EnvelopePurpose.LinkMessage, Seal("{}"u8.ToArray(), XWing.PublicKey(RandomNumberGenerator.GetBytes(XWing.SeedBytes)))),
				new("over 512 KB decompressed", EnvelopePurpose.LinkMessage, Seal(Encoding.ASCII.GetBytes(new string(' ', EnvelopeLimits.MaxPayloadBytes + 1)), publicKey)),
				new("not UTF-8", EnvelopePurpose.LinkMessage, Seal([0x22, 0xff, 0x22], publicKey)),
			]));
	}

	[Fact(Explicit = true)]
	public void WriteTakeoverVector()
	{
		const string Statement = "takeover:0f3c9a1e5b7d4c2f:XbT4nK2mQp7vZsR1aLcY:1796515200";
		var seed = RandomNumberGenerator.GetBytes(MlDsa65.SeedBytes);

		Vectors.Write("mldsa-takeover.json", new TakeoverVector(
			"Principle's own, made by VectorWriter.cs: Link's proof that it holds a device's key, as the Cloud Functions check it. The seed is hex; the rest is base64, as it travels.",
			Convert.ToHexStringLower(seed),
			Convert.ToBase64String(MlDsa65.PublicKey(seed)),
			Statement,
			Convert.ToBase64String(MlDsa65.Sign(Encoding.UTF8.GetBytes(Statement), seed))));
	}

	/// <summary>Seals bytes the real sealer would not.</summary>
	internal static Envelope Seal(byte[] plain, ReadOnlySpan<byte> publicKey)
	{
		using var output = new MemoryStream();
		using (var gzip = new GZipStream(output, CompressionLevel.SmallestSize, leaveOpen: true))
		{
			gzip.Write(plain);
		}

		return SealCompressed(output.ToArray(), publicKey);
	}

	internal static Envelope SealCompressed(byte[] compressed, ReadOnlySpan<byte> publicKey)
	{
		var (ciphertext, sharedSecret) = XWing.Encapsulate(publicKey);
		var nonce = RandomNumberGenerator.GetBytes(EnvelopeFormat.NonceBytes);
		var tag = new byte[EnvelopeFormat.TagBytes];
		var sealedBytes = new byte[compressed.Length];
		using var gcm = new AesGcm(EnvelopeFormat.Key(sharedSecret, EnvelopePurpose.LinkMessage), EnvelopeFormat.TagBytes);
		gcm.Encrypt(nonce, compressed, sealedBytes, tag, EnvelopeFormat.AssociatedData(EnvelopePurpose.LinkMessage, ciphertext));

		return new Envelope(Envelope.Version, Convert.ToBase64String(ciphertext), Convert.ToBase64String([.. nonce, .. tag, .. sealedBytes]));
	}

	private static string Flip(string base64, int index)
	{
		var bytes = Convert.FromBase64String(base64);
		bytes[index] ^= 1;

		return Convert.ToBase64String(bytes);
	}
}
