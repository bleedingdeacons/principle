// Copyright (c) The Bleeding Deacons. Licensed under the MIT license.

using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Prng;
using Org.BouncyCastle.Math.EC.Rfc7748;
using Org.BouncyCastle.Security;

namespace TheBleedingDeacons.Principle;

/// <summary>
/// X-Wing: ML-KEM-768 and X25519 combined, so a shared secret stays secret
/// while either of them holds.
/// </summary>
/// <remarks>
/// <para>draft-connolly-cfrg-xwing-kem-11. BouncyCastle has the parts but not
/// X-Wing itself, so the seed expansion and the combiner are written out here
/// and checked against the draft's own vectors. PHP's
/// <c>sodium_crypto_kem_*</c> functions are the same KEM.</para>
/// <para>The private key <b>is</b> the 32-byte seed. Everything else is derived
/// from it each time.</para>
/// </remarks>
public static class XWing
{
	/// <summary>The length of a private key.</summary>
	public const int SeedBytes = 32;

	/// <summary>The length of a public key: ML-KEM-768's, then X25519's.</summary>
	public const int PublicKeyBytes = MlKemPublicKeyBytes + X25519Bytes;

	/// <summary>The length of a ciphertext: ML-KEM-768's, then an X25519 ephemeral key.</summary>
	public const int CiphertextBytes = MlKemCiphertextBytes + X25519Bytes;

	/// <summary>The length of a shared secret.</summary>
	public const int SharedSecretBytes = 32;

	/// <summary>The length of the randomness one encapsulation uses.</summary>
	internal const int EncapsulationSeedBytes = 64;

	private const int MlKemPublicKeyBytes = 1184;
	private const int MlKemCiphertextBytes = 1088;
	private const int MlKemSeedBytes = 64;
	private const int X25519Bytes = 32;

	/// <summary>Gets the combiner's label, <c>\.//^\</c>.</summary>
	private static ReadOnlySpan<byte> Label => [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

	/// <summary>The public key of a private key.</summary>
	/// <param name="seed">The 32-byte private key.</param>
	/// <returns>The 1,216-byte public key.</returns>
	public static byte[] PublicKey(ReadOnlySpan<byte> seed)
	{
		var (mlKem, x25519) = Expand(seed);
		try
		{
			var publicKey = new byte[PublicKeyBytes];
			mlKem.GetPublicKeyEncoded().CopyTo(publicKey, 0);
			X25519.ScalarMultBase(x25519, publicKey.AsSpan(MlKemPublicKeyBytes));

			return publicKey;
		}
		finally
		{
			CryptographicOperations.ZeroMemory(x25519);
		}
	}

	/// <summary>Makes a shared secret that only the holder of the private key can recover.</summary>
	/// <param name="publicKey">The recipient's 1,216-byte public key.</param>
	/// <returns>The ciphertext to send, and the shared secret to use and discard.</returns>
	/// <exception cref="CryptographicException">The public key is not a valid one.</exception>
	public static (byte[] Ciphertext, byte[] SharedSecret) Encapsulate(ReadOnlySpan<byte> publicKey)
	{
		Span<byte> seed = stackalloc byte[EncapsulationSeedBytes];
		RandomNumberGenerator.Fill(seed);
		try
		{
			return Encapsulate(publicKey, seed);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(seed);
		}
	}

	/// <summary>Recovers a shared secret.</summary>
	/// <remarks>
	/// A ciphertext made for another key does not fail here: ML-KEM answers with
	/// an unrelated secret instead, and whatever was encrypted under the real one
	/// then fails to authenticate.
	/// </remarks>
	/// <param name="ciphertext">The 1,120-byte ciphertext.</param>
	/// <param name="seed">The 32-byte private key.</param>
	/// <returns>The 32-byte shared secret.</returns>
	public static byte[] Decapsulate(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> seed)
	{
		RequireLength(ciphertext, CiphertextBytes, nameof(ciphertext));

		var (mlKem, x25519) = Expand(seed);
		Span<byte> mlKemSecret = stackalloc byte[SharedSecretBytes];
		Span<byte> x25519Secret = stackalloc byte[X25519Bytes];
		Span<byte> x25519PublicKey = stackalloc byte[X25519Bytes];
		var ephemeral = ciphertext[MlKemCiphertextBytes..];
		try
		{
			var decapsulator = new MLKemDecapsulator(MLKemParameters.ml_kem_768);
			decapsulator.Init(mlKem);
			decapsulator.Decapsulate(ciphertext[..MlKemCiphertextBytes], mlKemSecret);

			X25519.ScalarMult(x25519, ephemeral, x25519Secret);
			X25519.ScalarMultBase(x25519, x25519PublicKey);

			return Combine(mlKemSecret, x25519Secret, ephemeral, x25519PublicKey);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(x25519);
			CryptographicOperations.ZeroMemory(mlKemSecret);
			CryptographicOperations.ZeroMemory(x25519Secret);
		}
	}

	/// <summary>
	/// The draft's EncapsulateDerand. Internal because a repeated seed repeats
	/// the secret: only the test vectors have a reason to choose one.
	/// </summary>
	internal static (byte[] Ciphertext, byte[] SharedSecret) Encapsulate(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> encapsulationSeed)
	{
		RequireLength(publicKey, PublicKeyBytes, nameof(publicKey));
		RequireLength(encapsulationSeed, EncapsulationSeedBytes, nameof(encapsulationSeed));

		var mlKem = MlKemPublicKey(publicKey[..MlKemPublicKeyBytes]);
		var ciphertext = new byte[CiphertextBytes];
		var x25519PublicKey = publicKey[MlKemPublicKeyBytes..];
		var ephemeralPrivate = encapsulationSeed[32..];
		var ephemeral = ciphertext.AsSpan(MlKemCiphertextBytes);
		Span<byte> mlKemSecret = stackalloc byte[SharedSecretBytes];
		Span<byte> x25519Secret = stackalloc byte[X25519Bytes];
		try
		{
			var encapsulator = new MLKemEncapsulator(MLKemParameters.ml_kem_768);
			encapsulator.Init(new ParametersWithRandom(mlKem, new SecureRandom(new OneShot(encapsulationSeed[..32]))));
			encapsulator.Encapsulate(ciphertext.AsSpan(0, MlKemCiphertextBytes), mlKemSecret);

			X25519.ScalarMultBase(ephemeralPrivate, ephemeral);
			X25519.ScalarMult(ephemeralPrivate, x25519PublicKey, x25519Secret);

			return (ciphertext, Combine(mlKemSecret, x25519Secret, ephemeral, x25519PublicKey));
		}
		finally
		{
			CryptographicOperations.ZeroMemory(mlKemSecret);
			CryptographicOperations.ZeroMemory(x25519Secret);
		}
	}

	/// <summary>FIPS 203's encapsulation key check: every coefficient in range.</summary>
	private static MLKemPublicKeyParameters MlKemPublicKey(ReadOnlySpan<byte> encoded)
	{
		try
		{
			return MLKemPublicKeyParameters.FromEncoding(MLKemParameters.ml_kem_768, encoded.ToArray());
		}
		catch (ArgumentException e)
		{
			throw new CryptographicException("That is not a valid X-Wing public key.", e);
		}
	}

	/// <summary>The draft's expandDecapsulationKey.</summary>
	private static (MLKemPrivateKeyParameters MlKem, byte[] X25519) Expand(ReadOnlySpan<byte> seed)
	{
		RequireLength(seed, SeedBytes, nameof(seed));

		Span<byte> expanded = stackalloc byte[MlKemSeedBytes + X25519Bytes];
		var mlKemSeed = new byte[MlKemSeedBytes];
		try
		{
			var shake = new ShakeDigest(256);
			shake.BlockUpdate(seed);
			shake.OutputFinal(expanded);

			expanded[..MlKemSeedBytes].CopyTo(mlKemSeed);

			return (MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_768, mlKemSeed), expanded[MlKemSeedBytes..].ToArray());
		}
		finally
		{
			CryptographicOperations.ZeroMemory(expanded);
			CryptographicOperations.ZeroMemory(mlKemSeed);
		}
	}

	private static byte[] Combine(ReadOnlySpan<byte> mlKemSecret, ReadOnlySpan<byte> x25519Secret, ReadOnlySpan<byte> x25519Ciphertext, ReadOnlySpan<byte> x25519PublicKey)
	{
		var sha3 = new Sha3Digest(256);
		sha3.BlockUpdate(mlKemSecret);
		sha3.BlockUpdate(x25519Secret);
		sha3.BlockUpdate(x25519Ciphertext);
		sha3.BlockUpdate(x25519PublicKey);
		sha3.BlockUpdate(Label);

		var secret = new byte[SharedSecretBytes];
		sha3.DoFinal(secret);

		return secret;
	}

	private static void RequireLength(ReadOnlySpan<byte> value, int length, string name)
	{
		if (value.Length != length)
		{
			throw new ArgumentException($"Expected {length} bytes, got {value.Length}.", name);
		}
	}

	/// <summary>
	/// Hands BouncyCastle the 32 bytes ML-KEM encapsulates, which it will only
	/// take from a random source. Throws rather than repeat a byte.
	/// </summary>
	private sealed class OneShot(ReadOnlySpan<byte> source) : IRandomGenerator
	{
		private readonly byte[] _source = source.ToArray();
		private int _used;

		public void AddSeedMaterial(byte[] seed)
		{
		}

		public void AddSeedMaterial(ReadOnlySpan<byte> seed)
		{
		}

		public void AddSeedMaterial(long seed)
		{
		}

		public void NextBytes(byte[] bytes) => NextBytes(bytes.AsSpan());

		public void NextBytes(byte[] bytes, int start, int len) => NextBytes(bytes.AsSpan(start, len));

		public void NextBytes(Span<byte> bytes)
		{
			if (bytes.Length > _source.Length - _used)
			{
				throw new CryptographicException("ML-KEM asked for more randomness than it needs.");
			}

			var taken = _source.AsSpan(_used, bytes.Length);
			taken.CopyTo(bytes);
			CryptographicOperations.ZeroMemory(taken);
			_used += bytes.Length;
		}
	}
}
