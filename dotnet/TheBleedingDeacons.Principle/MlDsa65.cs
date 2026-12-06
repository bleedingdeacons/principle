// Copyright (c) The Bleeding Deacons. Licensed under the MIT license.

using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace TheBleedingDeacons.Principle;

/// <summary>
/// ML-DSA-65 (FIPS 204) signatures: how a device proves it holds the key it
/// enrolled with.
/// </summary>
/// <remarks>
/// The plain ("pure", "external") form, which is what Node's
/// <c>@noble/post-quantum</c> verifies by default. As with
/// <see cref="XWing"/>, the private key is its 32-byte seed.
/// </remarks>
public static class MlDsa65
{
	/// <summary>The length of a private key.</summary>
	public const int SeedBytes = 32;

	/// <summary>The length of a public key.</summary>
	public const int PublicKeyBytes = 1952;

	/// <summary>The length of a signature.</summary>
	public const int SignatureBytes = 3309;

	/// <summary>The public key of a private key.</summary>
	/// <param name="seed">The 32-byte private key.</param>
	/// <returns>The 1,952-byte public key.</returns>
	public static byte[] PublicKey(ReadOnlySpan<byte> seed) => PrivateKey(seed).GetPublicKeyEncoded();

	/// <summary>Signs a message.</summary>
	/// <param name="message">What to sign.</param>
	/// <param name="seed">The 32-byte private key.</param>
	/// <returns>The 3,309-byte signature. Signing the same message again gives a different one.</returns>
	public static byte[] Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> seed)
	{
		var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: false);
		signer.Init(forSigning: true, PrivateKey(seed));
		signer.BlockUpdate(message);

		return signer.GenerateSignature();
	}

	/// <summary>Checks a signature.</summary>
	/// <param name="message">What was signed.</param>
	/// <param name="signature">The signature.</param>
	/// <param name="publicKey">The signer's public key.</param>
	/// <returns>True when the signature is that key's, over that message.</returns>
	public static bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey) =>
		Verify(message, signature, publicKey, []);

	/// <summary>With FIPS 204's context string, which only the NIST vectors use.</summary>
	internal static bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> context)
	{
		if (publicKey.Length != PublicKeyBytes || signature.Length != SignatureBytes)
		{
			return false;
		}

		ICipherParameters key = MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_65, publicKey.ToArray());
		if (!context.IsEmpty)
		{
			key = new ParametersWithContext(key, context);
		}

		var verifier = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: false);
		verifier.Init(forSigning: false, key);
		verifier.BlockUpdate(message);

		return verifier.VerifySignature(signature.ToArray());
	}

	private static MLDsaPrivateKeyParameters PrivateKey(ReadOnlySpan<byte> seed)
	{
		if (seed.Length != SeedBytes)
		{
			throw new ArgumentException($"Expected {SeedBytes} bytes, got {seed.Length}.", nameof(seed));
		}

		var copy = seed.ToArray();
		try
		{
			return MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, copy);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(copy);
		}
	}
}
