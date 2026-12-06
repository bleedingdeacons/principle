using System.Security.Cryptography;

namespace TheBleedingDeacons.Principle.Tests;

public class XWingTests
{
	public static TheoryData<int> DraftVectors => [.. Enumerable.Range(0, Vectors.XWing.Vectors.Length)];

	[Theory]
	[MemberData(nameof(DraftVectors))]
	public void Matches_the_drafts_vectors(int index)
	{
		var vector = Vectors.XWing.Vectors[index];
		var seed = Convert.FromHexString(vector.Seed);

		var publicKey = XWing.PublicKey(seed);
		Assert.Equal(vector.PublicKey, Convert.ToHexStringLower(publicKey));

		var (ciphertext, sharedSecret) = XWing.Encapsulate(publicKey, Convert.FromHexString(vector.EncapsulationSeed));
		Assert.Equal(vector.Ciphertext, Convert.ToHexStringLower(ciphertext));
		Assert.Equal(vector.SharedSecret, Convert.ToHexStringLower(sharedSecret));

		Assert.Equal(vector.SharedSecret, Convert.ToHexStringLower(XWing.Decapsulate(ciphertext, seed)));
	}

	[Fact]
	public void A_secret_is_recovered_by_its_recipient_and_nobody_else()
	{
		var seed = RandomNumberGenerator.GetBytes(XWing.SeedBytes);
		var (ciphertext, sharedSecret) = XWing.Encapsulate(XWing.PublicKey(seed));

		Assert.Equal(sharedSecret, XWing.Decapsulate(ciphertext, seed));
		Assert.NotEqual(sharedSecret, XWing.Decapsulate(ciphertext, RandomNumberGenerator.GetBytes(XWing.SeedBytes)));
	}

	[Fact]
	public void Every_encapsulation_is_different()
	{
		var publicKey = XWing.PublicKey(RandomNumberGenerator.GetBytes(XWing.SeedBytes));

		var first = XWing.Encapsulate(publicKey);
		var second = XWing.Encapsulate(publicKey);

		Assert.NotEqual(first.SharedSecret, second.SharedSecret);
		Assert.NotEqual(first.Ciphertext[..1088], second.Ciphertext[..1088]);
		Assert.NotEqual(first.Ciphertext[1088..], second.Ciphertext[1088..]);
	}

	[Fact]
	public void A_public_key_with_a_coefficient_out_of_range_is_refused()
	{
		var publicKey = XWing.PublicKey(RandomNumberGenerator.GetBytes(XWing.SeedBytes));
		publicKey[0] = 0xff;
		publicKey[1] = 0xff;

		Assert.ThrowsAny<CryptographicException>(() => XWing.Encapsulate(publicKey));
	}

	[Fact]
	public void Wrong_lengths_are_refused()
	{
		Assert.Throws<ArgumentException>(() => XWing.PublicKey(new byte[31]));
		Assert.Throws<ArgumentException>(() => XWing.Encapsulate(new byte[1215]));
		Assert.Throws<ArgumentException>(() => XWing.Encapsulate(new byte[1216], new byte[63]));
		Assert.Throws<ArgumentException>(() => XWing.Decapsulate(new byte[1119], new byte[32]));
		Assert.Throws<ArgumentException>(() => XWing.Decapsulate(new byte[1120], new byte[33]));
	}

	[Fact]
	public void A_public_key_survives_travelling()
	{
		var bytes = XWing.PublicKey(RandomNumberGenerator.GetBytes(XWing.SeedBytes));
		var base64 = Convert.ToBase64String(bytes);

		Assert.True(XWingPublicKey.TryParse(base64, out var key));
		Assert.Equal(bytes, key.Bytes.ToArray());
		Assert.Equal(base64, key.ToString());
	}

	[Fact]
	public void Anything_else_is_not_a_public_key()
	{
		Assert.False(XWingPublicKey.TryParse(null, out _));
		Assert.False(XWingPublicKey.TryParse(string.Empty, out _));
		Assert.False(XWingPublicKey.TryParse("-----BEGIN PUBLIC KEY-----", out _));
		Assert.False(XWingPublicKey.TryParse(Convert.ToBase64String(new byte[1215]), out _));
		Assert.False(XWingPublicKey.TryParse(Convert.ToBase64String(new byte[1217]), out _));
	}
}
