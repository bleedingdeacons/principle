using System.Security.Cryptography;
using System.Text;

namespace TheBleedingDeacons.Principle.Tests;

public class MlDsa65Tests
{
	public static TheoryData<int> KeyGen => [.. Vectors.MlDsa.KeyGen.Select(v => v.Id)];

	public static TheoryData<int> Verify => [.. Vectors.MlDsa.Verify.Select(v => v.Id)];

	[Theory]
	[MemberData(nameof(KeyGen))]
	public void Makes_the_keys_NIST_expects(int id)
	{
		var vector = Vectors.MlDsa.KeyGen.Single(v => v.Id == id);

		Assert.Equal(vector.PublicKey, Convert.ToHexStringLower(MlDsa65.PublicKey(Convert.FromHexString(vector.Seed))), ignoreCase: true);
	}

	[Theory]
	[MemberData(nameof(Verify))]
	public void Judges_signatures_as_NIST_does(int id)
	{
		var vector = Vectors.MlDsa.Verify.Single(v => v.Id == id);

		var valid = MlDsa65.Verify(
			Convert.FromHexString(vector.Message),
			Convert.FromHexString(vector.Signature),
			Convert.FromHexString(vector.PublicKey),
			Convert.FromHexString(vector.Context));

		Assert.True(vector.Valid == valid, vector.Reason);
	}

	[Fact]
	public void A_signature_is_good_for_its_own_message_and_key_only()
	{
		var seed = RandomNumberGenerator.GetBytes(MlDsa65.SeedBytes);
		var publicKey = MlDsa65.PublicKey(seed);
		var message = Encoding.UTF8.GetBytes("takeover:device:uid:1");
		var signature = MlDsa65.Sign(message, seed);

		Assert.Equal(MlDsa65.SignatureBytes, signature.Length);
		Assert.True(MlDsa65.Verify(message, signature, publicKey));
		Assert.False(MlDsa65.Verify("takeover:device:uid:2"u8, signature, publicKey));
		Assert.False(MlDsa65.Verify(message, signature, MlDsa65.PublicKey(RandomNumberGenerator.GetBytes(MlDsa65.SeedBytes))));
	}

	[Fact]
	public void Wrong_lengths_are_refused()
	{
		Assert.Throws<ArgumentException>(() => MlDsa65.PublicKey(new byte[31]));
		Assert.False(MlDsa65.Verify([1], new byte[MlDsa65.SignatureBytes - 1], new byte[MlDsa65.PublicKeyBytes]));
		Assert.False(MlDsa65.Verify([1], new byte[MlDsa65.SignatureBytes], new byte[MlDsa65.PublicKeyBytes + 1]));
	}

	[Fact]
	public void The_takeover_vector_verifies()
	{
		var vector = Vectors.Takeover;
		var publicKey = Convert.FromBase64String(vector.PublicKey);

		Assert.Equal(publicKey, MlDsa65.PublicKey(Convert.FromHexString(vector.Seed)));
		Assert.True(MlDsa65.Verify(Encoding.UTF8.GetBytes(vector.Statement), Convert.FromBase64String(vector.Signature), publicKey));
	}
}
