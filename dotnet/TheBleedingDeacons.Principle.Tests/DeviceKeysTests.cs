using System.Text;
using TheBleedingDeacons.Principle.Keys;

namespace TheBleedingDeacons.Principle.Tests;

public class DeviceKeysTests
{
	private const string Zeroes = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

	[Theory]
	[InlineData(false)]
	[InlineData(true)]
	public void Keys_survive_being_exported(bool signing)
	{
		var keys = DeviceKeys.Generate(signing);
		var copy = DeviceKeys.Import(keys.Export());

		Assert.NotNull(copy);
		Assert.Equal(signing, copy.CanSign);
		Assert.Equal(keys.KemSeed.ToArray(), copy.KemSeed.ToArray());
		Assert.Equal(keys.KemPublicKey, copy.KemPublicKey);
		Assert.Equal(keys.SigningPublicKey, copy.SigningPublicKey);
	}

	[Theory]
	[InlineData(null)]
	[InlineData("")]
	[InlineData("-----BEGIN PRIVATE KEY-----")]
	[InlineData("principle-keys-1")]
	[InlineData("principle-keys-1:AAAA")]
	[InlineData("principle-keys-1:not base64")]
	[InlineData("principle-keys-2:" + Zeroes)]
	[InlineData("principle-keys-1:" + Zeroes + ":")]
	[InlineData("principle-keys-1:" + Zeroes + ":AAAA")]
	[InlineData("principle-keys-1:" + Zeroes + ":AAAA:AAAA")]
	public void Nothing_else_imports(string? exported) => Assert.Null(DeviceKeys.Import(exported));

	[Fact]
	public void A_statement_is_signed_with_the_signing_key()
	{
		var keys = DeviceKeys.Generate(signing: true);

		Assert.True(MlDsa65.Verify(
			Encoding.UTF8.GetBytes("takeover:é"),
			Convert.FromBase64String(keys.Sign("takeover:é")),
			Convert.FromBase64String(keys.SigningPublicKey!)));
	}

	[Fact]
	public void Keys_without_a_signing_key_cannot_sign()
	{
		var keys = DeviceKeys.Generate();

		Assert.Null(keys.SigningPublicKey);
		Assert.Throws<InvalidOperationException>(() => keys.Sign("takeover"));
	}

	[Fact]
	public void Keys_do_not_print_themselves()
	{
		var keys = DeviceKeys.Generate(signing: true);

		Assert.DoesNotContain(Convert.ToBase64String(keys.KemSeed), keys.ToString(), StringComparison.Ordinal);
		Assert.Equal("DeviceKeys (X-Wing, ML-DSA-65)", keys.ToString());
		Assert.Equal("DeviceKeys (X-Wing)", DeviceKeys.Generate().ToString());
	}
}
