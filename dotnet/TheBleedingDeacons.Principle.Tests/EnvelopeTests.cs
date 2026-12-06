using System.Text.Json;
using TheBleedingDeacons.Principle.Keys;

namespace TheBleedingDeacons.Principle.Tests;

public class EnvelopeTests
{
	public static TheoryData<int> Opens => [.. Enumerable.Range(0, Vectors.Envelope.Opens.Length)];

	public static TheoryData<string> Refused => [.. Vectors.Envelope.Refused.Select(v => v.Reason)];

	public static TheoryData<int> FromPhp => [.. Enumerable.Range(0, Vectors.FromPhp.Opens.Length)];

	[Theory]
	[MemberData(nameof(Opens))]
	public void Opens_the_vectors(int index)
	{
		var vectors = Vectors.Envelope;
		var vector = vectors.Opens[index];
		var seed = Convert.FromHexString(vectors.Seed);

		Assert.Equal(vectors.PublicKey, Convert.ToBase64String(XWing.PublicKey(seed)));
		Assert.Equal(vector.Plaintext, EnvelopeOpener.Open(vector.Envelope, seed, vector.Purpose));
	}

	/// <summary>Not <c>p</c>: it holds gzip, whose bytes are the runtime's business.</summary>
	[Theory]
	[MemberData(nameof(Opens))]
	public void Seals_to_the_vectors_ciphertext(int index)
	{
		var vectors = Vectors.Envelope;
		var vector = vectors.Opens[index];

		var (ciphertext, _) = XWing.Encapsulate(Convert.FromBase64String(vectors.PublicKey), Convert.FromHexString(vector.EncapsulationSeed));

		Assert.Equal(vector.Envelope.C, Convert.ToBase64String(ciphertext));
	}

	[Theory]
	[MemberData(nameof(Refused))]
	public void Refuses_the_vectors_that_must_not_open(string reason)
	{
		var vectors = Vectors.Envelope;
		var vector = vectors.Refused.Single(v => string.Equals(v.Reason, reason, StringComparison.Ordinal));

		Assert.Null(EnvelopeOpener.Open(vector.Envelope, Convert.FromHexString(vectors.Seed), vector.Purpose));
	}

	[Theory]
	[MemberData(nameof(FromPhp))]
	public void Opens_what_PHP_sealed(int index)
	{
		var vectors = Vectors.FromPhp;
		var vector = vectors.Opens[index];

		Assert.Equal(vector.Plaintext, EnvelopeOpener.Open(vector.Envelope, Convert.FromHexString(vectors.Seed), vector.Purpose));
	}

	[Fact]
	public void What_is_sealed_to_a_device_that_device_opens()
	{
		var keys = DeviceKeys.Generate();
		var envelope = EnvelopeSealer.Seal("""{"a":1}""", PublicKey(keys), EnvelopePurpose.LinkMessage);

		Assert.Equal("""{"a":1}""", EnvelopeOpener.Open(envelope, keys, EnvelopePurpose.LinkMessage));
		Assert.Null(EnvelopeOpener.Open(envelope, DeviceKeys.Generate(), EnvelopePurpose.LinkMessage));
		Assert.Null(EnvelopeOpener.Open(envelope, keys, EnvelopePurpose.MonitorAlert));
	}

	[Fact]
	public void The_same_thing_sealed_twice_looks_different()
	{
		var key = PublicKey(DeviceKeys.Generate());

		Assert.NotEqual(
			EnvelopeSealer.Seal("{}", key, EnvelopePurpose.LinkMessage),
			EnvelopeSealer.Seal("{}", key, EnvelopePurpose.LinkMessage));
	}

	[Fact]
	public void An_envelope_travels_as_v_c_and_p()
	{
		var json = JsonSerializer.Serialize(new Envelope(1, "cc", "pp"));

		Assert.Equal("""{"v":1,"c":"cc","p":"pp"}""", json);
		Assert.Equal(new Envelope(1, "cc", "pp"), JsonSerializer.Deserialize<Envelope>(json));
	}

	[Fact]
	public void Half_an_envelope_does_not_open()
	{
		var keys = DeviceKeys.Generate();

		Assert.Null(EnvelopeOpener.Open(null, keys, EnvelopePurpose.LinkMessage));
		Assert.Null(EnvelopeOpener.Open(JsonSerializer.Deserialize<Envelope>("""{"v":1}"""), keys, EnvelopePurpose.LinkMessage));
	}

	[Fact]
	public void A_payload_that_is_not_gzip_does_not_open()
	{
		var keys = DeviceKeys.Generate();

		Assert.Null(EnvelopeOpener.Open(VectorWriter.SealCompressed([1, 2, 3], PublicKey(keys).Bytes), keys, EnvelopePurpose.LinkMessage));
	}

	[Fact]
	public void A_payload_at_the_ceiling_goes_through_and_one_over_is_not_sealed()
	{
		var keys = DeviceKeys.Generate();
		var largest = new string('x', EnvelopeLimits.MaxPayloadBytes);

		Assert.Equal(largest, EnvelopeOpener.Open(EnvelopeSealer.Seal(largest, PublicKey(keys), EnvelopePurpose.LinkMessage), keys, EnvelopePurpose.LinkMessage));
		Assert.Throws<ArgumentException>(() => EnvelopeSealer.Seal(largest + "x", PublicKey(keys), EnvelopePurpose.LinkMessage));
	}

	[Theory]
	[InlineData("")]
	[InlineData("Link-Message")]
	[InlineData("link message")]
	[InlineData("link/message")]
	[InlineData("abcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcde")]
	public void A_purpose_has_to_be_a_plain_name(string purpose) =>
		Assert.Throws<ArgumentException>(() => EnvelopeSealer.Seal("{}", PublicKey(DeviceKeys.Generate()), purpose));

	[Fact]
	public void A_push_has_room_for_3900_characters()
	{
		Assert.True(EnvelopeLimits.FitsPush(new Envelope(1, new string('c', 1496), new string('p', 2404))));
		Assert.False(EnvelopeLimits.FitsPush(new Envelope(1, new string('c', 1496), new string('p', 2405))));
	}

	private static XWingPublicKey PublicKey(DeviceKeys keys) =>
		XWingPublicKey.TryParse(keys.KemPublicKey, out var key) ? key : throw new InvalidOperationException();
}
