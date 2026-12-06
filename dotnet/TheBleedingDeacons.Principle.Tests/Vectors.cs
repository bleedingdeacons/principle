using System.Runtime.CompilerServices;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace TheBleedingDeacons.Principle.Tests;

internal sealed record XWingVector(string Seed, string PublicKey, string EncapsulationSeed, string Ciphertext, string SharedSecret);

internal sealed record XWingVectors(string Source, XWingVector[] Vectors);

internal sealed record KeyGenVector(int Id, string Seed, string PublicKey);

internal sealed record VerifyVector(int Id, bool Valid, string Reason, string PublicKey, string Message, string Context, string Signature);

internal sealed record MlDsaVectors(string Source, KeyGenVector[] KeyGen, VerifyVector[] Verify);

internal sealed record OpensVector(string Purpose, string Plaintext, string EncapsulationSeed, string Nonce, Envelope Envelope);

internal sealed record RefusedVector(string Reason, string Purpose, Envelope Envelope);

internal sealed record EnvelopeVectors(string Source, string Seed, string PublicKey, OpensVector[] Opens, RefusedVector[] Refused);

internal sealed record PhpVector(string Purpose, string Plaintext, Envelope Envelope);

internal sealed record PhpVectors(string Source, string Seed, PhpVector[] Opens);

internal sealed record TakeoverVector(string Source, string Seed, string PublicKey, string Statement, string Signature);

internal static class Vectors
{
	private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
	{
		Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
		WriteIndented = true,
		NewLine = "\n",
	};

	public static XWingVectors XWing => Read<XWingVectors>("xwing-draft-11.json");

	public static MlDsaVectors MlDsa => Read<MlDsaVectors>("mldsa65-fips204.json");

	public static EnvelopeVectors Envelope => Read<EnvelopeVectors>("envelope-v1.json");

	public static PhpVectors FromPhp => Read<PhpVectors>("envelope-v1-php.json");

	public static TakeoverVector Takeover => Read<TakeoverVector>("mldsa-takeover.json");

	/// <summary>Into the repository, not the build output.</summary>
	public static void Write<T>(string name, T value, [CallerFilePath] string here = "") =>
		File.WriteAllText(
			Path.Combine(Path.GetDirectoryName(here)!, "..", "..", "vectors", name),
			JsonSerializer.Serialize(value, Options) + "\n");

	private static T Read<T>(string name) =>
		JsonSerializer.Deserialize<T>(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "vectors", name)), Options)!;
}
