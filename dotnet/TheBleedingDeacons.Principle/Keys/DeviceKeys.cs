// Copyright (c) The Bleeding Deacons. Licensed under the MIT license.

using System.Security.Cryptography;
using System.Text;

namespace TheBleedingDeacons.Principle.Keys;

/// <summary>
/// The private keys a device holds: an X-Wing one that opens what is sealed to
/// it, and for Link an ML-DSA-65 one that proves it is the device that enrolled.
/// </summary>
public sealed class DeviceKeys
{
	private const string Prefix = "principle-keys-1";

	private readonly byte[] _kemSeed;
	private readonly byte[]? _signingSeed;
	private readonly Lazy<string> _kemPublicKey;
	private readonly Lazy<string?> _signingPublicKey;

	private DeviceKeys(byte[] kemSeed, byte[]? signingSeed)
	{
		_kemSeed = kemSeed;
		_signingSeed = signingSeed;
		_kemPublicKey = new Lazy<string>(() => Convert.ToBase64String(XWing.PublicKey(_kemSeed)));
		_signingPublicKey = new Lazy<string?>(() => _signingSeed is null ? null : Convert.ToBase64String(MlDsa65.PublicKey(_signingSeed)));
	}

	/// <summary>Gets the X-Wing private key.</summary>
	public ReadOnlySpan<byte> KemSeed => _kemSeed;

	/// <summary>Gets the X-Wing public key in base64: what the device registers at enrolment.</summary>
	public string KemPublicKey => _kemPublicKey.Value;

	/// <summary>Gets the ML-DSA-65 public key in base64, or null when these keys cannot sign.</summary>
	public string? SigningPublicKey => _signingPublicKey.Value;

	/// <summary>Gets a value indicating whether there is a signing key.</summary>
	public bool CanSign => _signingSeed is not null;

	/// <summary>New keys.</summary>
	/// <param name="signing">Whether to make a signing key too.</param>
	/// <returns>The keys.</returns>
	public static DeviceKeys Generate(bool signing = false) => new(
		RandomNumberGenerator.GetBytes(XWing.SeedBytes),
		signing ? RandomNumberGenerator.GetBytes(MlDsa65.SeedBytes) : null);

	/// <summary>Reads keys back from <see cref="Export"/>.</summary>
	/// <param name="exported">The exported text.</param>
	/// <returns>The keys, or null when that is not what the text is.</returns>
	public static DeviceKeys? Import(string? exported)
	{
		var parts = exported?.Split(':');
		if (parts is not { Length: 2 or 3 } || !string.Equals(parts[0], Prefix, StringComparison.Ordinal))
		{
			return null;
		}

		var kemSeed = Seed(parts[1], XWing.SeedBytes);
		var signingSeed = parts.Length == 3 ? Seed(parts[2], MlDsa65.SeedBytes) : null;

		return kemSeed is null || (parts.Length == 3 && signingSeed is null) ? null : new DeviceKeys(kemSeed, signingSeed);
	}

	/// <summary>
	/// The private keys as text, for secure storage or inside a sealed backup.
	/// </summary>
	/// <returns>Text that <see cref="Import"/> reads. Whoever has it has the keys.</returns>
	public string Export()
	{
		var kem = $"{Prefix}:{Convert.ToBase64String(_kemSeed)}";

		return _signingSeed is null ? kem : $"{kem}:{Convert.ToBase64String(_signingSeed)}";
	}

	/// <summary>Signs a statement.</summary>
	/// <param name="statement">The statement, signed as UTF-8.</param>
	/// <returns>The ML-DSA-65 signature in base64.</returns>
	/// <exception cref="InvalidOperationException">There is no signing key.</exception>
	public string Sign(string statement)
	{
		if (_signingSeed is null)
		{
			throw new InvalidOperationException("These keys cannot sign.");
		}

		return Convert.ToBase64String(MlDsa65.Sign(Encoding.UTF8.GetBytes(statement), _signingSeed));
	}

	/// <summary>Keeps the private keys out of logs and debugger displays.</summary>
	/// <returns>Nothing secret.</returns>
	public override string ToString() => CanSign ? "DeviceKeys (X-Wing, ML-DSA-65)" : "DeviceKeys (X-Wing)";

	private static byte[]? Seed(string base64, int length)
	{
		var seed = new byte[length];

		return Convert.TryFromBase64String(base64, seed, out var written) && written == length ? seed : null;
	}
}
