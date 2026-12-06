// Copyright (c) The Bleeding Deacons. Licensed under the MIT license.

namespace TheBleedingDeacons.Principle.Keys;

/// <summary>
/// A secret is there, or may be, but cannot be read.
/// </summary>
public sealed class SecretUnavailableException : Exception
{
	/// <summary>Initializes a new instance of the <see cref="SecretUnavailableException"/> class.</summary>
	public SecretUnavailableException()
		: this("This device's secure storage cannot be read at the moment.")
	{
	}

	/// <summary>Initializes a new instance of the <see cref="SecretUnavailableException"/> class.</summary>
	/// <param name="message">What happened.</param>
	public SecretUnavailableException(string message)
		: base(message)
	{
	}

	/// <summary>Initializes a new instance of the <see cref="SecretUnavailableException"/> class.</summary>
	/// <param name="message">What happened.</param>
	/// <param name="innerException">What secure storage threw.</param>
	public SecretUnavailableException(string message, Exception innerException)
		: base(message, innerException)
	{
	}
}
