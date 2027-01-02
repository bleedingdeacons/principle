# Principle — Encryption

[![CI](https://github.com/bleedingdeacons/principle/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/bleedingdeacons/principle/actions/workflows/ci.yml)
[![.NET](https://github.com/bleedingdeacons/principle/actions/workflows/dotnet.yml/badge.svg?branch=main)](https://github.com/bleedingdeacons/principle/actions/workflows/dotnet.yml)
[![Semgrep](https://github.com/bleedingdeacons/principle/actions/workflows/semgrep.yml/badge.svg?branch=main)](https://github.com/bleedingdeacons/principle/actions/workflows/semgrep.yml)
[![Coverage Status](https://coveralls.io/repos/github/bleedingdeacons/principle/badge.svg?branch=main)](https://coveralls.io/github/bleedingdeacons/principle?branch=main)
![PHPStan](https://img.shields.io/badge/dynamic/yaml?url=https%3A%2F%2Fraw.githubusercontent.com%2Fbleedingdeacons%2Fprinciple%2Fmain%2Fphpstan.neon.dist&query=%24.parameters.level&label=PHPStan&prefix=level%20&color=brightgreen)
![PHPCS](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2Fbleedingdeacons%2Fprinciple%2Fmain%2F.phpcs.xml.dist&query=%2Fruleset%2Frule%5B1%5D%2F%40ref&label=PHPCS&color=brightgreen)
![Version](https://img.shields.io/github/v/tag/bleedingdeacons/principle?label=version&color=blue)
![PHP](https://img.shields.io/badge/php-8.6%2B-777bb4)
![.NET](https://img.shields.io/badge/.NET-10-512bd4)
![Licence](https://img.shields.io/badge/licence-MIT%20(Modified)-green)

How the Bleeding Deacons suite encrypts something to one phone or tablet, so that recording it today and breaking it with a quantum computer later gets nobody anywhere.

It also has the encryption a WordPress plugin uses for the secrets it [stores for itself](#storing-a-secret-in-php).

Link's messages, Monitor's alerts and Freedom's secret settings all use the envelope. It is one format with two implementations, kept in one repository with one set of test vectors so they cannot drift:

| | Package | Used by |
|---|---|---|
| PHP | `bleedingdeacons/principle`, a Composer library (not a WordPress plugin) | Fellowship, Sentinel, Freedom |
| C# | `Principle`, on NuGet (GitHub Packages) | Link, Monitor, freedom-sharp |
| C# | `Principle.Maui`: where an app keeps its keys | Link, Monitor, freedom-sharp |

## The format

Each device makes its own [X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) key and registers the public half when it enrols. X-Wing is ML-KEM-768 and X25519 together, and holds while either of them does. The private half is a 32-byte seed that never leaves the device, so **no server can open what it has sealed**.

An envelope is three fields:

```json
{ "v": 1, "c": "…", "p": "…" }
```

| Field | What it is |
|---|---|
| `v` | The format. `1` is the only one; anything else is refused. |
| `c` | Base64 of the X-Wing ciphertext, 1,120 bytes. |
| `p` | Base64 of nonce (12 bytes) ‖ tag (16 bytes) ‖ AES-256-GCM of the gzipped JSON. |

- **The AES key** is HKDF-SHA256 of the X-Wing shared secret, with an empty salt and `principle/envelope/v1/<purpose>` as the info, 32 bytes long.
- **The associated data** is `principle/envelope/v1/<purpose>` followed by the 1,120 ciphertext bytes themselves (not their base64).
- **The purpose** is `link-message`, `freedom-value` or `monitor-alert`. An envelope sealed for one cannot be opened as another.
- **The JSON** may be at most 512 KB. Sealing refuses more, and opening stops decompressing there.
- **A push** carries an envelope when `c` and `p` together are at most 3,900 characters. `c` is always 1,496 of them.

What an envelope does not say is who sent it. Anyone with a device's public key can seal to it; that a message came from the right place is the business of whatever delivered it.

Link's devices also have an **ML-DSA-65** key, with which a handset restored from a backup proves that it holds the old one's keys.

## Sealing, in PHP

```json
{
    "repositories": [{ "type": "vcs", "url": "https://github.com/bleedingdeacons/principle" }],
    "require": { "bleedingdeacons/principle": "^1.0" }
}
```

```php
use Principle\EnvelopeLimits;
use Principle\EnvelopeSealer;
use Principle\Purpose;
use Principle\XWingPublicKey;

$key = XWingPublicKey::tryParse($device->publicKey);      // null: not a key
$envelope = (new EnvelopeSealer())->seal(['title' => 'Hello'], $key, Purpose::MONITOR_ALERT);

EnvelopeLimits::fitsPush($envelope);
```

`seal()` throws `SealingException` when the key turns out not to be valid, the payload is too big or is not valid UTF-8, or the server cannot do X-Wing. That last needs **PHP 8.6 with libsodium 1.0.22 or later**, and Composer can only check the first; `EnvelopeSealer::isAvailable()` checks both.

In a consumer's tests, `Principle\Testing\TestDevice` stands in for a handset:

```php
$device = TestDevice::generate();
$envelope = $sealer->seal($payload, $device->publicKey(), Purpose::LINK_MESSAGE);
$device->open($envelope, Purpose::LINK_MESSAGE);          // the JSON, or null
```

**Several plugins may ship this, and one copy serves them all**: whichever autoloader asks first. So v1 only ever gains things, and a consumer uses something new only once every other consumer has been released with it.

## Storing a secret, in PHP

A plugin that keeps a client secret or an access token has to read it back, so it cannot use the envelope: the site would hold both halves of the key. `Principle\Storage` encrypts those, from v1.1.0, with AES-256-GCM and a key derived from the site's auth salt. A copy of the database is then not enough to read them.

```php
use Principle\Storage\Cipher;
use Principle\Storage\EncryptionException;

$cipher = Cipher::forSite('reach-secrets');               // a label per use, never changed
$stored = $cipher->encrypt($secret);                      // throws EncryptionException
$secret = $cipher->decrypt($stored);                      // null: it does not open
```

- **Stored values are base64 of IV (12 bytes) ‖ tag (16) ‖ ciphertext**, under SHA-256 of `wp_salt('auth')`, `|` and the label. That is what the plugins stored before this existed, so neither can change.
- **`encrypt()` throws rather than returning something to store.** Keep the old value, and never fall back to the plaintext.
- **`decrypt()` returns null, not an empty string**, so a secret that no longer opens is not mistaken for an empty one. It happens to all of them when the site's salt is changed.
- **A plugin with a key of its own** passes it: `new Cipher(fn (): ?string => …)`, 32 bytes, or null when there is none. It is asked for each time, because WordPress's salts are not there while plugins load.

The post-quantum half does not apply here. AES-256 is not what a quantum computer breaks.

## Opening, in C#

```csharp
using TheBleedingDeacons.Principle;
using TheBleedingDeacons.Principle.Keys;
using TheBleedingDeacons.Principle.Maui;

builder.Services.AddSingleton<IDeviceKeyStore>(new SecureDeviceKeyStore(new() { Name = "link_device_keys", Signing = true }));

var keys = await store.LoadOrCreateAsync();               // at enrolment
await api.EnrolAsync(keys.KemPublicKey, keys.SigningPublicKey);

string? json = EnvelopeOpener.Open(envelope, keys, EnvelopePurpose.LinkMessage);   // null: cannot be opened
```

Link also seals, with `EnvelopeSealer.Seal(json, publicKey, purpose)`, and signs, with `keys.Sign(statement)`.

- **`LoadOrCreateAsync` never replaces keys it merely cannot read.** It throws `SecretUnavailableException` instead: a phone that has restarted and not been unlocked has a keychain nobody can read yet.
- **`keys.Export()` is the private keys**, for putting inside an encrypted backup. `DeviceKeys.Import` and `ReplaceAsync` put them back.
- **An iOS notification extension** has a keychain of its own. Set `SharedKeychainGroup` in the app, and read the key in the extension with `new SharedKemSeed(name, group).Read()`. Both need the group in their entitlements.

An app's `nuget.config` maps packages to sources, so it needs both names. Without them a restore would look on nuget.org, where anyone could register them:

```xml
<packageSource key="bleedingdeacons">
  <package pattern="Principle" />
  <package pattern="Principle.*" />
</packageSource>
```

## The vectors

| File in `vectors/` | What it is |
|---|---|
| `xwing-draft-11.json` | The X-Wing draft's own. C# checks every field; PHP cannot choose its randomness, so it checks keys and decapsulation. |
| `mldsa65-fips204.json` | NIST's, for ML-DSA-65. |
| `envelope-v1.json` | Envelopes C# sealed, and ones that must not open. Both languages. |
| `envelope-v1-php.json` | Envelopes PHP sealed. Both languages. |
| `mldsa-takeover.json` | A signature for Fellowship's Cloud Functions to check. |

The private keys in them are for these tests and nothing else.

## Developing

```
C:\Data\dev\wp-dev-tools\ci\ci-local.ps1 principle        # the PHP gates
cd dotnet; dotnet run --project TheBleedingDeacons.Principle.Tests
```

Both also run on GitHub, on pull requests and on `main`. To release, tag a green commit on `main` `vX.Y.Z`: Composer reads the tag, and `release.yml` publishes the NuGet packages at the same version.
