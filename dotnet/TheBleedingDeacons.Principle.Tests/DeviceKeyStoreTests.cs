using TheBleedingDeacons.Principle.Keys;

namespace TheBleedingDeacons.Principle.Tests;

public class DeviceKeyStoreTests
{
	private const string Name = "device_keys";

	private readonly FakeVault _vault = new();
	private readonly FakeMirror _mirror = new();

	[Fact]
	public async Task A_device_with_no_keys_makes_them_once()
	{
		var store = Store();
		Assert.Null(await store.LoadAsync());

		var made = await store.LoadOrCreateAsync();

		Assert.Same(made, await store.LoadOrCreateAsync());
		Assert.Equal(made.Export(), _vault.Held[Name]);
		Assert.Equal(made.Export(), (await Store().LoadAsync())?.Export());
	}

	[Fact]
	public async Task Two_callers_at_once_get_the_same_keys()
	{
		var store = Store();

		var made = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() => store.LoadOrCreateAsync())));

		Assert.Single(made.Distinct());
		Assert.Equal(1, _vault.Writes);
	}

	[Fact]
	public async Task Keys_that_cannot_be_read_are_not_replaced()
	{
		var before = (await Store().LoadOrCreateAsync()).Export();
		_vault.Locked = true;
		var store = Store();

		Assert.Null(await store.LoadAsync());
		await Assert.ThrowsAsync<SecretUnavailableException>(() => store.LoadOrCreateAsync());

		_vault.Locked = false;
		Assert.Equal(before, (await store.LoadOrCreateAsync()).Export());
	}

	[Fact]
	public async Task A_retired_key_counts_as_none()
	{
		_vault.Held[Name] = "-----BEGIN PRIVATE KEY-----";

		Assert.Null(await Store().LoadAsync());
		Assert.Equal((await Store().LoadOrCreateAsync()).Export(), _vault.Held[Name]);
	}

	[Fact]
	public async Task A_device_that_signs_does_not_settle_for_keys_that_cannot()
	{
		await Store(signing: false).LoadOrCreateAsync();

		Assert.Null(await Store(signing: true).LoadAsync());
		Assert.True((await Store(signing: true).LoadOrCreateAsync()).CanSign);
		await Assert.ThrowsAsync<ArgumentException>(() => Store(signing: true).ReplaceAsync(DeviceKeys.Generate()));
	}

	[Fact]
	public async Task Regenerating_replaces_the_keys()
	{
		var store = Store();
		var before = await store.LoadOrCreateAsync();
		var after = await store.RegenerateAsync();

		Assert.NotEqual(before.KemPublicKey, after.KemPublicKey, StringComparer.Ordinal);
		Assert.Same(after, await store.LoadAsync());
		Assert.Equal(after.Export(), _vault.Held[Name]);
	}

	[Fact]
	public async Task Keys_from_a_backup_take_over()
	{
		var store = Store();
		await store.LoadOrCreateAsync();
		var backup = DeviceKeys.Generate();

		await store.ReplaceAsync(backup);

		Assert.Same(backup, await store.LoadAsync());
		Assert.Equal(backup.Export(), _vault.Held[Name]);
		Assert.Equal(backup.KemSeed.ToArray(), _mirror.Held);
	}

	[Fact]
	public async Task Clearing_forgets_the_keys_everywhere()
	{
		var store = Store();
		await store.LoadOrCreateAsync();

		await store.ClearAsync();

		Assert.Null(await store.LoadAsync());
		Assert.False(_vault.Held.ContainsKey(Name));
		Assert.Null(_mirror.Held);
	}

	[Fact]
	public async Task A_lost_mirror_is_written_again_at_the_next_start()
	{
		var keys = await Store().LoadOrCreateAsync();
		Assert.Equal(keys.KemSeed.ToArray(), _mirror.Held);
		_mirror.Clear();

		await Store().LoadAsync();

		Assert.Equal(keys.KemSeed.ToArray(), _mirror.Held);
	}

	private DeviceKeyStore Store(bool signing = false) => new(_vault, Name, signing, _mirror);

	private sealed class FakeVault : ISecretVault
	{
		public Dictionary<string, string> Held { get; } = new(StringComparer.Ordinal);

		public bool Locked { get; set; }

		public int Writes { get; private set; }

		public async Task<string?> GetAsync(string name)
		{
			await Task.Yield();

			return Locked ? throw new SecretUnavailableException() : Held.GetValueOrDefault(name);
		}

		public async Task SetAsync(string name, string value)
		{
			await Task.Yield();
			Writes++;
			Held[name] = value;
		}

		public Task RemoveAsync(string name)
		{
			Held.Remove(name);

			return Task.CompletedTask;
		}
	}

	private sealed class FakeMirror : IKemSeedMirror
	{
		public byte[]? Held { get; private set; }

		public void Write(ReadOnlySpan<byte> kemSeed) => Held = kemSeed.ToArray();

		public void Clear() => Held = null;
	}
}
