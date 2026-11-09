using Unspoken.Core;

namespace Unspoken.Tests;

/// <summary>Isolated vault folder per test, under the test output dir (not the system temp dir).</summary>
internal sealed class TestHome : IDisposable
{
    public const string Password = "correct horse battery staple";
    public const int FastIterations = 1000;

    public TestHome()
    {
        Root = Path.Combine(AppContext.BaseDirectory, "testdata", Guid.NewGuid().ToString("N"));
        Paths = new UnspokenPaths(Root, Path.Combine(Root, "session"), "test");
    }

    public string Root { get; }
    public UnspokenPaths Paths { get; }

    public byte[] CreateVault(params (string Name, string Value)[] secrets)
    {
        var dek = SecretVault.Create(Paths, Password, FastIterations);
        if (secrets.Length > 0)
        {
            using var vault = SecretVault.Open(Paths, dek, writable: true);
            foreach (var (name, value) in secrets)
            {
                vault.Set(name, value);
            }

            vault.Save();
        }

        return dek;
    }

    public void Dispose()
    {
        if (Directory.Exists(Root))
        {
            Directory.Delete(Root, recursive: true);
        }
    }
}

internal sealed class ManualTime(DateTimeOffset now) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = now;

    public override DateTimeOffset GetUtcNow() => Now;
}
