using Unspoken.Core;

namespace Unspoken.Tests;

public class SessionTests
{
    [Fact]
    public void Session_round_trips_the_key_until_it_expires()
    {
        using var home = new TestHome();
        var time = new ManualTime(DateTimeOffset.UtcNow);
        var store = new SessionStore(home.Paths, time);
        var dek = home.CreateVault();

        store.Save(dek, time.Now.AddHours(1));
        Assert.Equal(dek, store.TryLoad(out _));

        time.Now = time.Now.AddHours(2);
        Assert.Null(store.TryLoad(out _));
        Assert.False(File.Exists(home.Paths.SessionFile)); // expired sessions are removed
    }

    [Fact]
    public void Lock_removes_the_session()
    {
        using var home = new TestHome();
        var store = new SessionStore(home.Paths);
        store.Save(home.CreateVault(), DateTimeOffset.UtcNow.AddHours(1));

        store.Clear();

        Assert.False(store.IsUnlocked(out _));
    }

    [Fact]
    public void Corrupted_session_counts_as_locked()
    {
        using var home = new TestHome();
        Directory.CreateDirectory(home.Paths.SessionDir);
        File.WriteAllBytes(home.Paths.SessionFile, [1, 2, 3]);

        Assert.Null(new SessionStore(home.Paths).TryLoad(out _));
    }

    [Fact]
    public void Session_file_does_not_contain_raw_key_on_windows()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // Linux relies on owner-only RAM-backed XDG_RUNTIME_DIR instead.
        }

        using var home = new TestHome();
        var dek = home.CreateVault();
        new SessionStore(home.Paths).Save(dek, DateTimeOffset.UtcNow.AddHours(1));

        var stored = File.ReadAllBytes(home.Paths.SessionFile);
        Assert.False(stored.AsSpan().IndexOf(dek) >= 0);
    }
}
