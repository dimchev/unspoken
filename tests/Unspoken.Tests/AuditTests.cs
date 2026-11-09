using Unspoken.Core;

namespace Unspoken.Tests;

public class AuditTests
{
    [Fact]
    public void Intact_chain_verifies()
    {
        using var home = new TestHome();
        var log = new AuditLog(home.Paths);
        log.Record("setup", ok: true);
        log.Record("set", ok: true, secret: "db");
        log.Record("run", ok: true, secret: "db", detail: "cmd=psql");

        Assert.Null(log.Verify());
        Assert.Equal(3, log.ReadAll().Count);
    }

    [Fact]
    public void Edited_entry_breaks_the_chain()
    {
        using var home = new TestHome();
        var log = new AuditLog(home.Paths);
        log.Record("set", ok: true, secret: "db");
        log.Record("run", ok: true, secret: "db", detail: "cmd=psql");

        var lines = File.ReadAllLines(home.Paths.AuditFile);
        lines[0] = lines[0].Replace("\"db\"", "\"other\"", StringComparison.Ordinal);
        File.WriteAllLines(home.Paths.AuditFile, lines);

        Assert.Equal(1, log.Verify());
    }

    [Fact]
    public void Deleted_entry_breaks_the_chain()
    {
        using var home = new TestHome();
        var log = new AuditLog(home.Paths);
        log.Record("a", ok: true);
        log.Record("b", ok: true);
        log.Record("c", ok: true);

        var lines = File.ReadAllLines(home.Paths.AuditFile);
        File.WriteAllLines(home.Paths.AuditFile, [lines[0], lines[2]]);

        Assert.Equal(2, log.Verify());
    }
}
