using Unspoken.Cli;
using Unspoken.Core;

namespace Unspoken.Tests;

/// <summary>macOS behaviour that can be verified on any OS (pure functions).</summary>
public class MacOsTests
{
    [Theory]
    [InlineData("macos", null, new[] { "Library", "Application Support", "Unspoken" })]
    [InlineData("linux", null, new[] { ".local", "share", "unspoken" })]
    public void Default_vault_folder_per_os(string os, string? xdg, string[] expectedUnderHome)
    {
        var home = Path.Combine("home", "ada");
        Assert.Equal(Path.Combine([home, .. expectedUnderHome]), UnspokenPaths.DefaultDataDir(os, home, xdg, null));
    }

    [Fact]
    public void Linux_honours_xdg_data_home_but_macos_does_not()
    {
        var xdg = Path.Combine("data", "xdg");
        Assert.Equal(Path.Combine(xdg, "unspoken"), UnspokenPaths.DefaultDataDir("linux", "h", xdg, null));
        Assert.Equal(Path.Combine("h", "Library", "Application Support", "Unspoken"), UnspokenPaths.DefaultDataDir("macos", "h", xdg, null));
    }

    [Fact]
    public void Terminal_script_quotes_paths_with_spaces_and_apostrophes()
    {
        var script = PrivateWindow.MacTerminalScript("/Applications/My Tools/unspoken", ["peek", "db", "--window-child"], "/Users/o'neil/vault");

        Assert.Equal("tell application \"Terminal\"", script[0]);
        Assert.Equal("activate", script[1]);
        // Shell: export UNSPOKEN_HOME='/Users/o'\''neil/vault'; clear; exec '/Applications/My Tools/unspoken' peek db --window-child
        // AppleScript-escaped: each backslash doubled.
        Assert.Equal(
            "do script \"export UNSPOKEN_HOME='/Users/o'\\\\''neil/vault'; clear; exec '/Applications/My Tools/unspoken' peek db --window-child\"",
            script[2]);
        Assert.Equal("end tell", script[3]);
    }

    [Fact]
    public void Terminal_script_without_custom_vault_has_no_export()
    {
        var script = PrivateWindow.MacTerminalScript("/usr/local/bin/unspoken", ["approve", "K7Q2X", "--window-child"], null);
        Assert.Equal("do script \"clear; exec '/usr/local/bin/unspoken' approve K7Q2X --window-child\"", script[2]);
    }

    [Fact]
    public void Terminal_script_escapes_double_quotes_for_applescript()
    {
        var script = PrivateWindow.MacTerminalScript("/tmp/we\"ird/unspoken", ["peek", "x"], null);
        Assert.Contains("'/tmp/we\\\"ird/unspoken'", script[2], StringComparison.Ordinal);
    }

    [Fact]
    public void Mcp_client_configs_live_in_application_support_on_macos()
    {
        var home = Path.Combine("Users", "ada");
        var appData = Path.Combine(home, "Library", "Application Support");
        var clients = McpInstaller.Clients("macos", home, appData);

        Assert.Equal(Path.Combine(appData, "Code", "User", "mcp.json"), clients.Single(c => c.Id == "vscode").UserFile);
        Assert.Equal(Path.Combine(appData, "Claude", "claude_desktop_config.json"), clients.Single(c => c.Id == "claude-desktop").UserFile);
        Assert.Equal(Path.Combine(home, ".cursor", "mcp.json"), clients.Single(c => c.Id == "cursor").UserFile);
    }

    [Fact]
    public void Claude_desktop_is_not_offered_on_linux()
    {
        var clients = McpInstaller.Clients("linux", "h", Path.Combine("h", ".config"));
        Assert.Null(clients.Single(c => c.Id == "claude-desktop").UserFile);
    }
}
