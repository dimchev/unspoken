using Unspoken.Cli;

namespace Unspoken.Tests;

/// <summary>
/// Touches the real Windows clipboard, so it only runs when UNSPOKEN_TEST_CLIPBOARD=1
/// (save and restore your clipboard around it).
/// </summary>
public class ClipboardTests
{
    [Fact]
    public void Copy_is_history_excluded_and_clears_only_if_unchanged()
    {
        if (!OperatingSystem.IsWindows() || Environment.GetEnvironmentVariable("UNSPOKEN_TEST_CLIPBOARD") != "1")
        {
            return;
        }

        var sequence = Clipboard.WindowsSet("clipboard-test-value");
        Assert.True(Clipboard.HasText());
        Assert.True(Clipboard.IsExcludedFromHistory());

        Assert.False(Clipboard.ClearIfUnchanged(sequence - 1)); // someone copied since: leave it alone
        Assert.True(Clipboard.HasText());

        Assert.True(Clipboard.ClearIfUnchanged(sequence));
        Assert.False(Clipboard.HasText());
    }
}
