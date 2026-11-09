using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Unspoken.Core;

namespace Unspoken.Cli;

/// <summary>
/// Clipboard copy that is kept out of clipboard history / sync where the OS allows it, and is cleared after a delay
/// only if nobody has copied something else since. Windows: history + cloud excluded. macOS: concealed, transient,
/// this-Mac-only (no Universal Clipboard). Linux: paste-once tools.
/// </summary>
internal static partial class Clipboard
{
    public static void CopyWithAutoClear(string value, int seconds)
    {
        if (OperatingSystem.IsWindows())
        {
            var sequence = WindowsSet(value);
            StartClearHelper(sequence, seconds);
            return;
        }

        if (OperatingSystem.IsMacOS())
        {
            try
            {
                StartClearHelper(MacPasteboard.CopyConcealed(value), seconds);
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or UnspokenException)
            {
                Terminal.Warn("Couldn't use the native pasteboard; falling back to pbcopy (not marked concealed, may sync via Universal Clipboard).");
                ToolRunner.Run("/usr/bin/pbcopy", [], value);
            }

            return;
        }

        LinuxCopyOnce(value);
    }

    /// <summary>Hidden helper process: "__clipclear &lt;change-counter&gt; &lt;seconds&gt;". Receives no secret.</summary>
    public static int ClearLater(string[] args)
    {
        if (args.Length != 2 || !long.TryParse(args[0], out var counter) || !int.TryParse(args[1], out var seconds))
        {
            return (int)ExitCode.Usage;
        }

        Thread.Sleep(TimeSpan.FromSeconds(Math.Clamp(seconds, 1, 600)));
        if (OperatingSystem.IsWindows())
        {
            ClearIfUnchanged((uint)counter);
        }
        else if (OperatingSystem.IsMacOS())
        {
            MacPasteboard.ClearIfUnchanged(counter);
        }

        return 0;
    }

    /// <summary>Clears the clipboard only if nothing was copied since <paramref name="sequence"/>.</summary>
    internal static bool ClearIfUnchanged(uint sequence)
    {
        if (!OperatingSystem.IsWindows() || GetClipboardSequenceNumber() != sequence || !OpenWithRetry())
        {
            return false;
        }

        EmptyClipboard();
        CloseClipboard();
        return true;
    }

    internal static bool HasText() => OperatingSystem.IsWindows() && IsClipboardFormatAvailable(CfUnicodeText);

    internal static bool IsExcludedFromHistory() =>
        OperatingSystem.IsWindows() && IsClipboardFormatAvailable(RegisterClipboardFormatW("CanIncludeInClipboardHistory"))
                                    && IsClipboardFormatAvailable(RegisterClipboardFormatW("CanUploadToCloudClipboard"));

    private static void StartClearHelper(long counter, int seconds)
    {
        var exe = Environment.ProcessPath;
        if (exe is null || System.Reflection.Assembly.GetEntryAssembly()?.GetName().Name != "unspoken"
            || Path.GetFileNameWithoutExtension(exe).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
        {
            Terminal.Warn("Couldn't start the auto-clear helper; clear the clipboard yourself.");
            return;
        }

        var psi = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true };
        psi.ArgumentList.Add("__clipclear");
        psi.ArgumentList.Add(counter.ToString(System.Globalization.CultureInfo.InvariantCulture));
        psi.ArgumentList.Add(seconds.ToString(System.Globalization.CultureInfo.InvariantCulture));
        Process.Start(psi)?.Dispose();
    }

    internal static uint WindowsSet(string value)
    {
        if (!OpenWithRetry())
        {
            throw new UnspokenException("The clipboard is busy. Try again.");
        }

        try
        {
            if (!EmptyClipboard())
            {
                throw new UnspokenException("Couldn't take ownership of the clipboard.");
            }

            SetData(CfUnicodeText, Encoding.Unicode.GetBytes(value + "\0"), clearAfter: true);

            // Documented opt-outs honoured by Windows clipboard history, cloud clipboard and well-behaved monitors.
            SetData(RegisterClipboardFormatW("ExcludeClipboardContentFromMonitorProcessing"), [0], clearAfter: false);
            SetData(RegisterClipboardFormatW("CanIncludeInClipboardHistory"), [0, 0, 0, 0], clearAfter: false);
            SetData(RegisterClipboardFormatW("CanUploadToCloudClipboard"), [0, 0, 0, 0], clearAfter: false);
        }
        finally
        {
            CloseClipboard();
        }

        return GetClipboardSequenceNumber();
    }

    private static void SetData(uint format, byte[] data, bool clearAfter)
    {
        var handle = GlobalAlloc(GmemMoveable, (nuint)data.Length);
        if (handle == 0)
        {
            throw new UnspokenException("Out of memory while copying to the clipboard.");
        }

        var ptr = GlobalLock(handle);
        Marshal.Copy(data, 0, ptr, data.Length);
        GlobalUnlock(handle);
        if (clearAfter)
        {
            Array.Clear(data);
        }

        if (SetClipboardData(format, handle) == 0)
        {
            GlobalFree(handle);
            throw new UnspokenException("Couldn't write to the clipboard.");
        }
    }

    private static bool OpenWithRetry()
    {
        for (var i = 0; i < 20; i++)
        {
            if (OpenClipboard(0))
            {
                return true;
            }

            Thread.Sleep(25);
        }

        return false;
    }

    private static void LinuxCopyOnce(string value)
    {
        // Each tool serves exactly one paste and then exits, so the value doesn't linger.
        (string Tool, string[] Args)[] candidates = Environment.GetEnvironmentVariable("WAYLAND_DISPLAY") is { Length: > 0 }
            ? [("wl-copy", ["--paste-once"]), ("xclip", ["-selection", "clipboard", "-loops", "1"])]
            : [("xclip", ["-selection", "clipboard", "-loops", "1"]), ("xsel", ["--clipboard", "--input", "--selectionTimeout", "30000"])];

        foreach (var (tool, toolArgs) in candidates)
        {
            var psi = new ProcessStartInfo(tool) { UseShellExecute = false, RedirectStandardInput = true };
            foreach (var arg in toolArgs)
            {
                psi.ArgumentList.Add(arg);
            }

            try
            {
                using var p = Process.Start(psi);
                if (p is null)
                {
                    continue;
                }

                p.StandardInput.Write(value); // via stdin, never as an argument
                p.StandardInput.Close();
                return;
            }
            catch (System.ComponentModel.Win32Exception)
            {
                // Tool not installed; try the next one.
            }
        }

        throw new UnspokenException("No clipboard tool found. Install wl-clipboard (Wayland) or xclip (X11).", ExitCode.NotFound);
    }

    private const uint CfUnicodeText = 13;
    private const uint GmemMoveable = 0x0002;

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenClipboard(nint hWndNewOwner);

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseClipboard();

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EmptyClipboard();

    [LibraryImport("user32.dll", SetLastError = true)]
    private static partial nint SetClipboardData(uint uFormat, nint hMem);

    [LibraryImport("user32.dll")]
    private static partial uint GetClipboardSequenceNumber();

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsClipboardFormatAvailable(uint format);

    [LibraryImport("user32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint RegisterClipboardFormatW(string lpszFormat);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint GlobalAlloc(uint uFlags, nuint dwBytes);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint GlobalLock(nint hMem);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GlobalUnlock(nint hMem);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint GlobalFree(nint hMem);
}
