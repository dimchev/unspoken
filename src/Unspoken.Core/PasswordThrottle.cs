using System.Globalization;
using System.Text.Json.Nodes;

namespace Unspoken.Core;

/// <summary>
/// Limits master-password guesses per vault: one guess at a time, five free, then an exponentially growing wait (capped
/// at 15 minutes). Hardened mode turns it on: there the vault file can't be copied for offline cracking, so this online
/// path is the only way to guess. (In portable mode an agent could simply delete the counter, so it stays off.)
/// </summary>
public static class PasswordThrottle
{
    public const int FreeAttempts = 5;
    public static readonly TimeSpan MaxDelay = TimeSpan.FromMinutes(15);

    public static bool Enabled { get; set; }

    /// <summary>Where to tell the user that someone guessed before their successful unlock (a typo or two isn't reported).</summary>
    public static Action<string>? Warn { get; set; }

    public const int ReportFrom = 3;

    public static TimeSpan DelayAfter(int failures) =>
        failures < FreeAttempts ? TimeSpan.Zero
            : TimeSpan.FromSeconds(Math.Min(MaxDelay.TotalSeconds, Math.Pow(2, failures - FreeAttempts + 1)));

    /// <summary>Call around one password check. Throws if the caller has to wait; dispose after recording the outcome.</summary>
    public static Attempt Begin(UnspokenPaths paths) => Begin(paths, Enabled, TimeProvider.System);

    internal static Attempt Begin(UnspokenPaths paths, bool enabled, TimeProvider time)
    {
        if (!enabled)
        {
            return new Attempt(null, null, 0, time);
        }

        var gate = SecureFile.AcquireLock(Path.Combine(paths.DataDir, ".attempts.lock"), TimeSpan.FromSeconds(60)); // one guess at a time
        try
        {
            var file = Path.Combine(paths.DataDir, "attempts.json");
            var (failures, last) = Read(file, time);
            var wait = last + DelayAfter(failures) - time.GetUtcNow();
            if (wait > TimeSpan.Zero)
            {
                throw new UnspokenException(
                    $"Too many wrong master passwords ({failures}). Try again in {Math.Ceiling(wait.TotalSeconds).ToString(CultureInfo.InvariantCulture)}s.",
                    ExitCode.Locked);
            }

            return new Attempt(gate, file, failures, time);
        }
        catch
        {
            gate.Dispose();
            throw;
        }
    }

    private static (int Failures, DateTimeOffset Last) Read(string file, TimeProvider time)
    {
        try
        {
            var node = File.Exists(file) ? JsonNode.Parse(File.ReadAllText(file)) : null;
            return node is null ? (0, DateTimeOffset.MinValue)
                : ((int?)node["failures"] ?? 0, DateTimeOffset.FromUnixTimeSeconds((long?)node["last"] ?? 0));
        }
        catch (System.Text.Json.JsonException)
        {
            return (FreeAttempts, time.GetUtcNow()); // damaged counter: fail towards waiting
        }
    }

    public sealed class Attempt(FileStream? gate, string? file, int failures, TimeProvider time) : IDisposable
    {
        public int PreviousFailures => failures;

        public void Failed()
        {
            if (file is not null)
            {
                var json = new JsonObject { ["failures"] = failures + 1, ["last"] = time.GetUtcNow().ToUnixTimeSeconds() }.ToJsonString();
                SecureFile.WriteAllBytesAtomic(file, System.Text.Encoding.UTF8.GetBytes(json));
            }
        }

        public void Succeeded()
        {
            if (file is not null && failures > 0)
            {
                File.Delete(file);
                if (failures >= ReportFrom)
                {
                    Warn?.Invoke($"{failures.ToString(CultureInfo.InvariantCulture)} wrong master passwords were tried since the last " +
                                 "successful unlock. If that wasn't you, something on this machine is guessing your password.");
                }
            }
        }

        public void Dispose() => gate?.Dispose();
    }
}
