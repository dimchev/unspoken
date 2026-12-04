using Unspoken.Core;

namespace Unspoken.Cli.Service;

/// <summary>
/// Hardened mode settings. The client reads them ONLY from the root-owned <see cref="SystemConfig"/>, never from an
/// environment variable: otherwise an agent could point the user's client (and the approval window it opens) at a
/// fake service and collect the master password.
/// </summary>
internal sealed record ServiceSettings(string Socket, string DataDir, string RuntimeDir, string ClientPath, string ServiceUser)
{
    public const string SystemConfig = "/etc/unspoken/service.json";
    public const string DefaultSocket = "/run/unspoken/unspoken.sock";
    public const string DefaultDataDir = "/var/lib/unspoken";
    public const string DefaultRuntimeDir = "/run/unspoken/sessions";
    public const string DefaultClientPath = "/usr/local/bin/unspoken";
    public const string DefaultServiceUser = "unspoken";

    public static ServiceSettings Defaults { get; } =
        new(DefaultSocket, DefaultDataDir, DefaultRuntimeDir, DefaultClientPath, DefaultServiceUser);

    /// <summary>Tests only: overrides the system config for in-process clients (never settable from outside the process).</summary>
    internal static ServiceSettings? TestOverride { get; set; }

    /// <summary>The installed hardened-mode settings, or null in portable mode.</summary>
    public static ServiceSettings? Installed()
    {
        if (TestOverride is { } test)
        {
            return test;
        }

        return OperatingSystem.IsLinux() && File.Exists(SystemConfig) ? Load(SystemConfig) : null;
    }

    public static ServiceSettings Load(string path)
    {
        try
        {
            var o = Json.Parse(File.ReadAllText(path));
            return new ServiceSettings(
                Json.Str(o, "socket") ?? DefaultSocket,
                Json.Str(o, "data") ?? DefaultDataDir,
                Json.Str(o, "runtime") ?? DefaultRuntimeDir,
                Json.Str(o, "client") ?? DefaultClientPath,
                Json.Str(o, "user") ?? DefaultServiceUser);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            throw new UnspokenException($"Couldn't read the hardened-mode config {path}: {ex.Message}");
        }
    }

    public string ToJson() =>
        new System.Text.Json.Nodes.JsonObject
        {
            ["socket"] = Socket,
            ["data"] = DataDir,
            ["runtime"] = RuntimeDir,
            ["client"] = ClientPath,
            ["user"] = ServiceUser,
        }.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true }) + "\n";

    /// <summary>Each user's vault lives in its own folder, named by numeric uid (from the kernel, not the client).</summary>
    public string UserDataDir(uint uid) => Path.Combine(DataDir, "users", uid.ToString(System.Globalization.CultureInfo.InvariantCulture));

    public string UserRuntimeDir(uint uid) => Path.Combine(RuntimeDir, uid.ToString(System.Globalization.CultureInfo.InvariantCulture));
}
