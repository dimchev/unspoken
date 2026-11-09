using System.Text.Json;

namespace Unspoken.Core;

public static class ConfigStore
{
    public static UnspokenConfig Load(UnspokenPaths paths)
    {
        if (!File.Exists(paths.ConfigFile))
        {
            return new UnspokenConfig();
        }

        try
        {
            return JsonSerializer.Deserialize(File.ReadAllBytes(paths.ConfigFile), UnspokenJson.Default.UnspokenConfig)
                   ?? new UnspokenConfig();
        }
        catch (JsonException)
        {
            return new UnspokenConfig();
        }
    }

    public static void Save(UnspokenPaths paths, UnspokenConfig config) =>
        SecureFile.WriteAllBytesAtomic(paths.ConfigFile, JsonSerializer.SerializeToUtf8Bytes(config, UnspokenJson.Default.UnspokenConfig));
}
