using System.Text;
using System.Text.Json.Nodes;

namespace Unspoken.Tests;

/// <summary>Seeded input mutators for fuzz tests (also linked into the Hub tests).</summary>
internal static class Mutate
{
    public const int Seed = 20261112;

    private static readonly JsonNode?[] OddValues =
        [null, 0, -1, long.MaxValue, 1e308, true, "", "x", "\ud800", new JsonArray(), new JsonObject(), new JsonArray(1, "a"), new JsonObject { ["a"] = null }];

    /// <summary>Replaces one random value (or the whole document) with an odd value of another type.</summary>
    public static string MutateJson(Random rng, string json)
    {
        var root = JsonNode.Parse(json)!;
        var slots = new List<(JsonNode Parent, object Key)>();
        void Walk(JsonNode node)
        {
            switch (node)
            {
                case JsonObject o:
                    foreach (var (k, v) in o.ToList())
                    {
                        slots.Add((o, k));
                        if (v is not null) Walk(v);
                    }

                    break;
                case JsonArray a:
                    for (var i = 0; i < a.Count; i++)
                    {
                        slots.Add((a, i));
                        if (a[i] is { } v) Walk(v);
                    }

                    break;
            }
        }

        Walk(root);
        if (slots.Count == 0 || rng.Next(20) == 0)
        {
            return OddValues[rng.Next(OddValues.Length)]?.ToJsonString() ?? "null";
        }

        var (parent, key) = slots[rng.Next(slots.Count)];
        var value = OddValues[rng.Next(OddValues.Length)]?.DeepClone();
        if (key is string name) parent.AsObject()[name] = value;
        else parent.AsArray()[(int)key] = value;
        return root.ToJsonString();
    }

    /// <summary>Random character-level damage: replace, insert, delete, truncate, duplicate.</summary>
    public static string MutateText(Random rng, string text)
    {
        const string replacements = "{}[]\",:\\0aZ \u00e9\ud83d";
        const string insertions = "{}[]\",:\\u";
        var sb = new StringBuilder(text);
        for (var n = rng.Next(1, 4); n > 0 && sb.Length > 0; n--)
        {
            var at = rng.Next(sb.Length);
            switch (rng.Next(5))
            {
                case 0: sb[at] = replacements[rng.Next(replacements.Length)]; break;
                case 1: sb.Insert(at, insertions[rng.Next(insertions.Length)]); break;
                case 2: sb.Remove(at, 1); break;
                case 3: sb.Length = at; break;
                default: sb.Insert(at, sb.ToString(at, Math.Min(8, sb.Length - at))); break;
            }
        }

        return sb.ToString();
    }
}
