using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Unspoken.Core;

namespace Unspoken.Cli.Service;

/// <summary>
/// Hardened-mode wire protocol between the user's client and the service's worker (relayed byte for byte by the
/// daemon): [type:1][id:4 big-endian][length:4 big-endian][payload].
/// </summary>
internal enum FrameType : byte
{
    // client -> worker
    Hello = 1,
    Stdin = 2,
    StdinEof = 3,
    OpResult = 4,
    ChildOut = 5,
    ChildErr = 6,
    ChildExit = 7,
    Interrupt = 8,

    // worker -> client
    Stdout = 16,
    Stderr = 17,
    Exit = 18,
    Op = 19,
    ChildIn = 20,
    ChildInEof = 21,
    TermMode = 23,
}

internal readonly record struct Frame(FrameType Type, uint Id, byte[] Payload)
{
    public JsonObject Json() =>
        JsonNode.Parse(Payload) as JsonObject ?? throw new UnspokenException("Malformed message from the Unspoken service.");
}

/// <summary>Reads and writes frames. Writes are serialized, so any thread may send.</summary>
internal sealed class FrameChannel(Stream input, Stream output)
{
    public const int ProtocolVersion = 1;
    public const int MaxPayload = 4 * 1024 * 1024;
    private const int HeaderSize = 9;
    private readonly Lock _writeGate = new();

    /// <summary>Next frame, or null at end of stream.</summary>
    public Frame? Read()
    {
        var header = new byte[HeaderSize];
        if (!ReadFully(header))
        {
            return null;
        }

        var length = BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(5));
        if (length is < 0 or > MaxPayload)
        {
            throw new UnspokenException("Malformed frame from the Unspoken service connection.");
        }

        var payload = new byte[length];
        if (!ReadFully(payload))
        {
            return null;
        }

        return new Frame((FrameType)header[0], BinaryPrimitives.ReadUInt32BigEndian(header.AsSpan(1)), payload);
    }

    public void Write(FrameType type, uint id, ReadOnlySpan<byte> payload)
    {
        for (var offset = 0; offset == 0 || offset < payload.Length; offset += MaxPayload)
        {
            var chunk = payload.Slice(offset, Math.Min(MaxPayload, payload.Length - offset));
            var buffer = new byte[HeaderSize + chunk.Length];
            buffer[0] = (byte)type;
            BinaryPrimitives.WriteUInt32BigEndian(buffer.AsSpan(1), id);
            BinaryPrimitives.WriteInt32BigEndian(buffer.AsSpan(5), chunk.Length);
            chunk.CopyTo(buffer.AsSpan(HeaderSize));
            lock (_writeGate)
            {
                output.Write(buffer);
                output.Flush();
            }

            if (payload.Length == 0)
            {
                break;
            }
        }
    }

    public void Write(FrameType type, uint id = 0) => Write(type, id, []);

    public void WriteJson(FrameType type, uint id, JsonObject json) =>
        Write(type, id, Encoding.UTF8.GetBytes(json.ToJsonString()));

    private bool ReadFully(byte[] buffer)
    {
        var read = 0;
        while (read < buffer.Length)
        {
            int n;
            try
            {
                n = input.Read(buffer, read, buffer.Length - read);
            }
            catch (IOException)
            {
                return false;
            }

            if (n == 0)
            {
                return false;
            }

            read += n;
        }

        return true;
    }
}

internal static class Json
{
    public static string? Str(JsonObject o, string key) => o[key] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    public static bool Bool(JsonObject o, string key) => o[key] is JsonValue v && v.TryGetValue<bool>(out var b) && b;

    public static int Int(JsonObject o, string key, int fallback = 0) =>
        o[key] is JsonValue v && v.TryGetValue<int>(out var i) ? i : fallback;

    public static string[] Strings(JsonObject o, string key) =>
        o[key] is JsonArray a ? a.Select(n => n?.GetValue<string>() ?? "").ToArray() : [];

    public static Dictionary<string, string> Map(JsonObject o, string key) =>
        o[key] is JsonObject m
            ? m.Where(kv => kv.Value is JsonValue).ToDictionary(kv => kv.Key, kv => kv.Value!.GetValue<string>(), StringComparer.Ordinal)
            : new Dictionary<string, string>(StringComparer.Ordinal);

    public static JsonArray Array(IEnumerable<string> values) => new(values.Select(v => (JsonNode?)JsonValue.Create(v)).ToArray());

    public static JsonObject Object(IReadOnlyDictionary<string, string> values) =>
        new(values.Select(kv => new KeyValuePair<string, JsonNode?>(kv.Key, JsonValue.Create(kv.Value))));

    public static JsonObject Parse(string text) =>
        JsonNode.Parse(text, documentOptions: new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip })
            as JsonObject ?? throw new UnspokenException("Expected a JSON object.");
}
