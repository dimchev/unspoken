using System.Text;

namespace Unspoken.Core;

/// <summary>Collects text but keeps only the last <c>maxChars</c> (errors are usually at the end).</summary>
public sealed class TailBuffer(int maxChars) : TextWriter
{
    private readonly StringBuilder _buffer = new();
    private readonly Lock _gate = new();
    private long _dropped;

    public override Encoding Encoding => Encoding.UTF8;

    public bool Truncated => _dropped > 0;

    public override void Write(char value)
    {
        lock (_gate)
        {
            _buffer.Append(value);
            Trim();
        }
    }

    public override void Write(string? value)
    {
        lock (_gate)
        {
            _buffer.Append(value);
            Trim();
        }
    }

    public override void Write(char[] buffer, int index, int count)
    {
        lock (_gate)
        {
            _buffer.Append(buffer, index, count);
            Trim();
        }
    }

    public override string ToString()
    {
        lock (_gate)
        {
            return _dropped > 0 ? $"[... {_dropped} earlier characters truncated ...]\n{_buffer}" : _buffer.ToString();
        }
    }

    private void Trim()
    {
        var excess = _buffer.Length - maxChars;
        if (excess > 0)
        {
            _buffer.Remove(0, excess);
            _dropped += excess;
        }
    }
}
