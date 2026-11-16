using System.Runtime.InteropServices;
using System.Text;

using Unspoken.Core;

namespace Unspoken.Sources;

/// <summary>
/// Windows Credential Manager (generic credentials, e.g. git or tool tokens). References are target names.
/// Weak isolation: any process running as you can read these too; it's for convenience, not protection.
/// </summary>
public sealed partial class WindowsCredentialSource(string? filter) : ISecretSource
{
    private const uint GenericType = 1;
    private const int ErrorNotFound = 1168;

    public string GetSecret(string name, string? version)
    {
        SourceSupport.RejectControlChars(name, "credential target");
        EnsureWindows();
        if (!CredRead(name, GenericType, 0, out var ptr))
        {
            var error = Marshal.GetLastPInvokeError();
            throw error == ErrorNotFound
                ? new UnspokenException($"No generic credential '{name}' in Windows Credential Manager.", ExitCode.NotFound)
                : new UnspokenException($"Windows Credential Manager error {error}.");
        }

        try
        {
            return Decode(Blob(ptr));
        }
        finally
        {
            CredFree(ptr);
        }
    }

    public IReadOnlyList<string> ListSecretNames()
    {
        EnsureWindows();
        if (!CredEnumerate(filter, 0, out var count, out var list))
        {
            var error = Marshal.GetLastPInvokeError();
            return error == ErrorNotFound ? [] : throw new UnspokenException($"Windows Credential Manager error {error}.");
        }

        try
        {
            var names = new List<string>();
            for (var i = 0; i < count; i++)
            {
                var cred = Marshal.ReadIntPtr(list, i * IntPtr.Size);
                unsafe
                {
                    var c = (Credential*)cred;
                    if (c->Type == GenericType && Marshal.PtrToStringUni(c->TargetName) is { Length: > 0 } target)
                    {
                        names.Add(target);
                    }
                }
            }

            return names;
        }
        finally
        {
            CredFree(list);
        }
    }

    /// <summary>Most tools store UTF-16 (CredWrite convention); some (git credential managers) store UTF-8.</summary>
    internal static string Decode(byte[] blob)
    {
        try
        {
            var looksUtf16 = blob.Length >= 2 && blob.Length % 2 == 0 &&
                             Enumerable.Range(0, blob.Length / 2).Count(i => blob[(i * 2) + 1] == 0) * 2 >= blob.Length / 2;
            return looksUtf16 ? Encoding.Unicode.GetString(blob).TrimEnd('\0') : Encoding.UTF8.GetString(blob).TrimEnd('\0');
        }
        finally
        {
            Array.Clear(blob);
        }
    }

    private static unsafe byte[] Blob(nint ptr)
    {
        var c = (Credential*)ptr;
        var bytes = new byte[c->CredentialBlobSize];
        if (bytes.Length > 0)
        {
            Marshal.Copy(c->CredentialBlob, bytes, 0, bytes.Length);
        }

        return bytes;
    }

    private static void EnsureWindows()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new UnspokenException("Windows Credential Manager is only available on Windows.", ExitCode.Usage);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Credential
    {
        public uint Flags;
        public uint Type;
        public nint TargetName;
        public nint Comment;
        public uint LastWrittenLow;
        public uint LastWrittenHigh;
        public uint CredentialBlobSize;
        public nint CredentialBlob;
        public uint Persist;
        public uint AttributeCount;
        public nint Attributes;
        public nint TargetAlias;
        public nint UserName;
    }

    [LibraryImport("advapi32.dll", EntryPoint = "CredReadW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CredRead(string target, uint type, uint flags, out nint credential);

    [LibraryImport("advapi32.dll", EntryPoint = "CredEnumerateW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CredEnumerate(string? filter, uint flags, out int count, out nint credentials);

    [LibraryImport("advapi32.dll", EntryPoint = "CredFree")]
    private static partial void CredFree(nint buffer);
}
