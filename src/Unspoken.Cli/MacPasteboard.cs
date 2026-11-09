using System.Runtime.InteropServices;
using Unspoken.Core;

namespace Unspoken.Cli;

/// <summary>
/// NSPasteboard through the Objective-C runtime (source-generated P/Invoke, AOT-safe; no Xcode or bindings needed).
/// Marks copies with the nspasteboard.org Concealed/Transient types honoured by clipboard managers, and limits them to
/// this Mac (NSPasteboardContentsCurrentHostOnly), so they don't sync to other Apple devices via Universal Clipboard.
/// </summary>
internal static partial class MacPasteboard
{
    private const string ObjC = "/usr/lib/libobjc.A.dylib";
    private const string AppKit = "/System/Library/Frameworks/AppKit.framework/AppKit";
    private const nuint CurrentHostOnly = 1;
    private static bool _appKitLoaded;

    /// <summary>Copies <paramref name="value"/> and returns the pasteboard change count afterwards.</summary>
    public static long CopyConcealed(string value)
    {
        var pasteboard = General();
        Send(pasteboard, Sel("prepareForNewContentsWithOptions:"), CurrentHostOnly);
        if (!SetString(pasteboard, value, "public.utf8-plain-text"))
        {
            throw new UnspokenException("Couldn't write to the pasteboard.");
        }

        SetString(pasteboard, "", "org.nspasteboard.ConcealedType");
        SetString(pasteboard, "", "org.nspasteboard.TransientType");
        return Send(pasteboard, Sel("changeCount"));
    }

    public static void ClearIfUnchanged(long changeCount)
    {
        var pasteboard = General();
        if (Send(pasteboard, Sel("changeCount")) == changeCount)
        {
            Send(pasteboard, Sel("clearContents"));
        }
    }

    private static nint General()
    {
        if (!_appKitLoaded)
        {
            NativeLibrary.Load(AppKit); // registers NSPasteboard with the Objective-C runtime
            _appKitLoaded = true;
        }

        var cls = objc_getClass("NSPasteboard");
        return cls == 0 ? throw new UnspokenException("NSPasteboard is not available.") : Send(cls, Sel("generalPasteboard"));
    }

    private static bool SetString(nint pasteboard, string value, string type) =>
        SendBool(pasteboard, Sel("setString:forType:"), NsString(value), NsString(type));

    private static nint NsString(string value) => SendUtf8(objc_getClass("NSString"), Sel("stringWithUTF8String:"), value);

    private static nint Sel(string name) => sel_registerName(name);

    [LibraryImport(ObjC, StringMarshalling = StringMarshalling.Utf8)]
    private static partial nint objc_getClass(string name);

    [LibraryImport(ObjC, StringMarshalling = StringMarshalling.Utf8)]
    private static partial nint sel_registerName(string name);

    // objc_msgSend must be declared with the exact signature of each call site (required on arm64).
    [LibraryImport(ObjC, EntryPoint = "objc_msgSend")]
    private static partial nint Send(nint receiver, nint selector);

    [LibraryImport(ObjC, EntryPoint = "objc_msgSend")]
    private static partial nint Send(nint receiver, nint selector, nuint argument);

    [LibraryImport(ObjC, EntryPoint = "objc_msgSend", StringMarshalling = StringMarshalling.Utf8)]
    private static partial nint SendUtf8(nint receiver, nint selector, string argument);

    [LibraryImport(ObjC, EntryPoint = "objc_msgSend")]
    [return: MarshalAs(UnmanagedType.U1)]
    private static partial bool SendBool(nint receiver, nint selector, nint first, nint second);
}
