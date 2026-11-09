namespace Unspoken.Core;

public enum ExitCode
{
    Ok = 0,
    Error = 1,
    Usage = 2,
    Locked = 3,
    NotFound = 4,
    ApprovalRequired = 5,
    Denied = 6,
}

/// <summary>An expected, user-facing failure. Messages must never contain secret values.</summary>
public class UnspokenException(string message, ExitCode code = ExitCode.Error) : Exception(message)
{
    public ExitCode Code { get; } = code;
}

/// <summary>A run needs a human to approve request <see cref="RequestId"/> first.</summary>
public sealed class ApprovalRequiredException(string message, string requestId, IReadOnlyList<string> secrets)
    : UnspokenException(message, ExitCode.ApprovalRequired)
{
    public string RequestId { get; } = requestId;
    public IReadOnlyList<string> Secrets { get; } = secrets;
}
