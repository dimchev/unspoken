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

/// <summary>A use of a team secret needs votes from team admins (request <see cref="RequestId"/> in the shared folder).</summary>
public sealed class TeamApprovalRequiredException(string message, string team, string requestId)
    : UnspokenException(message, ExitCode.ApprovalRequired)
{
    /// <summary>This device's local name for the team.</summary>
    public string Team { get; } = team;

    public string RequestId { get; } = requestId;
}

/// <summary>The Hub withholds this file until enough Hub approvers voted for this device's request (server-side team approvals).</summary>
public sealed class TeamFileGatedException(string path)
    : UnspokenException("This team secret is protected: the Hub releases it only after team approval.", ExitCode.ApprovalRequired)
{
    public string Path { get; } = path;
}

/// <summary>A run needs a human to approve request <see cref="RequestId"/> first.</summary>
public sealed class ApprovalRequiredException(string message, string requestId, IReadOnlyList<string> secrets, string? scope = null)
    : UnspokenException(message, ExitCode.ApprovalRequired)
{
    public string RequestId { get; } = requestId;
    public IReadOnlyList<string> Secrets { get; } = secrets;

    /// <summary>The exact command/request the approval is for (null = any use).</summary>
    public string? Scope { get; } = scope;
}
