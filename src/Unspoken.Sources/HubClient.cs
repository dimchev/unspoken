using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Unspoken.Core;

namespace Unspoken.Sources;

/// <summary>Client for an Unspoken Hub: sign-in (device token or OIDC SSO) and the Hub-backed team store.</summary>
public static partial class HubClient
{
    /// <summary>For tests: replaces the network stack.</summary>
    public static HttpMessageHandler? Handler { get; set; }

    private static readonly Dictionary<string, IAccessTokenProvider> Tokens = new(StringComparer.OrdinalIgnoreCase);

    private static HttpClient Http => Handler is null ? SourceSupport.SharedHttp : new HttpClient(Handler, disposeHandler: false);

    /// <summary>
    /// "https://hub.contoso.com/acme" -> ("https://hub.contoso.com", "acme");
    /// hosted: "https://hub.example/t/contoso/acme" -> ("https://hub.example/t/contoso", "acme").
    /// </summary>
    public static (string BaseUrl, string Team) ParseLocation(string location)
    {
        var origin = SourceSupport.NormalizeAddress(location, "The Hub URL");
        var segments = new Uri(location.Trim()).AbsolutePath.Trim('/').Split('/', StringSplitOptions.RemoveEmptyEntries);
        return segments switch
        {
            [var team] => (origin, team.ToLowerInvariant()),
            ["t", var tenant, var team] when TenantRegex().IsMatch(tenant.ToLowerInvariant()) =>
                ($"{origin}/t/{tenant.ToLowerInvariant()}", team.ToLowerInvariant()),
            _ => throw new UnspokenException($"A Hub team location looks like {origin}/<team> (hosted: {origin}/t/<organization>/<team>).",
                ExitCode.Usage),
        };
    }

    /// <summary>The Hub address to sign in to: "https://hub.contoso.com", or hosted "https://hub.example/t/contoso".</summary>
    public static string NormalizeHubUrl(string url)
    {
        var origin = SourceSupport.NormalizeAddress(url, "The Hub URL");
        var segments = new Uri(url.Trim()).AbsolutePath.Trim('/').Split('/', StringSplitOptions.RemoveEmptyEntries);
        return segments switch
        {
            [] => origin,
            ["t", var tenant] when TenantRegex().IsMatch(tenant.ToLowerInvariant()) => $"{origin}/t/{tenant.ToLowerInvariant()}",
            _ => throw new UnspokenException($"A Hub address looks like {origin} (hosted: {origin}/t/<organization>).", ExitCode.Usage),
        };
    }

    /// <summary>Name of the local secret holding the sign-in for a Hub address.</summary>
    public static string CredentialName(string hubUrl)
    {
        var address = hubUrl[(hubUrl.IndexOf("//", StringComparison.Ordinal) + 2)..];
        return "hub-" + (SecretName.FromExternal(address) is { Length: <= 60 } name
            ? name
            : Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(address)))[..32]);
    }

    [System.Text.RegularExpressions.GeneratedRegex("^[a-z0-9][a-z0-9-]{0,39}$")]
    private static partial System.Text.RegularExpressions.Regex TenantRegex();

    /// <summary>The team store for a Hub location, signed in with the credentials this vault holds for that Hub.</summary>
    public static ITeamStore Open(string location, SecretVault vault)
    {
        var (baseUrl, team) = ParseLocation(location);
        var login = vault.Hubs.TryGetValue(baseUrl, out var l)
            ? l
            : throw new UnspokenException($"This device isn't signed in to {baseUrl}. Run: unspoken hub login {baseUrl}", ExitCode.Locked);
        return new HubTeamStore(baseUrl, team, TokenProvider(login, vault.GetValueForInjection(login.CredentialRef)), Http);
    }

    /// <summary>The organization's agent-policy baseline (null if it has none).</summary>
    public static OrgPolicy? FetchPolicy(string baseUrl, IAccessTokenProvider tokens)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, $"{baseUrl}/v1/policy");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokens.GetToken());
        HttpResponseMessage response;
        try
        {
            response = Http.Send(request);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            throw new UnspokenException($"Can't reach the Hub {baseUrl}: {ex.Message}");
        }

        using (response)
        {
            if (response.StatusCode == HttpStatusCode.NotFound)
            {
                return null;
            }

            if (!response.IsSuccessStatusCode)
            {
                throw new UnspokenException($"The Hub {baseUrl} returned HTTP {(int)response.StatusCode} for the organization policy.");
            }

            return OrgPolicy.Parse(response.Content.ReadAsStream())
                   ?? throw new UnspokenException($"The Hub {baseUrl} sent an unreadable organization policy.");
        }
    }

    /// <summary>Re-fetches every signed-in Hub's baseline into the vault. Returns problems as messages (callers decide how loud).</summary>
    public static IReadOnlyList<string> RefreshPolicies(SecretVault vault)
    {
        var problems = new List<string>();
        foreach (var login in vault.Hubs.Values.ToList())
        {
            try
            {
                var policy = FetchPolicy(login.Url, TokenProvider(login, vault.GetValueForInjection(login.CredentialRef)));
                vault.SetOrgPolicy(login.Url, policy ?? new OrgPolicy { Fetched = DateTimeOffset.UtcNow });
            }
            catch (UnspokenException ex)
            {
                problems.Add($"{login.Url}: {ex.Message} (keeping the policy fetched {login.Policy?.Fetched.ToLocalTime():yyyy-MM-dd HH:mm})");
            }
        }

        return problems;
    }

    /// <summary>Lists the teams this device may reach on the Hub (also proves the sign-in works).</summary>
    public static IReadOnlyList<string> Teams(string baseUrl, IAccessTokenProvider tokens)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, $"{baseUrl}/v1/teams");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokens.GetToken());
        using var doc = SourceSupport.SendJson(Http, request, $"Unspoken Hub {baseUrl}", null,
            "The Hub doesn't accept this sign-in: check with the Hub admin (device revoked, or not allowed in?).");
        return doc.RootElement.EnumerateArray().Select(e => e.GetString() ?? "").ToList();
    }

    public static IAccessTokenProvider TokenProvider(HubLogin login, string credential)
    {
        if (login.Auth == HubLogin.Device)
        {
            return new StaticTokenProvider(() => credential);
        }

        lock (Tokens)
        {
            if (!Tokens.TryGetValue(login.Url, out var provider))
            {
                provider = new RefreshTokenProvider(login.Authority!, login.ClientId!, login.Scope!, credential, Http);
                Tokens[login.Url] = provider;
            }

            return provider;
        }
    }

    /// <summary>What the Hub says about itself, including its single sign-on settings (if any).</summary>
    public static (string? Authority, string? ClientId, string? Scope) Discover(string baseUrl)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, $"{baseUrl}/.well-known/unspoken-hub");
        using var doc = SourceSupport.SendJson(Http, request, $"Unspoken Hub {baseUrl}", null, "");
        if (!doc.RootElement.TryGetProperty("oidc", out var oidc) || oidc.ValueKind != JsonValueKind.Object)
        {
            return (null, null, null);
        }

        string? S(string name) => oidc.TryGetProperty(name, out var v) ? v.GetString() : null;
        return (S("authority"), S("clientId"), S("scope"));
    }

    /// <summary>
    /// OIDC device code flow: shows a code to enter in the browser (where SSO, MFA and conditional access happen) and returns
    /// the refresh token. Nothing is typed into this terminal.
    /// </summary>
    public static async Task<string> DeviceCodeLoginAsync(string authority, string clientId, string scope, Action<string> show,
        CancellationToken cancellationToken = default)
    {
        var (deviceEndpoint, tokenEndpoint) = await Endpoints(authority, cancellationToken).ConfigureAwait(false);
        using var start = await Http.PostAsync(new Uri(deviceEndpoint), new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = clientId, ["scope"] = $"openid offline_access {scope}",
        }), cancellationToken).ConfigureAwait(false);
        if (!start.IsSuccessStatusCode)
        {
            throw new UnspokenException($"The identity provider refused the sign-in request (HTTP {(int)start.StatusCode}).", ExitCode.Denied);
        }

        using var codeDoc = JsonDocument.Parse(await start.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false));
        var code = codeDoc.RootElement;
        var deviceCode = code.GetProperty("device_code").GetString()!;
        show(code.TryGetProperty("message", out var m) && m.GetString() is { } message
            ? message
            : $"Open {code.GetProperty("verification_uri").GetString()} and enter the code {code.GetProperty("user_code").GetString()}");
        var interval = TimeSpan.FromSeconds(code.TryGetProperty("interval", out var i) ? i.GetInt32() : 5);
        var deadline = DateTimeOffset.UtcNow.AddSeconds(code.TryGetProperty("expires_in", out var e) ? e.GetInt32() : 900);

        while (DateTimeOffset.UtcNow < deadline)
        {
            await Task.Delay(interval, cancellationToken).ConfigureAwait(false);
            using var poll = await Http.PostAsync(new Uri(tokenEndpoint), new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code", ["client_id"] = clientId, ["device_code"] = deviceCode,
            }), cancellationToken).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(await poll.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false));
            if (poll.IsSuccessStatusCode)
            {
                return doc.RootElement.TryGetProperty("refresh_token", out var rt) && rt.GetString() is { } refresh
                    ? refresh
                    : throw new UnspokenException("The identity provider returned no refresh token (is 'offline_access' allowed?).");
            }

            switch (doc.RootElement.TryGetProperty("error", out var err) ? err.GetString() : null)
            {
                case "authorization_pending":
                    continue;
                case "slow_down":
                    interval += TimeSpan.FromSeconds(5);
                    continue;
                case "access_denied":
                    throw new UnspokenException("Sign-in was declined.", ExitCode.Denied);
                default:
                    throw new UnspokenException("Sign-in failed or expired. Try again.", ExitCode.Denied);
            }
        }

        throw new UnspokenException("Sign-in timed out. Try again.", ExitCode.Denied);
    }

    internal static async Task<(string Device, string Token)> Endpoints(string authority, CancellationToken cancellationToken)
    {
        var discovery = await Http.GetStringAsync(new Uri(authority.TrimEnd('/') + "/.well-known/openid-configuration"), cancellationToken)
            .ConfigureAwait(false);
        using var doc = JsonDocument.Parse(discovery);
        string Url(string name) => doc.RootElement.TryGetProperty(name, out var v) && v.GetString() is { } s && s.StartsWith("https://", StringComparison.Ordinal)
            ? s
            : throw new UnspokenException($"The identity provider has no https {name}.");
        return (Url("device_authorization_endpoint"), Url("token_endpoint"));
    }
}

/// <summary>Access tokens from an OIDC refresh token (public client, no secret). Cached until shortly before they expire.</summary>
public sealed class RefreshTokenProvider(string authority, string clientId, string scope, string refreshToken, HttpClient http) : CachedTokenProvider
{
    protected override (string Token, DateTimeOffset Expires) Acquire()
    {
        var (_, tokenEndpoint) = HubClient.Endpoints(authority, CancellationToken.None).GetAwaiter().GetResult();
        using var request = new HttpRequestMessage(HttpMethod.Post, tokenEndpoint)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "refresh_token", ["client_id"] = clientId, ["refresh_token"] = refreshToken, ["scope"] = scope,
            }),
        };
        using var response = http.Send(request);
        if (!response.IsSuccessStatusCode)
        {
            throw new UnspokenException("The Hub sign-in expired. Sign in again: unspoken hub login <hub-url>", ExitCode.Locked);
        }

        return ParseOAuth(response.Content.ReadAsStream());
    }
}

/// <summary>A team's files on an Unspoken Hub. The Hub only ever sees what members already encrypted and signed.</summary>
public sealed class HubTeamStore(string baseUrl, string team, IAccessTokenProvider tokens, HttpClient http) : ITeamStore
{
    public string Location => $"{baseUrl}/{team}";

    public IReadOnlyList<TeamStoreEntry> List(string dir)
    {
        using var response = Send(HttpMethod.Get, $"list?dir={Uri.EscapeDataString(dir)}");
        Check(response);
        using var doc = JsonDocument.Parse(response.Content.ReadAsStream());
        return doc.RootElement.EnumerateArray()
            .Select(e => new TeamStoreEntry(e.GetProperty("name").GetString()!,
                DateTimeOffset.Parse(e.GetProperty("modified").GetString()!, CultureInfo.InvariantCulture)))
            .ToList();
    }

    public byte[]? Read(string path, int maxBytes)
    {
        using var response = Send(HttpMethod.Get, "files/" + path);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return null;
        }

        if (Gate(response) == "approval-required")
        {
            throw new TeamFileGatedException(path);
        }

        Check(response);
        var bytes = response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult();
        return bytes.Length <= maxBytes ? bytes : null;
    }

    public void Write(string path, byte[] data)
    {
        using var response = Send(HttpMethod.Put, "files/" + path, data);
        Check(response);
    }

    public bool TryCreate(string path, byte[] data)
    {
        using var response = Send(HttpMethod.Put, "files/" + path, data, createOnly: true);
        if (response.StatusCode == HttpStatusCode.PreconditionFailed)
        {
            return false;
        }

        Check(response);
        return true;
    }

    public void Delete(string path)
    {
        using var response = Send(HttpMethod.Delete, "files/" + path);
        if (response.StatusCode != HttpStatusCode.NotFound)
        {
            Check(response);
        }
    }

    private HttpResponseMessage Send(HttpMethod method, string relative, byte[]? body = null, bool createOnly = false)
    {
        using var request = new HttpRequestMessage(method, $"{baseUrl}/v1/teams/{team}/{relative}");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokens.GetToken());
        if (createOnly)
        {
            request.Headers.IfNoneMatch.Add(EntityTagHeaderValue.Any);
        }

        if (body is not null)
        {
            request.Content = new ByteArrayContent(body);
        }

        try
        {
            return http.Send(request);
        }
        catch (HttpRequestException ex)
        {
            throw new UnspokenException($"Can't reach the Hub {baseUrl}: {ex.Message}");
        }
        catch (TaskCanceledException)
        {
            throw new UnspokenException($"Timed out talking to the Hub {baseUrl}.");
        }
    }

    private static string? Gate(HttpResponseMessage response) =>
        response.Headers.TryGetValues("X-Unspoken-Gate", out var values) ? values.FirstOrDefault() : null;

    private void Check(HttpResponseMessage response)
    {
        if (response.IsSuccessStatusCode)
        {
            return;
        }

        switch (Gate(response))
        {
            case "no-approvers":
                throw new UnspokenException(
                    $"The Hub enforces team approvals only after its operator names approvers for '{team}': " +
                    $"unspoken-hub team approver add {team} <principal>", ExitCode.Denied);
            case "approvers-only":
                throw new UnspokenException(
                    $"Only a Hub approver of '{team}' can lower or remove approval protection. Ask the Hub operator: " +
                    $"unspoken-hub team approver add {team} <principal>", ExitCode.Denied);
            case "request-owner":
                throw new UnspokenException("That approval request belongs to someone else.", ExitCode.Denied);
        }

        if (response.Headers.Contains("X-Unspoken-Billing"))
        {
            throw new UnspokenException($"Your organization's Unspoken subscription on {baseUrl} is inactive: secrets stay readable, " +
                                        "but changes are refused until billing is fixed.", ExitCode.Denied);
        }

        if (response.Headers.Contains("X-Unspoken-Quota"))
        {
            throw new UnspokenException($"Your organization's storage limit on {baseUrl} is reached. Remove old secrets or upgrade the plan.",
                ExitCode.Denied);
        }

        throw response.StatusCode switch
        {
            HttpStatusCode.Unauthorized => new UnspokenException(
                $"The Hub {baseUrl} didn't accept this device's sign-in. Sign in again: unspoken hub login {baseUrl}", ExitCode.Locked),
            HttpStatusCode.Forbidden => new UnspokenException(
                $"The Hub {baseUrl} doesn't let this device into team '{team}'. Ask the Hub admin: unspoken-hub team member add {team} <you>",
                ExitCode.Denied),
            _ => new UnspokenException($"The Hub {baseUrl} returned HTTP {(int)response.StatusCode}."),
        };
    }
}
