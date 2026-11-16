using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.RegularExpressions;

using Unspoken.Core;

namespace Unspoken.Sources;

public interface IAccessTokenProvider
{
    string GetToken();
}

/// <summary>
/// Azure Key Vault over its REST API (no Azure SDK: zero dependencies, trim/AOT-safe).
/// Only https URLs on official Key Vault domains are accepted, so a token is never sent anywhere else.
/// </summary>
public sealed partial class AzureKeyVaultSource(string vaultUrl, IAccessTokenProvider tokens, HttpClient? http = null) : ISecretSource
{
    private const string ApiVersion = "7.5";
    private static readonly HttpClient Shared = new() { Timeout = TimeSpan.FromSeconds(30) };

    private static readonly string[] KeyVaultSuffixes =
        ["vault.azure.net", "vault.azure.cn", "vault.usgovcloudapi.net", "vault.microsoftazure.de", "managedhsm.azure.net"];

    private readonly string _vaultUrl = NormalizeVaultUrl(vaultUrl);
    private HttpClient Http => http ?? Shared;

    /// <summary>"my-vault" or "https://my-vault.vault.azure.net/" -> "https://my-vault.vault.azure.net"</summary>
    public static string NormalizeVaultUrl(string vault)
    {
        var text = vault.Trim();
        if (!text.Contains("://", StringComparison.Ordinal))
        {
            if (!VaultNameRegex().IsMatch(text))
            {
                throw new UnspokenException("Invalid Key Vault name (3-24 letters, digits and dashes).", ExitCode.Usage);
            }

            return $"https://{text}.vault.azure.net";
        }

        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps
            || !KeyVaultSuffixes.Any(s => uri.Host.EndsWith("." + s, StringComparison.OrdinalIgnoreCase)))
        {
            throw new UnspokenException(
                $"Not an Azure Key Vault URL: {text}. Expected https://<name>.{KeyVaultSuffixes[0]} (or a sovereign-cloud equivalent).",
                ExitCode.Usage);
        }

        return $"https://{uri.Host.ToLowerInvariant()}";
    }

    /// <summary>Token audience for a vault URL, e.g. https://vault.azure.net.</summary>
    public static string ResourceFor(string vaultUrl)
    {
        var host = new Uri(NormalizeVaultUrl(vaultUrl)).Host;
        return "https://" + host[(host.IndexOf('.', StringComparison.Ordinal) + 1)..];
    }

    public string GetSecret(string name, string? version)
    {
        if (!SecretNameRegex().IsMatch(name) || (version is not null && !SecretNameRegex().IsMatch(version)))
        {
            throw new UnspokenException($"Invalid Key Vault secret name or version: {name}", ExitCode.Usage);
        }

        var url = $"{_vaultUrl}/secrets/{name}{(version is null ? "" : "/" + version)}?api-version={ApiVersion}";
        using var doc = Send(url, name);
        return doc.RootElement.TryGetProperty("value", out var value) && value.GetString() is { } s
            ? s
            : throw new UnspokenException($"Key Vault returned no value for '{name}'.");
    }

    public IReadOnlyList<string> ListSecretNames()
    {
        var names = new List<string>();
        string? url = $"{_vaultUrl}/secrets?api-version={ApiVersion}";
        for (var page = 0; url is not null && page < 100; page++)
        {
            using var doc = Send(url, null);
            foreach (var item in doc.RootElement.GetProperty("value").EnumerateArray())
            {
                // Skip secrets that back certificates, and disabled ones.
                if (item.TryGetProperty("managed", out var managed) && managed.ValueKind == JsonValueKind.True)
                {
                    continue;
                }

                if (item.TryGetProperty("attributes", out var attrs) && attrs.TryGetProperty("enabled", out var enabled)
                    && enabled.ValueKind == JsonValueKind.False)
                {
                    continue;
                }

                var id = item.GetProperty("id").GetString() ?? "";
                names.Add(id[(id.LastIndexOf('/') + 1)..]);
            }

            url = doc.RootElement.TryGetProperty("nextLink", out var next) && next.GetString() is { Length: > 0 } n ? n : null;
            if (url is not null && !url.StartsWith(_vaultUrl + "/", StringComparison.OrdinalIgnoreCase))
            {
                throw new UnspokenException("Key Vault returned a paging link to a different host; refusing to follow it.");
            }
        }

        return names;
    }

    private JsonDocument Send(string url, string? secretName)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokens.GetToken());
        HttpResponseMessage response;
        try
        {
            response = Http.Send(request);
        }
        catch (HttpRequestException ex)
        {
            throw new UnspokenException($"Can't reach {_vaultUrl}: {ex.Message}");
        }
        catch (TaskCanceledException)
        {
            throw new UnspokenException($"Timed out talking to {_vaultUrl}.");
        }

        using (response)
        {
            switch (response.StatusCode)
            {
                case HttpStatusCode.OK:
                    return JsonDocument.Parse(response.Content.ReadAsStream());
                case HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden:
                    throw new UnspokenException(
                        $"Azure Key Vault denied access ({(int)response.StatusCode}). The identity needs the 'Key Vault Secrets User' role " +
                        "(or a 'get'/'list' access policy) on this vault.",
                        ExitCode.Denied);
                case HttpStatusCode.NotFound:
                    throw new UnspokenException(
                        secretName is null ? $"Key Vault {_vaultUrl} not found." : $"Secret '{secretName}' not found in {_vaultUrl}.",
                        ExitCode.NotFound);
                default:
                    throw new UnspokenException($"Azure Key Vault returned HTTP {(int)response.StatusCode}.");
            }
        }
    }

    [GeneratedRegex("^[a-zA-Z][a-zA-Z0-9-]{1,22}[a-zA-Z0-9]$")]
    private static partial Regex VaultNameRegex();

    [GeneratedRegex("^[0-9a-zA-Z-]{1,127}$")]
    private static partial Regex SecretNameRegex();
}

/// <summary>Entra ID tokens for Key Vault: Azure CLI, managed identity, or a service principal whose secret lives in Unspoken.</summary>
public static class AzureTokenProviders
{
    public const string AzureCli = "azure-cli";
    public const string ManagedIdentity = "managed-identity";
    public const string ServicePrincipal = "service-principal";

    public static IAccessTokenProvider Create(SourceConfig config, Func<string, string> localSecret, HttpClient? http = null)
    {
        var resource = AzureKeyVaultSource.ResourceFor(config.VaultUrl);
        return config.Auth switch
        {
            AzureCli => new AzureCliTokenProvider(resource, config.TenantId),
            ManagedIdentity => new ManagedIdentityTokenProvider(resource, config.ClientId, http),
            ServicePrincipal => new ServicePrincipalTokenProvider(resource,
                config.TenantId ?? throw new UnspokenException("Service principal auth needs a tenant id.", ExitCode.Usage),
                config.ClientId ?? throw new UnspokenException("Service principal auth needs a client id.", ExitCode.Usage),
                () => localSecret(config.ClientSecretRef ?? throw new UnspokenException("Service principal auth needs --client-secret-from.", ExitCode.Usage)),
                http),
            _ => throw new UnspokenException($"Unknown auth '{config.Auth}'. Use azure-cli, managed-identity or service-principal.", ExitCode.Usage),
        };
    }

    /// <summary>Login host matching the vault's cloud.</summary>
    internal static string AuthorityFor(string resource) => resource switch
    {
        _ when resource.EndsWith(".cn", StringComparison.OrdinalIgnoreCase) => "https://login.chinacloudapi.cn",
        _ when resource.EndsWith("usgovcloudapi.net", StringComparison.OrdinalIgnoreCase) => "https://login.microsoftonline.us",
        _ => "https://login.microsoftonline.com",
    };
}

/// <summary>Caches a token until shortly before it expires (matters for the long-running MCP server).</summary>
public abstract class CachedTokenProvider : IAccessTokenProvider
{
    private string? _token;
    private DateTimeOffset _expires;

    /// <summary>Expiry of the token last returned by <see cref="GetToken"/>.</summary>
    public DateTimeOffset Expires => _expires;

    public string GetToken()
    {
        if (_token is null || DateTimeOffset.UtcNow >= _expires - TimeSpan.FromMinutes(5))
        {
            (_token, _expires) = Acquire();
        }

        return _token;
    }

    protected abstract (string Token, DateTimeOffset Expires) Acquire();

    protected static (string, DateTimeOffset) ParseOAuth(Stream json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        var token = root.GetProperty("access_token").GetString() ?? throw new UnspokenException("Token response had no access_token.");
        var seconds = root.TryGetProperty("expires_in", out var e)
            ? e.ValueKind == JsonValueKind.Number ? e.GetInt64() : long.Parse(e.GetString() ?? "300", System.Globalization.CultureInfo.InvariantCulture)
            : 300;
        return (token, DateTimeOffset.UtcNow.AddSeconds(seconds));
    }
}

/// <summary>Uses the developer's 'az login'. Convenient, but any process running as you (including agents) can do the same.</summary>
public sealed class AzureCliTokenProvider(string resource, string? tenantId) : CachedTokenProvider
{
    protected override (string Token, DateTimeOffset Expires) Acquire()
    {
        var psi = new ProcessStartInfo(SecretRunner.ResolveExecutable("az"))
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var arg in new[] { "account", "get-access-token", "--resource", resource, "--output", "json" })
        {
            psi.ArgumentList.Add(arg);
        }

        if (tenantId is not null)
        {
            psi.ArgumentList.Add("--tenant");
            psi.ArgumentList.Add(tenantId);
        }

        Process process;
        try
        {
            process = Process.Start(psi) ?? throw new UnspokenException("Could not start the Azure CLI.");
        }
        catch (System.ComponentModel.Win32Exception)
        {
            throw new UnspokenException("Azure CLI ('az') not found. Install it, or use managed-identity / service-principal auth.", ExitCode.NotFound);
        }

        using (process)
        {
            var stdout = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(TimeSpan.FromSeconds(60)))
            {
                process.Kill(entireProcessTree: true);
                throw new UnspokenException("Timed out waiting for the Azure CLI.");
            }

            if (process.ExitCode != 0)
            {
                var hint = stderr.Result.Contains("az login", StringComparison.OrdinalIgnoreCase) ? " Run 'az login' first." : "";
                throw new UnspokenException($"Azure CLI couldn't get a Key Vault token.{hint}", ExitCode.Locked);
            }

            using var doc = JsonDocument.Parse(stdout.Result);
            var root = doc.RootElement;
            var token = root.GetProperty("accessToken").GetString() ?? throw new UnspokenException("Azure CLI returned no token.");
            var expires = root.TryGetProperty("expires_on", out var on) && on.ValueKind == JsonValueKind.Number
                ? DateTimeOffset.FromUnixTimeSeconds(on.GetInt64())
                : DateTimeOffset.UtcNow.AddMinutes(30);
            return (token, expires);
        }
    }
}

/// <summary>Managed identity on Azure VMs (IMDS) and App Service / Functions / Container Apps (IDENTITY_ENDPOINT).</summary>
public sealed class ManagedIdentityTokenProvider(string resource, string? clientId, HttpClient? http = null) : CachedTokenProvider
{
    private static readonly HttpClient Shared = new() { Timeout = TimeSpan.FromSeconds(10) };

    protected override (string Token, DateTimeOffset Expires) Acquire()
    {
        var endpoint = Environment.GetEnvironmentVariable("IDENTITY_ENDPOINT");
        var header = Environment.GetEnvironmentVariable("IDENTITY_HEADER");
        var client = clientId is null ? "" : $"&client_id={Uri.EscapeDataString(clientId)}";
        using var request = endpoint is not null && header is not null
            ? new HttpRequestMessage(HttpMethod.Get, $"{endpoint}?api-version=2019-08-01&resource={Uri.EscapeDataString(resource)}{client}")
            : new HttpRequestMessage(HttpMethod.Get,
                $"http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource={Uri.EscapeDataString(resource)}{client}");
        if (endpoint is not null && header is not null)
        {
            request.Headers.Add("X-IDENTITY-HEADER", header);
        }
        else
        {
            request.Headers.Add("Metadata", "true");
        }

        try
        {
            using var response = (http ?? Shared).Send(request);
            if (!response.IsSuccessStatusCode)
            {
                throw new UnspokenException($"Managed identity token request failed (HTTP {(int)response.StatusCode}).", ExitCode.Denied);
            }

            return ParseOAuth(response.Content.ReadAsStream());
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            throw new UnspokenException("No managed identity available here (not running on Azure?).", ExitCode.NotFound);
        }
    }
}

/// <summary>
/// Client-credentials flow. The client secret is itself an Unspoken secret, so agents never see it and can't use
/// 'az' to reach the vault on their own: the strongest isolation option.
/// </summary>
public sealed class ServicePrincipalTokenProvider(string resource, string tenantId, string clientId, Func<string> clientSecret,
    HttpClient? http = null) : CachedTokenProvider
{
    private static readonly HttpClient Shared = new() { Timeout = TimeSpan.FromSeconds(30) };

    protected override (string Token, DateTimeOffset Expires) Acquire()
    {
        var url = $"{AzureTokenProviders.AuthorityFor(resource)}/{Uri.EscapeDataString(tenantId)}/oauth2/v2.0/token";
        using var request = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = clientId,
                ["client_secret"] = clientSecret(),
                ["scope"] = resource + "/.default",
                ["grant_type"] = "client_credentials",
            }),
        };

        try
        {
            using var response = (http ?? Shared).Send(request);
            if (!response.IsSuccessStatusCode)
            {
                throw new UnspokenException(
                    $"Service principal sign-in failed (HTTP {(int)response.StatusCode}). Check tenant, client id and the client secret.",
                    ExitCode.Denied);
            }

            return ParseOAuth(response.Content.ReadAsStream());
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            throw new UnspokenException("Can't reach Microsoft Entra ID to sign in.");
        }
    }
}
