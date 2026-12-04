using System.Text;
using System.Text.Json.Nodes;
using Unspoken.Core;

namespace Unspoken.Cli;

/// <summary>Shared by the CLI ('unspoken http') and MCP ('unspoken_http'): authorize, wait for approval if needed, send.</summary>
internal static class HttpExecution
{
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(60);

    public static async Task<(BrokeredResponse Response, IReadOnlyList<string> Secrets)> SendAsync(SecretBroker broker, string agent,
        BrokeredRequest request, TimeSpan timeout, Func<string, bool>? openApprovalWindow = null, CancellationToken cancellationToken = default)
    {
        var (message, prepared) = await ApprovalFlow.WithApprovalAsync(broker, agent, () => broker.PrepareHttp(agent, request),
            openApprovalWindow, cancellationToken).ConfigureAwait(false);
        using (message)
        {
            try
            {
                var response = await HttpSender.SendAsync(broker.HttpHandler, message, prepared.Redactions, timeout, cancellationToken)
                    .ConfigureAwait(false);
                return (response, prepared.Secrets);
            }
            finally
            {
                broker.Release(prepared);
            }
        }
    }

    /// <summary>"bearer:NAME", "basic:USER:NAME", "header:X-Api-Key:NAME"</summary>
    public static HttpAuth ParseAuth(string spec)
    {
        var parts = spec.Split(':');
        return parts switch
        {
            ["bearer", var secret] => new HttpAuth("bearer", secret),
            ["basic", var user, var secret] => new HttpAuth("basic", secret, Username: user),
            ["header", var header, var secret] => new HttpAuth("header", secret, Header: header),
            _ => throw new UnspokenException("--auth must be bearer:NAME, basic:USER:NAME or header:HEADER:NAME.", ExitCode.Usage),
        };
    }
}

/// <summary>The HTTP broker's transport (Core only builds and checks requests; it has no network code).</summary>
internal static class HttpSender
{
    /// <summary>Sends without following redirects and returns a redacted, size-limited response.</summary>
    public static async Task<BrokeredResponse> SendAsync(HttpMessageHandler? handler, HttpRequestMessage request,
        IReadOnlyList<KeyValuePair<string, string>> redactions, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        using var client = handler is null
            ? new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false })
            : new HttpClient(handler, disposeHandler: false);
        client.Timeout = Timeout.InfiniteTimeSpan;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout);

        HttpResponseMessage response;
        try
        {
            response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
        }
        catch (HttpRequestException ex)
        {
            throw new UnspokenException($"Request failed: {StreamRedactor.Redact(ex.Message, redactions)}");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new UnspokenException($"Request timed out after {(int)timeout.TotalSeconds}s.");
        }

        using (response)
        {
            var headers = response.Headers.Concat(response.Content.Headers)
                .Select(h => new KeyValuePair<string, string>(h.Key,
                    h.Key.Equals("set-cookie", StringComparison.OrdinalIgnoreCase)
                        ? "[cookie hidden]"
                        : StreamRedactor.Redact(string.Join(", ", h.Value), redactions)))
                .ToList();

            var mediaType = response.Content.Headers.ContentType?.MediaType ?? "";
            string body;
            var truncated = false;
            if (request.Method == HttpMethod.Head)
            {
                body = "";
            }
            else if (IsText(mediaType))
            {
                using var reader = new StreamReader(await response.Content.ReadAsStreamAsync(cts.Token).ConfigureAwait(false), Encoding.UTF8);
                var buffer = new char[HttpBroker.MaxBodyChars + 1];
                var read = await reader.ReadBlockAsync(buffer.AsMemory(), cts.Token).ConfigureAwait(false);
                truncated = read > HttpBroker.MaxBodyChars;
                body = StreamRedactor.Redact(new string(buffer, 0, Math.Min(read, HttpBroker.MaxBodyChars)), redactions);
            }
            else
            {
                var length = response.Content.Headers.ContentLength?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "unknown";
                body = $"[{length} bytes of {mediaType} not shown]";
            }

            return new BrokeredResponse((int)response.StatusCode, response.ReasonPhrase ?? "", headers, body, truncated);
        }
    }

    private static bool IsText(string mediaType) =>
        mediaType.Length == 0 || mediaType.StartsWith("text/", StringComparison.OrdinalIgnoreCase)
        || mediaType.Contains("json", StringComparison.OrdinalIgnoreCase) || mediaType.Contains("xml", StringComparison.OrdinalIgnoreCase)
        || mediaType.Contains("javascript", StringComparison.OrdinalIgnoreCase)
        || mediaType.Equals("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase);
}

internal static class HttpCommands
{
    /// <summary>unspoken http METHOD URL [-H "Name: value"]... [--data body | --data-stdin | --json json] [--auth ...]</summary>
    public static async Task<int> HttpAsync(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, ["--header", "--data", "--json", "--auth", "--timeout"], ["--data-stdin", "--include"]);
        if (a.Positionals.Count != 2)
        {
            throw new UnspokenException(Usage, ExitCode.Usage);
        }

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var header in a.GetAllRaw("--header"))
        {
            var colon = header.IndexOf(':', StringComparison.Ordinal);
            if (colon <= 0)
            {
                throw new UnspokenException($"Header must look like 'Name: value': {header}", ExitCode.Usage);
            }

            headers[header[..colon].Trim()] = header[(colon + 1)..].Trim();
        }

        JsonNode? json = null;
        if (a.Get("--json") is { } jsonText)
        {
            try
            {
                json = JsonNode.Parse(jsonText);
            }
            catch (System.Text.Json.JsonException)
            {
                throw new UnspokenException("--json is not valid JSON.", ExitCode.Usage);
            }
        }

        var request = new BrokeredRequest
        {
            Method = a.Positionals[0],
            Url = a.Positionals[1],
            Headers = headers,
            Body = a.Has("--data-stdin") ? Terminal.ReadAllStdin(TimeSpan.FromSeconds(5)) : a.Get("--data"),
            Json = json,
            Auth = a.Get("--auth") is { } auth ? HttpExecution.ParseAuth(auth) : null,
        };

        var timeout = a.Get("--timeout") is { } t ? Duration.Parse(t) : HttpExecution.DefaultTimeout;
        var (response, _) = await HttpExecution.SendAsync(ctx.Broker, AgentName.FromEnvironment(), request, timeout).ConfigureAwait(false);

        Terminal.Info($"HTTP {response.Status} {response.Reason}");
        if (a.Has("--include"))
        {
            foreach (var (name, value) in response.Headers)
            {
                Console.WriteLine($"{name}: {value}");
            }

            Console.WriteLine();
        }

        Console.Write(response.Body);
        if (response.Truncated)
        {
            Terminal.Info($"[body truncated at {HttpBroker.MaxBodyChars} characters]");
        }

        return response.Status < 400 ? 0 : (int)ExitCode.Error;
    }

    /// <summary>Binding a new host (or allowing the URL/body) is loosening: human proof required.</summary>
    public static int AllowHost(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, [], ["--in-body"]);
        if (a.Positionals.Count != 2)
        {
            throw new UnspokenException(
                "Usage: unspoken allow-host <secret> <host> [--in-body]   e.g. unspoken allow-host stripe-key api.stripe.com", ExitCode.Usage);
        }

        var (name, host) = (a.Positionals[0], HostPattern.Normalize(a.Positionals[1]));
        var inBody = a.Has("--in-body");
        using var vault = HumanGate.Open(ctx,
            $"Allowing '{name}' to be sent to {host}{(inBody ? " (also in URLs and request bodies)" : "")}", writable: true);
        vault.AllowHost(name, host);
        if (inBody)
        {
            vault.SetAllowInBody(name, true);
        }

        vault.Save();
        ctx.Audit.Record("allow-host", ok: true, secret: name, detail: host + (inBody ? " in-body" : ""));
        Terminal.Info($"'{name}' may now be sent to {host} (by unspoken http, and by commands run with it through the sandbox proxy). Hosts: {string.Join(", ", vault.AllowedHostsOf(name))}");
        Terminal.Info(vault.AllowsInBody(name)
            ? $"'{name}' may also go in URLs and request bodies. Only do this for APIs that need it: an agent could post it somewhere " +
              $"public on those hosts. Undo: unspoken deny-host {name} --in-body"
            : "It's sent in headers only (--auth / -H). For an API that needs it in the query or body, add --in-body.");
        return 0;
    }

    /// <summary>Removing a host binding (or the URL/body opt-in) is tightening: an unlocked vault is enough.</summary>
    public static int DenyHost(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, [], ["--in-body"]);
        if (a.Has("--in-body") && a.Positionals.Count == 1)
        {
            using var v = ctx.OpenVault(writable: true);
            v.SetAllowInBody(a.Positionals[0], false);
            v.Save();
            ctx.Audit.Record("deny-host", ok: true, secret: a.Positionals[0], detail: "in-body");
            Terminal.Info($"'{a.Positionals[0]}' is sent in headers only again.");
            return 0;
        }

        if (a.Positionals.Count != 2)
        {
            throw new UnspokenException("Usage: unspoken deny-host <secret> <host>   or   unspoken deny-host <secret> --in-body", ExitCode.Usage);
        }

        using var vault = ctx.OpenVault(writable: true);
        if (!vault.DenyHost(a.Positionals[0], a.Positionals[1]))
        {
            throw new UnspokenException($"'{a.Positionals[0]}' isn't bound to {a.Positionals[1]}.", ExitCode.NotFound);
        }

        vault.Save();
        ctx.Audit.Record("deny-host", ok: true, secret: a.Positionals[0], detail: a.Positionals[1]);
        Terminal.Info("Removed.");
        return 0;
    }

    private const string Usage = """
        Usage: unspoken http <METHOD> <URL> [options]
          -H, --header "Name: value"     Repeatable. Values may contain {{secret:NAME}}
          --auth bearer:NAME | basic:USER:NAME | header:HEADER:NAME
          --data <text> | --data-stdin | --json '<json>'   Body; {{secret:NAME}} placeholders are filled in
          --timeout 60s   --include (print response headers)
        Each secret must be bound to the destination host: unspoken allow-host <secret> <host>
        Secrets go in headers only (-H / --auth) unless the human added --in-body to allow-host
        Example: unspoken http GET https://api.github.com/user --auth bearer:github-token
        """;
}
