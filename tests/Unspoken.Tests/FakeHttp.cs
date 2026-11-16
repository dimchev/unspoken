using System.Net;
using System.Text;

namespace Unspoken.Tests;

/// <summary>Records requests and answers them from a callback. Shared with the Hub's private test project.</summary>
internal sealed class FakeHttp : HttpMessageHandler
{
    private readonly Func<HttpRequestMessage, (HttpStatusCode Status, string Body)> _respond;

    public FakeHttp(Func<HttpRequestMessage, (HttpStatusCode, string)> respond) => _respond = respond;

    public List<(HttpMethod Method, string Url, string? Auth, string? Body, Dictionary<string, string> Headers)> Requests { get; } = [];

    protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content?.ReadAsStringAsync(cancellationToken).GetAwaiter().GetResult();
        Requests.Add((request.Method, request.RequestUri!.ToString(), request.Headers.Authorization?.ToString(), body,
            request.Headers.ToDictionary(h => h.Key, h => string.Join(",", h.Value))));
        var (status, json) = _respond(request);
        return new HttpResponseMessage(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        Task.FromResult(Send(request, cancellationToken));
}
