using Unspoken.Core;
using Unspoken.Sources;

namespace Unspoken.Tests;

public class HubLocationTests
{
    [Theory]
    [InlineData("https://hub.contoso.com/acme", "https://hub.contoso.com", "acme")]
    [InlineData("https://HUB.contoso.com/Acme/", "https://hub.contoso.com", "acme")]
    [InlineData("https://hub.example/t/contoso/acme", "https://hub.example/t/contoso", "acme")]
    [InlineData("http://127.0.0.1:8740/t/fabrikam/ops", "http://127.0.0.1:8740/t/fabrikam", "ops")]
    public void Team_locations_split_into_hub_address_and_team(string location, string hub, string team) =>
        Assert.Equal((hub, team), HubClient.ParseLocation(location));

    [Theory]
    [InlineData("https://hub.example/a/b")]
    [InlineData("https://hub.example/t/Bad_Name/acme")]
    [InlineData("https://hub.example/t/contoso/acme/extra")]
    [InlineData("http://hub.example/acme")]
    public void Odd_locations_are_refused(string location) =>
        Assert.ThrowsAny<UnspokenException>(() => HubClient.ParseLocation(location));

    [Fact]
    public void Each_hosted_organization_gets_its_own_sign_in()
    {
        Assert.Equal("https://hub.example/t/contoso", HubClient.NormalizeHubUrl("https://hub.example/t/contoso/"));
        Assert.Equal("https://hub.example", HubClient.NormalizeHubUrl("https://hub.example/"));
        Assert.NotEqual(HubClient.CredentialName("https://hub.example/t/contoso"), HubClient.CredentialName("https://hub.example/t/fabrikam"));
        Assert.Equal("hub-hub.contoso.com", HubClient.CredentialName("https://hub.contoso.com"));
    }
}
