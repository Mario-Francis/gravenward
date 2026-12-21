using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;

namespace LegacyRecords.Tests;

public sealed class RecordsApiTests(WebApplicationFactory<Program> factory) : IClassFixture<WebApplicationFactory<Program>>
{
    [Fact]
    public async Task HealthReturnsOk()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = factory.CreateClient();

        using var response = await client.GetAsync(new Uri("/api/records/health", UriKind.Relative), cancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var json = await ReadJsonAsync(response, cancellationToken);
        Assert.Equal("ok", json.GetProperty("status").GetString());
    }

    [Fact]
    public async Task ListIncludesSeededRecords()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = factory.CreateClient();

        using var response = await client.GetAsync(new Uri("/api/records", UriKind.Relative), cancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var json = await ReadJsonAsync(response, cancellationToken);
        Assert.Equal(JsonValueKind.Array, json.ValueKind);
        var first = Assert.Single(json.EnumerateArray(), r => r.GetProperty("id").GetString() == "R-2001");
        Assert.Equal("Test Member One", first.GetProperty("name").GetString());
        Assert.Contains(json.EnumerateArray(), r => r.GetProperty("id").GetString() == "R-2002");
        Assert.Contains(json.EnumerateArray(), r => r.GetProperty("id").GetString() == "R-2003");
    }

    [Fact]
    public async Task GetUnknownIdReturnsNotFound()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = factory.CreateClient();

        using var response = await client.GetAsync(new Uri("/api/records/R-9999", UriKind.Relative), cancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task CreateGetAndDeleteRecord()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = factory.CreateClient();
        using var content = new StringContent(
            """{"name":"Test Member Four","type":"member"}""",
            Encoding.UTF8,
            "application/json");

        using var created = await client.PostAsync(new Uri("/api/records", UriKind.Relative), content, cancellationToken);

        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var createdJson = await ReadJsonAsync(created, cancellationToken);
        var id = createdJson.GetProperty("id").GetString();
        Assert.NotNull(id);
        Assert.StartsWith("R-", id, StringComparison.Ordinal);
        var location = created.Headers.Location;
        Assert.NotNull(location);
        Assert.Equal("/api/records/" + id, location.OriginalString);

        using var fetched = await client.GetAsync(location, cancellationToken);
        Assert.Equal(HttpStatusCode.OK, fetched.StatusCode);
        var fetchedJson = await ReadJsonAsync(fetched, cancellationToken);
        Assert.Equal("Test Member Four", fetchedJson.GetProperty("name").GetString());
        Assert.Equal("member", fetchedJson.GetProperty("type").GetString());

        using var deleted = await client.DeleteAsync(location, cancellationToken);
        Assert.Equal(HttpStatusCode.NoContent, deleted.StatusCode);

        using var afterDelete = await client.GetAsync(location, cancellationToken);
        Assert.Equal(HttpStatusCode.NotFound, afterDelete.StatusCode);

        using var deletedAgain = await client.DeleteAsync(location, cancellationToken);
        Assert.Equal(HttpStatusCode.NotFound, deletedAgain.StatusCode);
    }

    [Fact]
    public async Task SlowWaitsForRequestedDelay()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = factory.CreateClient();

        using var response = await client.GetAsync(new Uri("/api/records/slow?delay_ms=50", UriKind.Relative), cancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var json = await ReadJsonAsync(response, cancellationToken);
        Assert.Equal(50, json.GetProperty("waited_ms").GetInt32());
    }

    [Theory]
    [InlineData("120001")]
    [InlineData("-1")]
    [InlineData("abc")]
    public async Task SlowRejectsOutOfRangeDelay(string delay)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = factory.CreateClient();

        using var response = await client.GetAsync(new Uri("/api/records/slow?delay_ms=" + delay, UriKind.Relative), cancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task EchoReturnsRequestDetails()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri("/api/records/echo/a/b?x=1", UriKind.Relative));
        using var content = new StringContent("hello records", Encoding.UTF8, "text/plain");
        request.Headers.Add("X-Test-Header", "test-value");
        request.Content = content;

        using var response = await client.SendAsync(request, cancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var json = await ReadJsonAsync(response, cancellationToken);
        Assert.Equal("POST", json.GetProperty("method").GetString());
        Assert.Equal("/api/records/echo/a/b", json.GetProperty("path").GetString());
        Assert.Equal("?x=1", json.GetProperty("query_string").GetString());
        Assert.Equal("hello records", json.GetProperty("body").GetString());
        Assert.Equal(13, json.GetProperty("body_length").GetInt32());

        var header = Assert.Single(
            json.GetProperty("headers").EnumerateObject(),
            p => string.Equals(p.Name, "X-Test-Header", StringComparison.OrdinalIgnoreCase));
        Assert.Equal("test-value", Assert.Single(header.Value.EnumerateArray()).GetString());
    }

    [Theory]
    [InlineData("PUT")]
    [InlineData("DELETE")]
    public async Task EchoAcceptsOtherMethods(string method)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = factory.CreateClient();
        using var request = new HttpRequestMessage(new HttpMethod(method), new Uri("/api/records/echo", UriKind.Relative));

        using var response = await client.SendAsync(request, cancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var json = await ReadJsonAsync(response, cancellationToken);
        Assert.Equal(method, json.GetProperty("method").GetString());
        Assert.Equal("/api/records/echo", json.GetProperty("path").GetString());
    }

    private static async Task<JsonElement> ReadJsonAsync(HttpResponseMessage response, CancellationToken cancellationToken) =>
        await response.Content.ReadFromJsonAsync<JsonElement>(cancellationToken);
}
