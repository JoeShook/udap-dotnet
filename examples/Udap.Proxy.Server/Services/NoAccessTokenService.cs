namespace Udap.Proxy.Server.Services;

/// <summary>
/// No backend credential: for a FHIR backend that needs none, such as a local fhir-candle test server.
/// Selected with FhirBackend:Authentication = None.
/// </summary>
public class NoAccessTokenService : IAccessTokenService
{
    public Task<string?> ResolveAccessTokenAsync(
        ILogger logger,
        CancellationToken cancellationToken = default)
    {
        return Task.FromResult<string?>(null);
    }
}
