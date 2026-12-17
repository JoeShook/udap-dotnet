#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Udap.Auth.Server.Admin.Mappers;
using Udap.Auth.Server.Admin.Services.DataBase;
using Udap.Auth.Server.Admin.ViewModel;
using Udap.Server.Storage;
using Udap.Server.Storage.DbContexts;
using Udap.Server.Storage.Mappers;

namespace Udap.Auth.Server.Admin.Services
{
    /// <summary>
    /// What the pages read and write, called in process. Every call runs in its own service scope, so it gets
    /// a fresh DbContext: a Blazor Server circuit lives for as long as the browser tab, far too long to share one.
    /// </summary>
    public class AdminDataService
    {
        private readonly IServiceScopeFactory _scopeFactory;

        public AdminDataService(IServiceScopeFactory scopeFactory)
        {
            _scopeFactory = scopeFactory;
        }

        public Task<ICollection<Community>> GetCommunities(CancellationToken token = default) =>
            Run<ICommunityService, ICollection<Community>>(async service =>
                (await service.Get(token)).Select(entity => entity.ToModel()).ToViewModels());

        public Task<Community> Save(Community communityView, CancellationToken token = default) =>
            Run<ICommunityService, Community>(async service =>
                (await service.Add(communityView.ToModel().ToEntity(), token)).ToModel().ToViewModel());

        public Task Update(Community communityView, CancellationToken token = default) =>
            Run<ICommunityService>(service => service.Update(communityView.ToModel().ToEntity(), token));

        public Task<bool> DeleteCommunity(long communityId, CancellationToken token = default) =>
            Run<ICommunityService, bool>(service => service.Delete((int)communityId, token));

        public Task<Anchor> Save(Anchor anchorView, CancellationToken token = default) =>
            Run<IAnchorService, Anchor>(async service =>
                (await service.Add(anchorView.ToModel().ToEntity(), token)).ToModel().ToViewModel());

        public Task Update(Anchor anchorView, CancellationToken token = default) =>
            Run<IAnchorService>(service => service.Update(anchorView.ToModel().ToEntity(), token));

        public Task<bool> DeleteAnchor(long anchorId, CancellationToken token = default) =>
            Run<IAnchorService, bool>(service => service.Delete(anchorId, token));

        public Task<IntermediateCertificate> Save(IntermediateCertificate intermediateView, CancellationToken token = default) =>
            Run<IIntermediateCertificateService, IntermediateCertificate>(async service =>
                (await service.Add(intermediateView.ToModel().ToEntity(), token)).ToModel().ToViewModel());

        public Task Update(IntermediateCertificate intermediateView, CancellationToken token = default) =>
            Run<IIntermediateCertificateService>(service => service.Update(intermediateView.ToModel().ToEntity(), token));

        public Task<bool> DeleteIntermediateCertificate(long intermediateId, CancellationToken token = default) =>
            Run<IIntermediateCertificateService, bool>(service => service.Delete(intermediateId, token));

        /// <summary>
        /// Row counts and where the data lives. A table that cannot be read (a database a migration behind,
        /// say) leaves its count empty and its reason in <see cref="Overview.Problems"/>, not a failed page.
        /// </summary>
        public Task<Overview> GetOverview(CancellationToken token = default) =>
            Run<UdapDbContext, Overview>(async db =>
            {
                var problems = new List<string>();

                async Task<int?> Count<T>(string table, IQueryable<T> rows)
                {
                    try
                    {
                        return await rows.CountAsync(token);
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        problems.Add($"{table}: {ex.GetBaseException().Message}");
                        return null;
                    }
                }

                // The connection's host and database name only: never the connection string or its password.
                var connection = db.Database.GetDbConnection();

                return new Overview
                {
                    DatabaseProvider = db.Database.ProviderName ?? "unknown",
                    DatabaseHost = connection.DataSource,
                    DatabaseName = connection.Database,
                    Communities = await Count("Communities", db.Communities),
                    Anchors = await Count("Anchors", db.Anchors),
                    Intermediates = await Count("Intermediates", db.IntermediateCertificates),
                    Clients = await Count("Clients", db.Clients),
                    TieredClients = await Count("Tiered clients", db.TieredClients),
                    Problems = problems
                };
            });

        /// <summary>
        /// The clients registered with the auth server, from IdentityServer's client tables, each with the
        /// certificates it has registered with. Secrets are not read.
        /// </summary>
        public Task<List<RegisteredClient>> GetClients(CancellationToken token = default) =>
            Run<UdapDbContext, List<RegisteredClient>>(async db =>
            {
                // Only the columns shown: the client tables belong to IdentityServer, and a database a version
                // behind lacks its newest columns.
                var clients = await db.Clients
                    .AsNoTracking()
                    .AsSplitQuery()
                    .OrderBy(c => c.ClientName)
                    .Select(c => new
                    {
                        c.ClientId,
                        c.ClientName,
                        c.Enabled,
                        c.Created,
                        c.LastAccessed,
                        GrantTypes = c.AllowedGrantTypes.Select(g => g.GrantType).ToList(),
                        Scopes = c.AllowedScopes.Select(s => s.Scope).ToList(),
                        RedirectUris = c.RedirectUris.Select(r => r.RedirectUri).ToList(),
                        Properties = c.Properties.Select(p => new { p.Key, p.Value }).ToList()
                    })
                    .ToListAsync(token);

                var communities = await db.Communities
                    .AsNoTracking()
                    .ToDictionaryAsync(c => c.Id.ToString(), c => c.Name, token);

                // Databases from before the certificate table existed have none; the clients still list.
                var certificates = new List<Udap.Server.Storage.Entities.ClientCertificate>();
                string? certificateProblem = null;
                try
                {
                    certificates = await db.ClientCertificates.AsNoTracking().ToListAsync(token);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    certificateProblem = ex.GetBaseException().Message;
                }

                var certificatesByClient = certificates.ToLookup(c => c.ClientId);

                return clients.Select(client =>
                {
                    string? Property(string key) => client.Properties.FirstOrDefault(p => p.Key == key)?.Value;

                    var communityId = Property(UdapServerConstants.ClientPropertyConstants.CommunityId);

                    return new RegisteredClient
                    {
                        ClientId = client.ClientId,
                        ClientName = client.ClientName,
                        Enabled = client.Enabled,
                        Created = client.Created,
                        LastAccessed = client.LastAccessed,
                        Issuer = Property(UdapServerConstants.ClientPropertyConstants.Issuer),
                        Community = communityId != null && communities.TryGetValue(communityId, out var name)
                            ? name
                            : communityId,
                        GrantTypes = client.GrantTypes.Order().ToList(),
                        Scopes = client.Scopes.Order().ToList(),
                        RedirectUris = client.RedirectUris.Order().ToList(),
                        Properties = client.Properties
                            .OrderBy(p => p.Key)
                            .Select(p => new KeyValuePair<string, string>(p.Key, p.Value))
                            .ToList(),
                        Certificates = certificatesByClient[client.ClientId]
                            .OrderByDescending(c => c.IsCurrent)
                            .ThenByDescending(c => c.CreatedUtc)
                            .Select(c => new RegisteredClientCertificate
                            {
                                Subject = c.Subject,
                                Issuer = c.Issuer,
                                Thumbprint = c.Thumbprint,
                                KeyAlgorithm = c.KeyAlgorithm,
                                NotBefore = c.NotBefore,
                                NotAfter = c.NotAfter,
                                IsCurrent = c.IsCurrent,
                                RetiredUtc = c.RetiredUtc
                            })
                            .ToList(),
                        CertificateProblem = certificateProblem
                    };
                }).ToList();
            });

        /// <summary>
        /// The registrations this auth server holds at upstream identity providers (Tiered OAuth).
        /// </summary>
        public Task<List<TieredClientRegistration>> GetTieredClients(CancellationToken token = default) =>
            Run<UdapDbContext, List<TieredClientRegistration>>(async db =>
            {
                var communities = await db.Communities
                    .AsNoTracking()
                    .ToDictionaryAsync(c => c.Id, c => c.Name, token);

                var tieredClients = await db.TieredClients
                    .AsNoTracking()
                    .OrderBy(t => t.IdPBaseUrl)
                    .ToListAsync(token);

                return tieredClients.Select(t => new TieredClientRegistration
                {
                    ClientName = t.ClientName,
                    ClientId = t.ClientId,
                    IdPBaseUrl = t.IdPBaseUrl,
                    RedirectUri = t.RedirectUri,
                    ClientUriSan = t.ClientUriSan,
                    Community = communities.TryGetValue(t.CommunityId, out var name) ? name : t.CommunityId.ToString(),
                    Enabled = t.Enabled,
                    TokenEndpoint = t.TokenEndpoint
                }).ToList();
            });

        private async Task<TResult> Run<TService, TResult>(Func<TService, Task<TResult>> work) where TService : notnull
        {
            await using var scope = _scopeFactory.CreateAsyncScope();

            return await work(scope.ServiceProvider.GetRequiredService<TService>());
        }

        private async Task Run<TService>(Func<TService, Task> work) where TService : notnull
        {
            await using var scope = _scopeFactory.CreateAsyncScope();

            await work(scope.ServiceProvider.GetRequiredService<TService>());
        }
    }
}
