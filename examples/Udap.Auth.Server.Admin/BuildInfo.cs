#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Reflection;

namespace Udap.Auth.Server.Admin;

/// <summary>
/// The versions of this app and of the Udap.Server library it runs on, for the overview page and
/// <c>GET /version</c>. A deploy sets the app's version from its deploy tag (cloudbuild.yaml passes TAG_NAME
/// to Dockerfile.gcp, which publishes with it as the Version).
/// </summary>
internal static class BuildInfo
{
    public static string Version { get; } = Of(typeof(BuildInfo).Assembly);

    public static string UdapVersion { get; } = Of(typeof(global::Udap.Server.Storage.DbContexts.UdapDbContext).Assembly);

    /// <summary>
    /// Maps <c>GET /version</c>, the one anonymous endpoint: nothing but version numbers, so a deploy can be
    /// checked without signing in.
    /// </summary>
    public static void MapVersion(this WebApplication app) =>
        app.MapGet("/version", () => Results.Json(new
            {
                server = "Udap.Auth.Server.Admin",
                version = Version,
                udapServer = UdapVersion
            }))
            .AllowAnonymous();

    private static string Of(Assembly assembly) =>
        assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0]
        ?? assembly.GetName().Version?.ToString()
        ?? "unknown";
}
