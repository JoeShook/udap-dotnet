#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Duende.IdentityServer.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Udap.UI.Services;

namespace Udap.UI.AspNetIdentity;

public static class UdapAspNetIdentityServiceCollectionExtensions
{
    /// <summary>
    /// Signs Udap.UI users in against ASP.NET Core Identity, stored in <see cref="UdapIdentityDbContext"/>.
    /// Replaces the <see cref="IUdapUserStore"/> and IdentityServer's <see cref="IProfileService"/>, so call it
    /// instead of <c>AddTestUsers</c>. It can be called before or after <c>AddUdapUI</c> and
    /// <c>AddIdentityServer</c>.
    /// </summary>
    /// <param name="services"></param>
    /// <param name="configureDbContext">The database provider and connection, for example <c>b => b.UseNpgsql(...)</c>.</param>
    /// <param name="configureIdentity">Password, lockout and user rules.</param>
    public static IdentityBuilder AddUdapAspNetIdentity(
        this IServiceCollection services,
        Action<DbContextOptionsBuilder> configureDbContext,
        Action<IdentityOptions>? configureIdentity = null)
    {
        services.AddDbContext<UdapIdentityDbContext>(configureDbContext);

        return services.AddUdapAspNetIdentity<IdentityUser, UdapIdentityDbContext>(configureIdentity);
    }

    /// <summary>
    /// The same as <see cref="AddUdapAspNetIdentity(IServiceCollection,Action{DbContextOptionsBuilder},Action{IdentityOptions})"/>
    /// for a host with its own user type and context. The host registers <typeparamref name="TContext"/> itself.
    /// </summary>
    /// <remarks>
    /// Only Identity's user and password services are added (<c>AddIdentityCore</c>). Identity's own cookies and
    /// sign-in manager are not: Udap.UI issues the IdentityServer session cookie.
    /// </remarks>
    public static IdentityBuilder AddUdapAspNetIdentity<TUser, TContext>(
        this IServiceCollection services,
        Action<IdentityOptions>? configureIdentity = null)
        where TUser : IdentityUser, new()
        where TContext : DbContext
    {
        var builder = services
            .AddIdentityCore<TUser>(options => configureIdentity?.Invoke(options))
            .AddEntityFrameworkStores<TContext>();

        services.RemoveAll<IUdapUserStore>();
        services.AddScoped<IUdapUserStore, AspNetIdentityUdapUserStore<TUser>>();

        services.RemoveAll<IProfileService>();
        services.AddScoped<IProfileService, UdapUserProfileService>();

        return builder;
    }
}
