#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace Udap.UI.AspNetIdentity;

/// <summary>
/// The ASP.NET Core Identity tables (users, their claims and external logins, roles) for a server that signs users
/// in through Udap.UI. It has the default Identity schema and <see cref="IdentityUser"/>; a host that needs its
/// own user type or context uses <see cref="UdapAspNetIdentityServiceCollectionExtensions.AddUdapAspNetIdentity{TUser,TContext}"/>.
/// </summary>
public class UdapIdentityDbContext : IdentityDbContext<IdentityUser>
{
    public UdapIdentityDbContext(DbContextOptions<UdapIdentityDbContext> options) : base(options)
    {
    }
}
