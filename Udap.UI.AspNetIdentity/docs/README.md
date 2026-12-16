# Udap.UI.AspNetIdentity

![UDAP logo](https://avatars.githubusercontent.com/u/77421324?s=48&v=4)

## 📦 Nuget Package: [Udap.UI.AspNetIdentity](https://www.nuget.org/packages/Udap.UI.AspNetIdentity)

Signs the users of the `Udap.UI` pages in against ASP.NET Core Identity instead of Duende's in-memory
`TestUsers`. Passwords are hashed and users live in your database.

Include this package in a server that already uses `Udap.Server` and `Udap.UI`.

## Use

```csharp
builder.Services.AddUdapUI();

// Instead of .AddTestUsers(...) on the IdentityServer builder.
builder.Services.AddUdapAspNetIdentity(b => b.UseNpgsql(connectionString));
```

`AddUdapAspNetIdentity` registers:

| Service | What it does |
|---|---|
| `UdapIdentityDbContext` | The default ASP.NET Core Identity tables (`AspNetUsers`, `AspNetUserClaims`, `AspNetUserLogins`...). |
| `IUdapUserStore` | Password sign-in, lockout, and external (Tiered OAuth) users, over `UserManager<IdentityUser>`. |
| `IProfileService` | IdentityServer's source of user claims for tokens and the userinfo endpoint. |

The user's Identity id is the `sub` claim. The user's Identity claims are the claims in tokens.

It returns the `IdentityBuilder`, so password rules, token providers and the like chain as usual. Only
Identity's user and password services are added (`AddIdentityCore`): Udap.UI keeps issuing the
IdentityServer session cookie.

### Your own user type or context

```csharp
builder.Services.AddDbContext<MyDbContext>(b => b.UseSqlServer(connectionString));
builder.Services.AddUdapAspNetIdentity<MyUser, MyDbContext>();
```

`MyUser` derives from `IdentityUser`.

## Database

Create the tables with an EF Core migration for `UdapIdentityDbContext` in your own migrations assembly.
The udap-dotnet repository carries one for PostgreSQL and one for SQL Server, with an idempotent script
of each (`migrations/UdapDb.Postgres/Migrations/IdentityDb.sql`,
`migrations/UdapDb.SqlServer/Migrations/IdentityDb.sql`).

## Test users

For an example or development server, keep a `TestUser` list and copy it into the database at startup:

```csharp
await app.Services.SeedUdapTestUsersAsync(TestUsers.Users);
```

Users that already exist are left alone, and each user keeps `SubjectId` as its id, so `sub` does not
change when a server moves from `AddTestUsers` to this package. A failure, such as missing tables, is
logged and does not stop the server.
