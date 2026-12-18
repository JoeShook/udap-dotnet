# Builds from this folder alone (docker build -t udap-auth-admin .): with GCPDeploy=true the project restores
# the Udap.* libraries from nuget.org instead of the projects in this repository.

# Ubuntu 26.04, not the default image (24.04): post-quantum keys (ML-DSA, ML-KEM, SLH-DSA) need OpenSSL 3.5,
# and 24.04 has 3.0.
FROM mcr.microsoft.com/dotnet/aspnet:10.0-resolute AS base
WORKDIR /app
EXPOSE 8080

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
ENV GCPDeploy=true

COPY ["Udap.Auth.Server.Admin.csproj", "."]
RUN dotnet restore "Udap.Auth.Server.Admin.csproj"
COPY . .

RUN dotnet build "Udap.Auth.Server.Admin.csproj" -c Release -o /app/build

FROM build AS publish
RUN dotnet publish "Udap.Auth.Server.Admin.csproj" -c Release -o /app/publish /p:UseAppHost=false

FROM base AS final
WORKDIR /app
COPY --from=publish /app/publish .
ENV ASPNETCORE_URLS=http://*:8080

ENTRYPOINT ["dotnet", "Udap.Auth.Server.Admin.dll"]
