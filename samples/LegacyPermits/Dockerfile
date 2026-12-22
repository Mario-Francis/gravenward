# Build from the repo root:
#   docker build -f samples/LegacyPermits/Dockerfile -t legacy-permits .
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY global.json nuget.config Directory.Build.props Directory.Packages.props .editorconfig ./
COPY samples/LegacyPermits/ samples/LegacyPermits/
RUN dotnet publish samples/LegacyPermits/LegacyPermits.csproj -c Release -o /app

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
WORKDIR /app
COPY --from=build /app ./
USER $APP_UID
# HTTP on 8080. HTTPS on 8443 only when LEGACY_PERMITS_HTTPS_CERT and LEGACY_PERMITS_HTTPS_KEY name mounted PEM files;
# no certificate is built into the image (see README.md).
EXPOSE 8080 8443
ENTRYPOINT ["dotnet", "LegacyPermits.dll"]
