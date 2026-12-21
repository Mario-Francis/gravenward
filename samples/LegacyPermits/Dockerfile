# Sample older SOAP system. Build from the repo root:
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
EXPOSE 8080
ENTRYPOINT ["dotnet", "LegacyPermits.dll"]
