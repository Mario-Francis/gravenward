# Build context is the repo root:
#   docker build -f samples/LegacyRecords/Dockerfile -t legacy-records .
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY global.json nuget.config Directory.Build.props Directory.Packages.props .editorconfig ./
COPY samples/LegacyRecords/ samples/LegacyRecords/
RUN dotnet publish samples/LegacyRecords/LegacyRecords.csproj -c Release -o /app

FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=build /app ./
USER $APP_UID
EXPOSE 8080
ENTRYPOINT ["dotnet", "LegacyRecords.dll"]
