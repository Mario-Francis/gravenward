# Build from the repo root:
#   docker build -f samples/LegacyRecords/Dockerfile -t legacy-records .
# The same SDK and runtime images, tag and digest, as the root Dockerfile; move them together. Each FROM line names
# its image in full, so that Dependabot can update it (T25).
FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:10.0.405-noble@sha256:75e4e163eab3277548a21815b44d3ac4aef3ecfd86150ab7543ba9074555dc2e AS build
WORKDIR /src
COPY global.json nuget.config Directory.Build.props Directory.Packages.props .editorconfig ./
COPY samples/LegacyRecords/ samples/LegacyRecords/
RUN dotnet publish samples/LegacyRecords/LegacyRecords.csproj -c Release -p:UseAppHost=false -o /app

FROM mcr.microsoft.com/dotnet/aspnet:10.0.16-noble-chiseled@sha256:b0d2fb5222beaf8dd6501192a8cafbef42a04fcfcc72602ecd4c4e756aacc2fb
WORKDIR /app
COPY --from=build /app ./
USER $APP_UID
EXPOSE 8080
ENTRYPOINT ["dotnet", "LegacyRecords.dll"]
