# Build from the repo root:
#   docker build -f samples/LegacyPermits/Dockerfile -t legacy-permits .
# The same SDK and runtime images, tag and digest, as the root Dockerfile; move them together. Each FROM line names
# its image in full, so that Dependabot can update it (T25).
FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:10.0.405-noble@sha256:20ea3ff66cb468380b277c332b64cf816a385e44179a11f43fbd9385de4b0f60 AS build
WORKDIR /src
COPY global.json nuget.config Directory.Build.props Directory.Packages.props .editorconfig ./
COPY samples/LegacyPermits/ samples/LegacyPermits/
RUN dotnet publish samples/LegacyPermits/LegacyPermits.csproj -c Release -p:UseAppHost=false -o /app

FROM mcr.microsoft.com/dotnet/aspnet:10.0.16-noble-chiseled@sha256:b0d2fb5222beaf8dd6501192a8cafbef42a04fcfcc72602ecd4c4e756aacc2fb AS runtime
WORKDIR /app
COPY --from=build /app ./
USER $APP_UID
# HTTP on 8080. HTTPS on 8443 only when LEGACY_PERMITS_HTTPS_CERT and LEGACY_PERMITS_HTTPS_KEY name mounted PEM files;
# no certificate is built into the image (see README.md).
EXPOSE 8080 8443
ENTRYPOINT ["dotnet", "LegacyPermits.dll"]
