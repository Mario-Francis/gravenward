# Build from the repo root:
#   docker build -f samples/LegacyPermits/Dockerfile -t legacy-permits .
# The same SDK and runtime images, tag and digest, as the root Dockerfile; move them together.
ARG SDK_IMAGE=mcr.microsoft.com/dotnet/sdk:10.0.405-noble
ARG SDK_DIGEST=sha256:75e4e163eab3277548a21815b44d3ac4aef3ecfd86150ab7543ba9074555dc2e
ARG RUNTIME_IMAGE=mcr.microsoft.com/dotnet/aspnet:10.0.16-noble-chiseled
ARG RUNTIME_DIGEST=sha256:b0d2fb5222beaf8dd6501192a8cafbef42a04fcfcc72602ecd4c4e756aacc2fb

FROM --platform=$BUILDPLATFORM ${SDK_IMAGE}@${SDK_DIGEST} AS build
WORKDIR /src
COPY global.json nuget.config Directory.Build.props Directory.Packages.props .editorconfig ./
COPY samples/LegacyPermits/ samples/LegacyPermits/
RUN dotnet publish samples/LegacyPermits/LegacyPermits.csproj -c Release -p:UseAppHost=false -o /app

FROM ${RUNTIME_IMAGE}@${RUNTIME_DIGEST} AS runtime
WORKDIR /app
COPY --from=build /app ./
USER $APP_UID
# HTTP on 8080. HTTPS on 8443 only when LEGACY_PERMITS_HTTPS_CERT and LEGACY_PERMITS_HTTPS_KEY name mounted PEM files;
# no certificate is built into the image (see README.md).
EXPOSE 8080 8443
ENTRYPOINT ["dotnet", "LegacyPermits.dll"]
