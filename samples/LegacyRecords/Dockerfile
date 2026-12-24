# Build from the repo root:
#   docker build -f samples/LegacyRecords/Dockerfile -t legacy-records .
# The same SDK and runtime images, tag and digest, as the root Dockerfile; move them together.
ARG SDK_IMAGE=mcr.microsoft.com/dotnet/sdk:10.0.405-noble
ARG SDK_DIGEST=sha256:75e4e163eab3277548a21815b44d3ac4aef3ecfd86150ab7543ba9074555dc2e
ARG RUNTIME_IMAGE=mcr.microsoft.com/dotnet/aspnet:10.0.16-noble-chiseled
ARG RUNTIME_DIGEST=sha256:b0d2fb5222beaf8dd6501192a8cafbef42a04fcfcc72602ecd4c4e756aacc2fb

FROM --platform=$BUILDPLATFORM ${SDK_IMAGE}@${SDK_DIGEST} AS build
WORKDIR /src
COPY global.json nuget.config Directory.Build.props Directory.Packages.props .editorconfig ./
COPY samples/LegacyRecords/ samples/LegacyRecords/
RUN dotnet publish samples/LegacyRecords/LegacyRecords.csproj -c Release -p:UseAppHost=false -o /app

FROM ${RUNTIME_IMAGE}@${RUNTIME_DIGEST}
WORKDIR /app
COPY --from=build /app ./
USER $APP_UID
EXPOSE 8080
ENTRYPOINT ["dotnet", "LegacyRecords.dll"]
