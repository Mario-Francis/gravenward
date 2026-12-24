# The gateway image (NFR-5): non-root, and it runs with a read-only root file system, the audit folder being the only
# place it writes. The gravenward CLI is in the same image, at /app/cli. From the repository root:
#
#   docker build -t gravenward .
#   docker build --target certs -t gravenward-certs .
#
# Optional build arguments, as CI passes them: GRAVENWARD_VERSION, GRAVENWARD_COMMIT (a 12 to 40 character commit
# hash) and GRAVENWARD_BUILD_DATE (yyyy-MM-ddTHH:mm:ssZ). They go into --version and gateway_start (OPS-5) and the
# image labels; without them the build is 0.1.0, commit unknown, built now.
#
# Both images are pinned by tag and by the digest of their multi-platform index, and move together: the SDK image is
# the one that ships the runtime of the base image (SDK 10.0.405 with runtime 10.0.16; global.json allows any 10.0
# SDK from 10.0.100 up). The samples' Dockerfiles use the same two. Each FROM line names its image in full, not
# through a build argument, so that Dependabot can read and update it (T25); its monthly pull request, with minor and
# patch updates grouped, moves both images of a Dockerfile together.

# The build runs on the builder's own platform: the output is portable IL, the same for every target platform.
FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:10.0.405-noble@sha256:20ea3ff66cb468380b277c332b64cf816a385e44179a11f43fbd9385de4b0f60 AS build
WORKDIR /src

# Restore first, from the project files only, so that a source change reuses this layer.
COPY global.json nuget.config Directory.Build.props Directory.Packages.props ./
COPY src/Gravenward.Core/Gravenward.Core.csproj src/Gravenward.Core/
COPY src/Gravenward.Audit/Gravenward.Audit.csproj src/Gravenward.Audit/
COPY src/Gravenward.Gateway/Gravenward.Gateway.csproj src/Gravenward.Gateway/
COPY src/Gravenward.Cli/Gravenward.Cli.csproj src/Gravenward.Cli/
COPY tests/tools/Gravenward.DemoCerts/Gravenward.DemoCerts.csproj tests/tools/Gravenward.DemoCerts/
RUN dotnet restore src/Gravenward.Gateway/Gravenward.Gateway.csproj \
    && dotnet restore src/Gravenward.Cli/Gravenward.Cli.csproj \
    && dotnet restore tests/tools/Gravenward.DemoCerts/Gravenward.DemoCerts.csproj

COPY .editorconfig ./
COPY src/ src/
COPY tests/shared/TestCertificates.cs tests/shared/
COPY tests/tools/Gravenward.DemoCerts/ tests/tools/Gravenward.DemoCerts/

ARG GRAVENWARD_VERSION=
ARG GRAVENWARD_COMMIT=
ARG GRAVENWARD_BUILD_DATE=
# Framework-dependent and portable (no runtime identifier, no native launcher). The property names are those of
# src/Gravenward.Core/Gravenward.Core.csproj; a version or commit that is not given keeps that file's default. The
# build date is always passed, taken once here when not given, so that the gateway and the CLI report the same one.
RUN set -eu; \
    build_date="${GRAVENWARD_BUILD_DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"; \
    props="-p:UseAppHost=false -p:GravenwardBuildDate=$build_date"; \
    if [ -n "$GRAVENWARD_VERSION" ]; then props="$props -p:Version=$GRAVENWARD_VERSION"; fi; \
    if [ -n "$GRAVENWARD_COMMIT" ]; then props="$props -p:GravenwardCommit=$GRAVENWARD_COMMIT"; fi; \
    dotnet publish src/Gravenward.Gateway/Gravenward.Gateway.csproj -c Release --no-restore -o /out/app $props; \
    dotnet publish src/Gravenward.Cli/Gravenward.Cli.csproj -c Release --no-restore -o /out/cli $props; \
    dotnet publish tests/tools/Gravenward.DemoCerts/Gravenward.DemoCerts.csproj -c Release --no-restore \
        -o /out/certs $props

# Folders for the runtime images, which have no shell to make them. Each folder the app user is to own is copied as
# the content of its parent, with --chown, after the parent itself was copied empty and so belongs to root.
RUN install -d -m 0755 /out/empty /out/certs-state/ca /out/certs-state/tls \
    && install -d -m 0750 /out/gateway-state/audit

# The certs service of deploy/compose (tests/tools/Gravenward.DemoCerts): the throwaway CA of the demo (RTE-7).
# /certs/ca and /certs/tls belong to the app user, so that the empty named volumes Compose mounts there take that
# owner, and the tool runs as that user, the same user as LegacyPermits, which then can read the key it writes.
FROM mcr.microsoft.com/dotnet/aspnet:10.0.16-noble-chiseled@sha256:b0d2fb5222beaf8dd6501192a8cafbef42a04fcfcc72602ecd4c4e756aacc2fb AS certs
COPY --from=build /out/certs/ /app/
COPY --from=build /out/empty/ /certs/
COPY --from=build --chown=1654:1654 /out/certs-state/ /certs/
USER 1654:1654
ENV DOTNET_EnableDiagnostics=0
ENTRYPOINT ["dotnet", "/app/Gravenward.DemoCerts.dll"]
CMD ["/certs/ca", "/certs/tls", "legacy-permits"]

# The gateway, the default target. Its files belong to root and cannot be changed by the app user (UID 1654), which
# owns only the audit folder, /var/lib/gravenward/audit (section 8's default GRAVENWARD_AUDIT_DIR). Mount a volume
# there; without one, a read-only root file system leaves the gateway not ready (AUD-9). There is no VOLUME, so no
# anonymous volume is made by accident, and no HEALTHCHECK: the image has no shell or HTTP client, and platforms probe
# /healthz/live and /healthz/ready on port 8081 themselves (OPS-2).
FROM mcr.microsoft.com/dotnet/aspnet:10.0.16-noble-chiseled@sha256:b0d2fb5222beaf8dd6501192a8cafbef42a04fcfcc72602ecd4c4e756aacc2fb AS gateway
ARG GRAVENWARD_VERSION=
ARG GRAVENWARD_COMMIT=
LABEL org.opencontainers.image.title="gravenward" \
      org.opencontainers.image.description="A gateway with per-operation access rules and a hash-linked audit log" \
      org.opencontainers.image.source="https://github.com/Mario-Francis/gravenward" \
      org.opencontainers.image.revision="${GRAVENWARD_COMMIT}" \
      org.opencontainers.image.version="${GRAVENWARD_VERSION}" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/app/ /app/
COPY --from=build /out/cli/ /app/cli/
# Only the audit folder belongs to the app user, not its parent.
COPY --from=build /out/empty/ /var/lib/gravenward/
COPY --from=build --chown=1654:1654 /out/gateway-state/ /var/lib/gravenward/
USER 1654:1654
# No diagnostics IPC socket (it would need a writable /tmp) and no debugger or profiler attach.
ENV DOTNET_EnableDiagnostics=0
# The main port (GRAVENWARD_LISTEN) and the health port (GRAVENWARD_HEALTH_LISTEN).
EXPOSE 8080 8081
ENTRYPOINT ["dotnet", "/app/Gravenward.Gateway.dll"]
