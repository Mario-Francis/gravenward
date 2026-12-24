# Security policy

## Reporting a vulnerability

Report a vulnerability only through GitHub private vulnerability reporting: on the repository's **Security** tab, choose **Report a vulnerability**, or go straight to <https://github.com/Mario-Francis/gravenward/security/advisories/new>. Only you and the repository's maintainers can see the report.

Never report a vulnerability in a public issue or pull request, because that makes it public before a fix exists.

The target is to acknowledge every report within 7 days (REL-4).

## What to include

- The version: the line `gravenward --version` prints (it names the version, commit and build date), the image digest, or the commit you built from.
- The part affected, for example the gateway's request checks, token validation, the audit writer, `gravenward verify`, `gravenward policy test`, the container image, the Compose demo or the Azure template.
- Steps to reproduce: the smallest policy file and request that show the problem, and the settings you ran with.
- What happened and what you expected, for example a request that was forwarded although the policy denies it, a change to the audit log that `gravenward verify` does not report, or token text in a log.
- What you think an attacker could do with it.

Do not put real tokens, passwords, secrets or personal data in a report. Use throwaway values, like those of the Compose demo. What the gateway is designed to protect against, and what it is not, is in the [threat model](docs/threat-model.md).

## Supported versions

Security fixes are made for the latest v0 minor release only (REL-7):

| Version | Security fixes |
|---|---|
| The latest v0 minor release | Yes |
| Older v0 minor releases | No |

[SUPPORT.md](SUPPORT.md) describes what else is supported, including dependency updates.

## Verifying a release

Release images in GitHub Container Registry are signed with Sigstore cosign keyless signing by the release workflow, and each platform's CycloneDX SBOM is attested to its image and attached to the GitHub release (REL-2, REL-3). The `cosign verify` and `cosign verify-attestation` commands, and how to pin them to a release's tag and commit, are in [docs/deploy.md](docs/deploy.md#releases). Deploy the image by digest.
