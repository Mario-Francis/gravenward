# Support

## Questions and bugs

Ask questions and report bugs in [GitHub issues](https://github.com/Mario-Francis/gravenward/issues). Search the open and closed issues first. For a bug, give the version (the line `gravenward --version` prints, or the image digest), the steps to reproduce, a trimmed policy file with fake IDs if the policy matters, and what happened and what you expected. Never post a token, password, secret or personal data in an issue.

Report a security vulnerability through [SECURITY.md](SECURITY.md), never in an issue.

## Supported versions

Security fixes are made for the latest v0 minor release only (REL-7). Older v0 minor releases get none. The table is in [SECURITY.md](SECURITY.md#supported-versions).

## Dependency updates

Dependabot (`.github/dependabot.yml`) opens version update pull requests monthly for the NuGet packages, the images in the Dockerfiles and the Compose file, the GitHub Actions and the pinned Python packages. Security updates for vulnerable dependencies come as Dependabot finds them, apart from the monthly schedule.

## Response times

There is no promised response time for issues or pull requests. The one target is the one in [SECURITY.md](SECURITY.md): to acknowledge a vulnerability report within 7 days (REL-4).
