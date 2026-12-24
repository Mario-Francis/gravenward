# Gravenward

Gravenward is a gateway that sits in front of older HTTP and SOAP systems. For each request it checks the caller's sign-in token, applies per-operation access rules from a YAML policy file (deny by default), and writes the decision to a hash-linked audit log before forwarding.

**Status:** early development toward v0.1.0. Nothing here is ready to use yet.

## Documents

- [Requirements](docs/requirements.md) (source of truth)
- [Build plan](docs/build-plan.md)
- [Audit log format](docs/audit-format.md) (for writers of verifiers, with test vectors)
- [Security tests](docs/security-tests.md) (every TST-6 case by ID, with its tests)
- [NIST SP 800-53 control mapping](controls/README.md) (to help with your own assessment; using Gravenward does not by itself make a system compliant)
- [Agent rules](AGENTS.md)

## Building

Requires the .NET 10 SDK.

```sh
dotnet build Gravenward.slnx
dotnet test --solution Gravenward.slnx
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
