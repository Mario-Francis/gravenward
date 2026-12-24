#!/usr/bin/env python3
"""Checks the compiled Azure template of deploy/azure against DEP-1 to DEP-4 (T21). Standard library only.

    bicep build deploy/azure/main.bicep --stdout > main.json
    bicep build-params deploy/azure/examples/<name>.bicepparam --stdout > <name>.json
    python3 -I scripts/check-azure-template.py main.json [--params <name>.json]...

main.json is the ARM template that `bicep build` prints; each --params file is what `bicep build-params --stdout`
prints for one example. The checks read the template as compiled, so they hold whatever the Bicep source looks like:
DEP-2 (Single revision mode, exactly one replica, no scale rules, termination grace period 60 s), the ingress
(external, HTTPS only, port 8080, no other port), the probes on the health port 8081 (OPS-2), the audit share (SMB,
mounted read-write for the image's user, never nobrl or nostrictsync), GRAVENWARD_TRUSTED_PROXIES set and
GRAVENWARD_ALLOW_HTTP_ISSUERS set nowhere (DEP-3), the image refused without a digest and the policy refused with an
empty upstreamUrl or a {{upstream_url}} left (DEP-4), the storage account, file service, Key Vault and workspace
settings of docs/azure-secure-defaults.md, and stable API versions only, diagnosticSettings excepted. For each example:
an image by digest, both pending decisions stated, and an upstream URL.

Prints one line per failed check, then a count; exit 0 all passed, 1 some failed, 2 usage or input error.
"""

import json
import re
import sys

APP = "Microsoft.App/containerApps"
ENVIRONMENT = "Microsoft.App/managedEnvironments"
ENV_STORAGE = "Microsoft.App/managedEnvironments/storages"
STORAGE = "Microsoft.Storage/storageAccounts"
FILE_SERVICE = "Microsoft.Storage/storageAccounts/fileServices"
SHARE = "Microsoft.Storage/storageAccounts/fileServices/shares"
VAULT = "Microsoft.KeyVault/vaults"
WORKSPACE = "Microsoft.OperationalInsights/workspaces"
DEPLOYMENT = "Microsoft.Resources/deployments"
# No stable version of this type takes a resource scope or categoryGroup (README.md).
PREVIEW_ALLOWED = {"Microsoft.Insights/diagnosticSettings"}
PROBES = {
    "Startup": {"path": "/healthz/live", "periodSeconds": 3, "failureThreshold": 10},
    "Readiness": {"path": "/healthz/ready", "periodSeconds": 5, "failureThreshold": 3},
    "Liveness": {"path": "/healthz/live", "periodSeconds": 10, "failureThreshold": 3},
}
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
VARIABLE_REF = re.compile(r"^\[variables\('([A-Za-z0-9_]+)'\)\]$")


class Checks:
    def __init__(self):
        self.failed = []
        self.count = 0

    def check(self, ok, what):
        self.count += 1
        if not ok:
            self.failed.append(what)
        return ok

    def equal(self, actual, expected, what):
        return self.check(actual == expected, f"{what}: expected {json.dumps(expected)}, found {json.dumps(actual)}")


def resources_of(template):
    """The resources of one template, a list or, with languageVersion 2.0, an object keyed by symbolic name."""
    resources = template.get("resources", [])
    return list(resources.values()) if isinstance(resources, dict) else list(resources)


def walk(template, path="main"):
    """Every (template, resource, path) in the template and the templates of its nested deployments."""
    for resource in resources_of(template):
        yield template, resource, path
        if resource.get("type") == DEPLOYMENT:
            inner = resource.get("properties", {}).get("template")
            if isinstance(inner, dict):
                yield from walk(inner, f"{path}/{resource.get('name', '?')}")


def find(template, resource_type):
    """Resources of the type that the template deploys; existing resources it only refers to are left out."""
    return [(t, r, p) for t, r, p in walk(template) if r.get("type") == resource_type and not r.get("existing")]


def resolve(template, value):
    """A value as written, or, when it is only [variables('name')], that variable of its template."""
    match = VARIABLE_REF.match(value) if isinstance(value, str) else None
    return template.get("variables", {}).get(match.group(1), value) if match else value


def one(checks, template, resource_type):
    found = find(template, resource_type)
    if not checks.check(len(found) == 1, f"{resource_type}: expected exactly one, found {len(found)}"):
        return None
    return found[0]


def module_with(template, resource_type):
    """The module deployment in main whose own template declares the resource type."""
    for resource in resources_of(template):
        if resource.get("type") != DEPLOYMENT:
            continue
        inner = resource.get("properties", {}).get("template", {})
        if any(r.get("type") == resource_type for r in resources_of(inner)):
            return resource
    return None


def guarded_by(checks, template, module, parameter, needles, what):
    """The module parameter is a variable of main whose expression holds every needle and a fail()."""
    value = module.get("properties", {}).get("parameters", {}).get(parameter, {}).get("value")
    match = VARIABLE_REF.match(value) if isinstance(value, str) else None
    if not checks.check(match is not None, f"{what}: the gateway's {parameter} is not a checked variable ({value!r})"):
        return
    variables = template.get("variables", {})
    # The checked variable and the variables it reads, one level down (resolvedPolicy for checkedPolicy).
    expression = str(variables.get(match.group(1), ""))
    for name in re.findall(r"variables\('([A-Za-z0-9_]+)'\)", expression):
        expression += " " + str(variables.get(name, ""))
    checks.check("fail(" in expression, f"{what}: {match.group(1)} has no fail()")
    for needle in needles:
        checks.check(needle in expression, f"{what}: {match.group(1)} does not test {needle}")


def check_app(checks, template):
    found = one(checks, template, APP)
    if found is None:
        return
    app_template, app, _ = found
    props = app.get("properties", {})
    config = props.get("configuration", {})
    spec = props.get("template", {})
    scale = spec.get("scale", {})

    # DEP-2
    checks.equal(config.get("activeRevisionsMode"), "Single", "DEP-2 activeRevisionsMode")
    checks.equal(scale.get("minReplicas"), 1, "DEP-2 minReplicas")
    checks.equal(scale.get("maxReplicas"), 1, "DEP-2 maxReplicas")
    checks.check(not scale.get("rules"), f"DEP-2: scale rules must be absent or empty, found {scale.get('rules')!r}")
    checks.equal(spec.get("terminationGracePeriodSeconds"), 60, "DEP-2 terminationGracePeriodSeconds")

    # Ingress (DEP-3, OPS-2)
    ingress = config.get("ingress", {})
    checks.equal(ingress.get("external"), True, "ingress external")
    checks.equal(ingress.get("targetPort"), 8080, "ingress targetPort")
    checks.equal(ingress.get("transport"), "http", "ingress transport")
    checks.equal(ingress.get("allowInsecure"), False, "ingress allowInsecure")
    checks.check("additionalPortMappings" not in ingress, "ingress: additionalPortMappings must not be set")
    checks.check("exposedPort" not in ingress, "ingress: exposedPort must not be set")

    # Containers, probes and environment variables
    containers = spec.get("containers", [])
    if not checks.check(isinstance(containers, list) and len(containers) == 1, "expected exactly one container"):
        return
    container = containers[0]
    probes = container.get("probes", [])
    by_type = {p.get("type"): p for p in probes} if isinstance(probes, list) else {}
    checks.equal(sorted(by_type), sorted(PROBES), "probe types")
    for kind, expected in PROBES.items():
        probe = by_type.get(kind, {})
        http = probe.get("httpGet", {})
        checks.equal(http.get("port"), 8081, f"{kind} probe port")
        checks.equal(http.get("path"), expected["path"], f"{kind} probe path")
        checks.equal(probe.get("periodSeconds"), expected["periodSeconds"], f"{kind} probe periodSeconds")
        checks.equal(probe.get("failureThreshold"), expected["failureThreshold"], f"{kind} probe failureThreshold")

    env = {e.get("name"): e for e in container.get("env", [])} if isinstance(container.get("env"), list) else {}
    proxies = env.get("GRAVENWARD_TRUSTED_PROXIES", {}).get("value")
    checks.check(isinstance(proxies, str) and proxies != "", "DEP-3: GRAVENWARD_TRUSTED_PROXIES is not set")

    # The audit share and the config secrets
    volumes = {v.get("name"): v for v in spec.get("volumes", [])} if isinstance(spec.get("volumes"), list) else {}
    mounts = {m.get("volumeName"): m.get("mountPath") for m in container.get("volumeMounts", [])}
    audit = [v for v in volumes.values() if v.get("storageType") == "AzureFile"]
    checks.check(not any(v.get("storageType") == "NfsAzureFile" for v in volumes.values()), "the audit share must be SMB, not NFS")
    if checks.check(len(audit) == 1, f"expected one AzureFile volume, found {len(audit)}"):
        options = resolve(app_template, audit[0].get("mountOptions", ""))
        parts = [p.strip() for p in options.split(",")] if isinstance(options, str) else []
        for wanted in ("uid=1654", "gid=1654", "dir_mode=0750", "file_mode=0640"):
            checks.check(wanted in parts, f"audit mountOptions lack {wanted}: {options!r}")
        checks.equal(resolve(app_template, mounts.get(audit[0].get("name"))), "/var/lib/gravenward/audit",
                     "audit mount path")
    secret_volumes = [v for v in volumes.values() if v.get("storageType") == "Secret"]
    if checks.check(len(secret_volumes) == 1, f"expected one Secret volume, found {len(secret_volumes)}"):
        checks.equal(resolve(app_template, mounts.get(secret_volumes[0].get("name"))), "/etc/gravenward",
                     "secret volume mount path")
        checks.check("policy.yaml" in json.dumps(secret_volumes[0].get("secrets")), "the secret volume has no policy.yaml")


def check_environment(checks, template):
    found = one(checks, template, ENVIRONMENT)
    if found is not None:
        props = found[1].get("properties", {})
        checks.equal(props.get("peerTrafficConfiguration", {}).get("encryption", {}).get("enabled"), True,
                     "peerTrafficConfiguration.encryption.enabled")
        checks.equal(props.get("appLogsConfiguration", {}).get("destination"), "azure-monitor",
                     "appLogsConfiguration.destination")
        profiles = props.get("workloadProfiles", [])
        checks.check(isinstance(profiles, list) and any(p.get("workloadProfileType") == "Consumption" for p in profiles),
                     "the environment has no Consumption workload profile")
        otel = props.get("openTelemetryConfiguration", {})
        for signal in ("logsConfiguration", "tracesConfiguration"):
            checks.check("appInsights" in json.dumps(otel.get(signal)), f"openTelemetryConfiguration.{signal} lacks appInsights")
    found = one(checks, template, ENV_STORAGE)
    if found is not None:
        azure_file = found[1].get("properties", {}).get("azureFile")
        if checks.check(isinstance(azure_file, dict), "the environment storage is not azureFile (SMB)"):
            checks.equal(azure_file.get("accessMode"), "ReadWrite", "environment storage accessMode")
            key = str(azure_file.get("accountKey", ""))
            checks.check("listKeys(" in key and "parameters(" not in key,
                         "the environment storage key must come from listKeys(), never a parameter")


def check_storage(checks, template):
    found = one(checks, template, STORAGE)
    if found is not None:
        props = found[1].get("properties", {})
        for name, expected in (("supportsHttpsTrafficOnly", True), ("minimumTlsVersion", "TLS1_2"),
                               ("allowBlobPublicAccess", False), ("allowCrossTenantReplication", False),
                               ("isLocalUserEnabled", False)):
            checks.equal(props.get(name), expected, f"storage {name}")
        acls = props.get("networkAcls", {})
        checks.equal(acls.get("defaultAction"), "Deny", "storage networkAcls.defaultAction")
        checks.check(bool(acls.get("virtualNetworkRules")), "storage networkAcls has no subnet rule")
    found = one(checks, template, FILE_SERVICE)
    if found is not None:
        props = found[1].get("properties", {})
        smb = props.get("protocolSettings", {}).get("smb", {})
        checks.equal(smb.get("versions"), "SMB3.0;SMB3.1.1", "SMB versions")
        checks.equal(smb.get("channelEncryption"), "AES-128-GCM;AES-256-GCM", "SMB channelEncryption")
        retention = props.get("shareDeleteRetentionPolicy", {})
        checks.equal(retention.get("enabled"), True, "share soft delete")
        checks.equal(retention.get("days"), 14, "share soft delete days")
    found = one(checks, template, SHARE)
    if found is not None:
        checks.equal(found[1].get("properties", {}).get("enabledProtocols"), "SMB", "share enabledProtocols")


def check_vault_and_workspace(checks, template):
    found = one(checks, template, VAULT)
    if found is not None:
        props = found[1].get("properties", {})
        checks.equal(props.get("enableRbacAuthorization"), True, "Key Vault enableRbacAuthorization")
        checks.equal(props.get("enableSoftDelete"), True, "Key Vault enableSoftDelete")
        checks.equal(props.get("softDeleteRetentionInDays"), 90, "Key Vault softDeleteRetentionInDays")
        acls = props.get("networkAcls", {})
        checks.equal(acls.get("defaultAction"), "Deny", "Key Vault networkAcls.defaultAction")
        checks.check(bool(acls.get("virtualNetworkRules")), "Key Vault networkAcls has no subnet rule")
    found = one(checks, template, WORKSPACE)
    if found is not None:
        checks.equal(found[1].get("properties", {}).get("features", {}).get("disableLocalAuth"), True,
                     "workspace disableLocalAuth")


def check_main(checks, template, text):
    check_app(checks, template)
    check_environment(checks, template)
    check_storage(checks, template)
    check_vault_and_workspace(checks, template)

    checks.check("GRAVENWARD_ALLOW_HTTP_ISSUERS" not in text, "DEP-3: GRAVENWARD_ALLOW_HTTP_ISSUERS appears in the template")
    for option in ("nobrl", "nostrictsync"):
        checks.check(option not in text, f"the template holds {option}")

    gateway = module_with(template, APP)
    if checks.check(gateway is not None, "main has no module deploying the container app"):
        guarded_by(checks, template, gateway, "image", ["contains(parameters('image'), '@sha256:')"], "DEP-3 image digest")
        guarded_by(checks, template, gateway, "policyYaml",
                   ["empty(trim(parameters('upstreamUrl')))", "'{{upstream_url}}'"], "DEP-4 upstreamUrl")
    for name in ("enableStorageDeleteLock", "enableKeyVaultPurgeProtection"):
        parameter = template.get("parameters", {}).get(name)
        checks.check(isinstance(parameter, dict) and "defaultValue" not in parameter,
                     f"{name} must be a parameter with no default (decision pending)")

    for _, resource, path in walk(template):
        resource_type, _, version = str(resource.get("type", "")).partition("@")
        version = str(resource.get("apiVersion", version))
        if resource_type == DEPLOYMENT:
            continue
        checks.check("preview" not in version or resource_type in PREVIEW_ALLOWED,
                     f"{path}: {resource_type} uses the preview API version {version}")
    for name, output in template.get("outputs", {}).items():
        checks.check("listKeys(" not in json.dumps(output), f"output {name} holds a key")


def check_params(checks, name, document):
    text = json.dumps(document)
    try:
        params = json.loads(document["parametersJson"])["parameters"]
    except (KeyError, TypeError, ValueError):
        checks.check(False, f"{name}: not the output of bicep build-params --stdout")
        return
    value = lambda key: params.get(key, {}).get("value")
    checks.check(isinstance(value("image"), str) and DIGEST.search(value("image")) is not None,
                 f"{name}: image is not pinned by a sha256 digest: {value('image')!r}")
    checks.check(isinstance(value("upstreamUrl"), str) and value("upstreamUrl").strip() != "", f"{name}: no upstreamUrl")
    checks.check("{{upstream_url}}" in str(value("policyYaml")), f"{name}: policyYaml has no {{{{upstream_url}}}}")
    for key in ("enableStorageDeleteLock", "enableKeyVaultPurgeProtection"):
        checks.check(isinstance(value(key), bool), f"{name}: {key} is not set")
    checks.check("GRAVENWARD_ALLOW_HTTP_ISSUERS" not in text, f"{name}: holds GRAVENWARD_ALLOW_HTTP_ISSUERS")
    if value("upstreamCaPem"):
        checks.check("upstream_ca_file: /etc/gravenward/upstream-ca.pem" in re.sub(r"#.*", "", str(value("policyYaml"))),
                     f"{name}: upstreamCaPem is set but the policy has no upstream_ca_file for it")


def load(path):
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        return json.loads(text), text
    except (OSError, ValueError) as error:
        print(f"check-azure-template.py: cannot read {path}: {error}", file=sys.stderr)
        sys.exit(2)


def main(argv):
    if len(argv) < 1 or argv[0].startswith("-"):
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    main_path, rest = argv[0], argv[1:]
    params = []
    while rest:
        if rest[0] != "--params" or len(rest) < 2:
            print(f"check-azure-template.py: unexpected argument {rest[0]!r}", file=sys.stderr)
            return 2
        params.append(rest[1])
        rest = rest[2:]

    checks = Checks()
    template, text = load(main_path)
    check_main(checks, template, text)
    for path in params:
        document, _ = load(path)
        check_params(checks, path, document)

    for what in checks.failed:
        print(f"FAILED: {what}")
    print(f"{checks.count - len(checks.failed)} of {checks.count} checks passed")
    return 1 if checks.failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
