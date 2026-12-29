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
empty upstreamUrl and its {{upstream_url}} replaced (DEP-4), the storage account, file service, Key Vault and workspace
settings of docs/azure-secure-defaults.md (the storage account and the Key Vault with bypass None and exactly one
network rule, for the infrastructure subnet), GRAVENWARD_TRUSTED_PROXIES traced to the network module's subnet range
and then exactly loopback, the share key from listKeys() and in no output of any template, the fail() checks on the
image digest (64 lowercase hex digits, not all zeros), upstreamUrl (http or https, URL characters only), the subnet
ID's shape, a new subnet of at least a /27 and OTLP metrics headers, stable API versions only, diagnosticSettings
excepted, and Key Vault purge protection on by default and the storage CanNotDelete lock off by default and
optional, each passed unchanged to the vault and the lock, and the lock named gravenward-audit-no-delete on the
module's own storage account. For each example: the all-zero placeholder digest (which the template refuses, so an
example deployed unchanged fails), each protection parameter a bool when the example sets it, and an upstream URL
the template accepts.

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
LOCK = "Microsoft.Authorization/locks"
WORKSPACE = "Microsoft.OperationalInsights/workspaces"
# The ingress's last hop reaches the container over loopback on a workload profiles environment (RTE-6).
LOOPBACK_PROXIES = "127.0.0.1/32,::1/128"
DEPLOYMENT = "Microsoft.Resources/deployments"
# No stable version of this type takes a resource scope or categoryGroup (README.md).
PREVIEW_ALLOWED = {"Microsoft.Insights/diagnosticSettings"}
PROBES = {
    "Startup": {"path": "/healthz/live", "periodSeconds": 3, "failureThreshold": 10},
    "Readiness": {"path": "/healthz/ready", "periodSeconds": 5, "failureThreshold": 3},
    "Liveness": {"path": "/healthz/live", "periodSeconds": 10, "failureThreshold": 3},
}
# The examples carry this digest; the template refuses it, so an example deployed unchanged fails.
PLACEHOLDER_DIGEST = "@sha256:" + "0" * 64
HEX_DIGITS = "createArray(" + ", ".join(f"'{c}'" for c in "0123456789abcdef") + ")"
# The characters RFC 3986 allows in a URL. upstreamUrl goes into a single-quoted YAML scalar, so a quote must never be
# among the characters the template accepts.
URL_CHARACTERS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~:/?#[]@!$&()*+,;=%")
VARIABLE_NAME = re.compile(r"variables\('([A-Za-z0-9_]+)'\)")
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


def templates_of(template, path="main"):
    """Every (template, path): the template and the templates of its nested deployments."""
    yield template, path
    resources = template.get("resources", [])
    pairs = resources.items() if isinstance(resources, dict) else ((r.get("name", "?"), r) for r in resources)
    for symbol, resource in pairs:
        inner = resource.get("properties", {}).get("template") if resource.get("type") == DEPLOYMENT else None
        if isinstance(inner, dict):
            yield from templates_of(inner, f"{path}/{symbol}")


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
    """The module deployment in main whose own template declares the resource type, and its symbolic name."""
    resources = template.get("resources", [])
    pairs = resources.items() if isinstance(resources, dict) else ((None, r) for r in resources)
    for symbol, resource in pairs:
        if resource.get("type") != DEPLOYMENT:
            continue
        inner = resource.get("properties", {}).get("template", {})
        if any(r.get("type") == resource_type for r in resources_of(inner)):
            return symbol, resource
    return None, None


def module_parameter(module, parameter):
    """The expression a module passes for a parameter: {"value": x} as x, or the whole expression ARM builds."""
    value = module.get("properties", {}).get("parameters", {}).get(parameter)
    return value.get("value") if isinstance(value, dict) else value


def expand(template, expression):
    """The expression with the expressions of every variable it reads, and the variables they read, after it."""
    variables = template.get("variables", {})
    seen, text, queue = set(), str(expression), VARIABLE_NAME.findall(str(expression))
    while queue:
        name = queue.pop()
        if name in seen:
            continue
        seen.add(name)
        value = json.dumps(variables.get(name, ""))
        text += " " + value
        queue.extend(VARIABLE_NAME.findall(value))
    return text


def guarded_by(checks, template, module, parameter, needles, what):
    """The module parameter is a variable of main whose expression, with the variables it reads, holds every needle
    and a fail()."""
    value = module_parameter(module, parameter)
    match = VARIABLE_REF.match(value) if isinstance(value, str) else None
    if not checks.check(match is not None, f"{what}: the module's {parameter} is not a checked variable ({value!r})"):
        return
    expression = expand(template, value)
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
    checks.equal(proxies, f"[format('{{0}},{LOOPBACK_PROXIES}', parameters('trustedProxies'))]",
                 f"DEP-3: GRAVENWARD_TRUSTED_PROXIES must be the module's trustedProxies, then {LOOPBACK_PROXIES}")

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
            # The only parameter in it is the key's index (0 or 1, for rotation), never the key itself.
            checks.check(re.fullmatch(r"\[listKeys\([^\[\]]*\)\.keys\[parameters\('storageKeyIndex'\)\]\.value\]", key)
                         is not None,
                         f"the environment storage key must be listKeys().keys[storageKeyIndex], never a parameter: {key!r}")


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
        checks.equal(acls.get("bypass"), "None", "storage networkAcls.bypass")
        checks.equal(acls.get("virtualNetworkRules"), [{"id": "[parameters('subnetId')]", "action": "Allow"}],
                     "storage networkAcls.virtualNetworkRules")
        checks.equal(acls.get("ipRules", []), [], "storage networkAcls.ipRules")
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
        checks.equal(acls.get("bypass"), "None", "Key Vault networkAcls.bypass")
        checks.equal(acls.get("virtualNetworkRules"),
                     [{"id": "[parameters('subnetId')]", "ignoreMissingVnetServiceEndpoint": False}],
                     "Key Vault networkAcls.virtualNetworkRules")
        checks.equal(acls.get("ipRules", []), [], "Key Vault networkAcls.ipRules")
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

    check_wiring(checks, template)
    # Decided defaults: purge protection on, the storage delete lock off and optional (README.md).
    for name, default in (("enableKeyVaultPurgeProtection", True), ("enableStorageDeleteLock", False)):
        parameter = template.get("parameters", {}).get(name)
        if checks.check(isinstance(parameter, dict), f"main has no parameter {name}"):
            checks.equal(parameter.get("type"), "bool", f"{name} type")
            checks.equal(parameter.get("defaultValue"), default, f"{name} defaultValue")
    check_protection_wiring(checks, template)

    for _, resource, path in walk(template):
        resource_type, _, version = str(resource.get("type", "")).partition("@")
        version = str(resource.get("apiVersion", version))
        if resource_type == DEPLOYMENT:
            continue
        checks.check("preview" not in version or resource_type in PREVIEW_ALLOWED,
                     f"{path}: {resource_type} uses the preview API version {version}")
    for inner, path in templates_of(template):
        for name, output in inner.get("outputs", {}).items():
            checks.check("listKeys(" not in json.dumps(output), f"{path}: output {name} holds a key")
    index = template.get("parameters", {}).get("storageKeyIndex", {})
    checks.equal(index.get("allowedValues"), [0, 1], "storageKeyIndex allowedValues")
    checks.equal(index.get("defaultValue"), 0, "storageKeyIndex defaultValue")


def check_wiring(checks, template):
    """The fail() checks of main.bicep and the paths from the network module to the gateway, storage and vault."""
    variables = template.get("variables", {})
    network_symbol, network = module_with(template, "Microsoft.Network/virtualNetworks")
    if not checks.check(network is not None, "main has no module making the virtual network"):
        return
    network_ref = f"reference('{network_symbol}').outputs"

    gateway = module_with(template, APP)[1]
    if checks.check(gateway is not None, "main has no module deploying the container app"):
        guarded_by(checks, template, gateway, "image",
                   ["split(parameters('image'), '@sha256:')", "equals(length(variables('imageParts')), 2)",
                    "equals(length(variables('imageDigest')), 64)", "empty(variables('imageDigestRest'))",
                    f"reduce({HEX_DIGITS}, variables('imageDigest')",
                    "empty(replace(variables('imageDigest'), '0', ''))"], "DEP-3 image digest")
        guarded_by(checks, template, gateway, "policyYaml",
                   ["empty(trim(parameters('upstreamUrl')))", "startsWith(parameters('upstreamUrl'), 'https://')",
                    "startsWith(parameters('upstreamUrl'), 'http://')", "empty(variables('upstreamUrlRest'))",
                    "reduce(variables('urlCharacters'), parameters('upstreamUrl')", "'{{upstream_url}}'"],
                   "DEP-4 upstreamUrl")
        alphabet = variables.get("urlAlphabet")
        checks.check(isinstance(alphabet, str) and alphabet != "" and set(alphabet) <= URL_CHARACTERS,
                     f"DEP-4: urlAlphabet allows a character a URL does not, such as a quote or a space: {alphabet!r}")
        # DEP-3: the gateway module's trustedProxies is the network module's subnet range, and nothing else; the
        # module adds loopback (checked above).
        # Either the output itself, or the output behind a fail() for an empty range.
        output = f"{network_ref}.subnetCidrs.value"
        proxies = module_parameter(gateway, "trustedProxies")
        checks.check(proxies in (f"[{output}]", f"[if(empty({output}), createObject('value', fail('the infrastructure "
                                 f"subnet has no address range')), createObject('value', {output}))]"),
                     f"DEP-3: the gateway's trustedProxies is not the network module's subnetCidrs: {proxies!r}")

    cidrs = str(network.get("properties", {}).get("template", {}).get("outputs", {}).get("subnetCidrs", {}).get("value"))
    checks.check("'addressPrefix'" in cidrs and "'addressPrefixes'" in cidrs and "parameters('subnetAddressPrefix')" in cidrs,
                 f"DEP-3: the network module's subnetCidrs is not the subnet's range: {cidrs!r}")
    guarded_by(checks, template, network, "subnetAddressPrefix",
               ["greater(int(variables('subnetPrefixParts')[1]), 27)", "split(parameters('subnetAddressPrefix'), '/')"],
               "new subnet at least a /27")
    guarded_by(checks, template, network, "infrastructureSubnetId",
               ["'/subscriptions/resourcegroups/providers/microsoft.network/virtualnetworks/subnets'"],
               "infrastructureSubnetId shape")

    for resource_type, what in ((STORAGE, "storage"), (VAULT, "Key Vault")):
        module = module_with(template, resource_type)[1]
        if checks.check(module is not None, f"main has no module deploying the {what}"):
            checks.equal(module_parameter(module, "subnetId"), f"[{network_ref}.subnetId.value]",
                         f"the {what} module's subnetId (its only network rule)")

    environment = module_with(template, ENVIRONMENT)[1]
    if checks.check(environment is not None, "main has no module deploying the environment"):
        guarded_by(checks, template, environment, "otlpMetricsEndpoint",
                   ["empty(parameters('otlpMetricsEndpoint'))", "empty(parameters('otlpMetricsHeaders'))"],
                   "OTLP metrics headers")
        checks.equal(module_parameter(environment, "storageKeyIndex"), "[parameters('storageKeyIndex')]",
                     "the environment module's storageKeyIndex")


def check_protection_wiring(checks, template):
    """The two protection parameters reach the vault's enablePurgeProtection and the lock's condition unchanged."""
    vault_module = module_with(template, VAULT)[1]
    if vault_module is not None:
        checks.equal(module_parameter(vault_module, "enablePurgeProtection"),
                     "[parameters('enableKeyVaultPurgeProtection')]", "the Key Vault module's enablePurgeProtection")
        vaults = [r for r in resources_of(vault_module.get("properties", {}).get("template", {})) if r.get("type") == VAULT]
        if checks.check(len(vaults) == 1, "the Key Vault module deploys no single vault"):
            checks.equal(vaults[0].get("properties", {}).get("enablePurgeProtection"),
                         "[if(parameters('enablePurgeProtection'), true(), null())]", "Key Vault enablePurgeProtection")
    storage_module = module_with(template, STORAGE)[1]
    if storage_module is not None:
        checks.equal(module_parameter(storage_module, "enableDeleteLock"), "[parameters('enableStorageDeleteLock')]",
                     "the storage module's enableDeleteLock")
        locks = [r for r in resources_of(storage_module.get("properties", {}).get("template", {}))
                 if r.get("type") == LOCK]
        if checks.check(len(locks) == 1, "the storage module has no single lock"):
            checks.equal(locks[0].get("condition"), "[parameters('enableDeleteLock')]", "storage lock condition")
            checks.equal(locks[0].get("properties", {}).get("level"), "CanNotDelete", "storage lock level")
            # On the account this module deploys, by the name the README's teardown removes (az lock delete).
            checks.equal(locks[0].get("name"), "gravenward-audit-no-delete", "storage lock name")
            checks.equal(locks[0].get("scope"), "[resourceId('Microsoft.Storage/storageAccounts', "
                         "parameters('storageAccountName'))]", "storage lock scope")
        accounts = [r for r in resources_of(storage_module.get("properties", {}).get("template", {}))
                    if r.get("type") == STORAGE]
        if checks.check(len(accounts) == 1, "the storage module deploys no single storage account"):
            checks.equal(accounts[0].get("name"), "[parameters('storageAccountName')]",
                         "the storage module's account name (the lock's scope)")


def check_params(checks, name, document):
    text = json.dumps(document)
    try:
        params = json.loads(document["parametersJson"])["parameters"]
    except (KeyError, TypeError, ValueError):
        checks.check(False, f"{name}: not the output of bicep build-params --stdout")
        return
    value = lambda key: params.get(key, {}).get("value")
    # The examples carry the all-zero placeholder digest, which main.bicep refuses (check_wiring), so that deploying
    # an example unchanged fails with a clear message.
    checks.check(isinstance(value("image"), str) and value("image").endswith(PLACEHOLDER_DIGEST)
                 and value("image").count("@sha256:") == 1,
                 f"{name}: image does not carry the placeholder digest {PLACEHOLDER_DIGEST}: {value('image')!r}")
    url = value("upstreamUrl")
    checks.check(isinstance(url, str) and url.lower().startswith(("https://", "http://")) and set(url) <= URL_CHARACTERS,
                 f"{name}: upstreamUrl is not one the template accepts: {url!r}")
    checks.check("{{upstream_url}}" in str(value("policyYaml")), f"{name}: policyYaml has no {{{{upstream_url}}}}")
    # Both are optional; an example that sets one sets a bool.
    for key in ("enableStorageDeleteLock", "enableKeyVaultPurgeProtection"):
        checks.check(key not in params or isinstance(value(key), bool), f"{name}: {key} is not a bool")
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
