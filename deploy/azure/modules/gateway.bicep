// The gateway app (DEP-1 to DEP-3): one revision and exactly one replica, so that one process writes the audit chain
// (DEP-2, AUD-6, AUD-13); HTTPS ingress to port 8080 only, the health port 8081 reached by the platform's probes
// alone (OPS-2); the policy, and an optional CA for the older system, from Container Apps secrets mounted as files
// in /etc/gravenward; the audit share at the image's audit folder, owned by the image's non-root user (NFR-5).

@description('Region of the app.')
param location string

@description('Name of the app.')
param appName string

@description('Resource ID of the Container Apps environment.')
param environmentId string

@description('Name the audit share is registered under in the environment.')
param auditStorageName string

@description('Resource ID of the user-assigned managed identity.')
param identityId string

@description('Gateway image, by digest (checked in main.bicep).')
param image string

@description('Policy file, with the older system\'s URL already in it (checked in main.bicep).')
@secure()
param policyYaml string

@description('PEM of the CA that issued the older system\'s certificate, for the policy\'s upstream_ca_file. Empty: no CA file.')
@secure()
param upstreamCaPem string

@description('Address range or ranges of the infrastructure subnet, comma separated; loopback is added here.')
param trustedProxies string

@description('Address ranges allowed to reach the ingress. Empty: no restriction.')
param ipAllowList ipAllowRule[]

@description('vCPU of the gateway container.')
param cpu string

@description('Memory of the gateway container, for example 4Gi.')
param memory string

@description('Tags on the app.')
param tags { *: string }

@export()
@description('One address range allowed to reach the ingress.')
type ipAllowRule = {
  @description('Name of the rule.')
  name: string
  @description('Address range in CIDR notation.')
  ipAddressRange: string
  @description('What the range is.')
  description: string?
}

@description('The image\'s audit folder, section 8\'s default GRAVENWARD_AUDIT_DIR, which is not set.')
var auditDir = '/var/lib/gravenward/audit'

@description('The folder of section 8\'s default GRAVENWARD_POLICY_PATH (/etc/gravenward/policy.yaml), which is not set.')
var configDir = '/etc/gravenward'

@description('Whether a CA file for the older system is mounted.')
var withCa = !empty(upstreamCaPem)

// No nobrl and no nostrictsync: the audit lock (AUD-13) needs byte-range locks sent to the server, and fsync (AUD-10)
// must reach it.
@description('SMB mount options: files and folders owned by the image\'s app user (Dockerfile, USER 1654:1654), for it alone to write.')
var auditMountOptions = 'uid=1654,gid=1654,dir_mode=0750,file_mode=0640'

resource app 'Microsoft.App/containerApps@2026-07-01' = {
  name: appName
  location: location
  tags: tags
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${identityId}': {}
    }
  }
  properties: {
    environmentId: environmentId
    workloadProfileName: 'Consumption'
    configuration: {
      // DEP-2: a new revision replaces the old one; two revisions never run side by side on one chain.
      activeRevisionsMode: 'Single'
      ingress: {
        external: true
        targetPort: 8080
        transport: 'http'
        // HTTPS only (DEP-3): the platform answers plain HTTP with a redirect to HTTPS, and never forwards it.
        allowInsecure: false
        // No additionalPortMappings: the health port 8081 is never exposed (OPS-2).
        ipSecurityRestrictions: empty(ipAllowList)
          ? null
          : map(ipAllowList, rule => {
              name: rule.name
              ipAddressRange: rule.ipAddressRange
              description: rule.?description
              action: 'Allow'
            })
      }
      secrets: withCa
        ? [
            {
              name: 'policy-yaml'
              value: policyYaml
            }
            {
              name: 'upstream-ca-pem'
              value: upstreamCaPem
            }
          ]
        : [
            {
              name: 'policy-yaml'
              value: policyYaml
            }
          ]
    }
    template: {
      // DEP-2 and OPS-3: 30 s for requests in flight and 5 s for the last anchor fit in 60 s.
      terminationGracePeriodSeconds: 60
      scale: {
        minReplicas: 1
        maxReplicas: 1
        rules: []
      }
      volumes: [
        {
          name: 'audit'
          storageType: 'AzureFile'
          storageName: auditStorageName
          mountOptions: auditMountOptions
        }
        {
          name: 'config'
          storageType: 'Secret'
          secrets: withCa
            ? [
                {
                  secretRef: 'policy-yaml'
                  path: 'policy.yaml'
                }
                {
                  secretRef: 'upstream-ca-pem'
                  path: 'upstream-ca.pem'
                }
              ]
            : [
                {
                  secretRef: 'policy-yaml'
                  path: 'policy.yaml'
                }
              ]
        }
      ]
      containers: [
        {
          name: 'gateway'
          image: image
          resources: {
            cpu: json(cpu)
            memory: memory
          }
          env: [
            // DEP-3, RTE-6: on a workload profiles environment the ingress's last hop reaches the container over
            // loopback, not from the subnet. Loopback is safe to trust only while this is the replica's one container,
            // with no Dapr and no built-in auth (deploy/azure/README.md, "Trusted proxies").
            {
              name: 'GRAVENWARD_TRUSTED_PROXIES'
              value: '${trustedProxies},127.0.0.1/32,::1/128'
            }
          ]
          volumeMounts: [
            {
              volumeName: 'audit'
              mountPath: auditDir
            }
            {
              volumeName: 'config'
              mountPath: configDir
            }
          ]
          // OPS-2, on the health port. Startup allows 30 s (10 x 3 s) before liveness takes over.
          probes: [
            {
              type: 'Startup'
              httpGet: {
                path: '/healthz/live'
                port: 8081
                scheme: 'HTTP'
              }
              periodSeconds: 3
              failureThreshold: 10
            }
            {
              type: 'Readiness'
              httpGet: {
                path: '/healthz/ready'
                port: 8081
                scheme: 'HTTP'
              }
              periodSeconds: 5
              failureThreshold: 3
            }
            {
              type: 'Liveness'
              httpGet: {
                path: '/healthz/live'
                port: 8081
                scheme: 'HTTP'
              }
              periodSeconds: 10
              failureThreshold: 3
            }
          ]
        }
      ]
    }
  }
}

@description('Name of the app.')
output name string = app.name

@description('Host name of the gateway\'s ingress.')
output fqdn string = app.properties.configuration.ingress.fqdn
