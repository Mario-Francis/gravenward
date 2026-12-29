# Microsoft Entra ID setup (IDN-9)

**Tested against a live tenant on 29 Dec 2026 (TST-3), with gateway `0.1.0-rc.1`: both token versions passed** (see "TST-3: what the Entra run records", at the end). The settings below follow Microsoft's documentation, linked in each section, and the gateway's code. Portal labels are quoted from Microsoft's pages as they read when this was written; the portal may change them, and that run did not check them (its registrations were made through Microsoft Graph).

This page shows how to register the gateway in Microsoft Entra ID and what to put in the policy file's `issuers` list, for both access token versions:

| Token version | Policy `authority` | Token `iss` | Token `aud` |
|---|---|---|---|
| v2.0 | `https://login.microsoftonline.com/<tenant-id>/v2.0` | `https://login.microsoftonline.com/<tenant-id>/v2.0` | The API app's client ID (a GUID) |
| v1.0 | `https://login.microsoftonline.com/<tenant-id>` | `https://sts.windows.net/<tenant-id>/` | Often the API app's Application ID URI, such as `api://<api-client-id>`; it can also be the client ID |

You never type the `iss` value: the gateway takes it from the discovery document (below), so details such as the trailing slash of the v1.0 value need no setting. `<tenant-id>` is your tenant's ID, a GUID. `<api-client-id>` is the Application (client) ID of the app registration that stands for the gateway (below).

## How the gateway reads an Entra token

Four things in the gateway's code decide what the settings must be:

- **The discovery document comes from the authority.** For each issuer the gateway fetches `<authority>/.well-known/openid-configuration`, and the keys that document names (IDN-2). So the v2.0 authority reads `https://login.microsoftonline.com/<tenant-id>/v2.0/.well-known/openid-configuration`, and the v1.0 authority reads `https://login.microsoftonline.com/<tenant-id>/.well-known/openid-configuration`. Microsoft says to validate a v1.0 token with the v1.0 metadata document and a v2.0 token with the v2.0 one ([Access tokens](https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens)).
- **The issuer is matched exactly.** The gateway compares the token's `iss`, as an exact string, with the `issuer` value in each issuer's discovery document, not with the authority URL (IDN-11). For v1.0 tokens the two differ: the authority is on `login.microsoftonline.com`, while the `iss` of a v1.0 token is on `sts.windows.net` ([Troubleshoot signature validation errors](https://learn.microsoft.com/en-us/troubleshoot/entra/entra-id/app-integration/troubleshooting-signature-validation-errors)). A token whose `iss` matches no issuer gets 401 `wrong_issuer`.
- **Use your tenant's ID, not `common` or `organizations`.** The tenant-independent endpoints return an `issuer` value that is a template holding `{tenantid}` ([Access tokens](https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens)). The gateway does not fill in that template, so no token would ever match it.
- **Audiences are compared exactly.** The token's `aud`, a string or any entry of an array, must equal one of the issuer's `audiences`, as an exact string, or the token gets 401 `wrong_audience`.

The authority must use `https://` (IDN-12).

## Pick one token version for the API

The version of an access token is set by the API it is for, not by the endpoint the client called. In the API's app registration, the manifest property `api.requestedAccessTokenVersion` is `1`, `2` or `null`; `null` and `1` give v1.0 tokens and `2` gives v2.0 tokens ([Access tokens](https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens), [App manifest, Microsoft Graph format](https://learn.microsoft.com/en-us/entra/identity-platform/reference-microsoft-graph-app-manifest)). So while it is `null`, the API gets v1.0 tokens. Check its value in each new registration.

In the older Azure AD Graph format of the manifest, the same property was `accessTokenAcceptedVersion`: it was renamed `requestedAccessTokenVersion` and moved under `api` ([Azure AD Graph app manifest deprecation](https://learn.microsoft.com/en-us/entra/identity-platform/azure-active-directory-graph-app-manifest-deprecation)). The Microsoft Entra admin center now shows manifests in the Microsoft Graph format ([Azure AD Graph app manifest deprecation](https://learn.microsoft.com/en-us/entra/identity-platform/azure-active-directory-graph-app-manifest-deprecation)), so older guides that say `accessTokenAcceptedVersion` mean `api.requestedAccessTokenVersion`.

Every access token for one API registration has the same version, whichever endpoint or client asked for it ([App manifest, Microsoft Graph format](https://learn.microsoft.com/en-us/entra/identity-platform/reference-microsoft-graph-app-manifest)), so one issuer block in the policy is enough. v2.0 is the simpler choice, because its audience is always the client ID.

To set it: in the Microsoft Entra admin center, browse to **Entra ID** > **App registrations**, select the API app, and open **Manifest** ([App manifest, Microsoft Graph format](https://learn.microsoft.com/en-us/entra/identity-platform/reference-microsoft-graph-app-manifest)). Set:

```json
"api": {
    "requestedAccessTokenVersion": 2
}
```

Keep the other members of `api` as they are, and save. For v1.0 tokens, leave it `null` or set `1`.

## Register the API app (the gateway)

This registration stands for the gateway and the older system behind it. Callers ask for tokens for it.

1. Browse to **Entra ID** > **App registrations** and select **New registration**. Enter a **Name**, such as `permits-gateway`. Under **Supported account types**, select **Single tenant only - <your tenant>**. Select **Register** ([Register an app](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app)).
2. On the **Overview** page, note the **Application (client) ID**. That is `<api-client-id>`.
3. Select **Expose an API**. Next to **Application ID URI**, select **Add**; the default is `api://<application-client-id>`. Select **Save** ([Expose a web API](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-configure-app-expose-web-apis)). Clients use this URI to ask for tokens, and v1.0 tokens often carry it in `aud`.
4. For callers that act for a signed-in user, add a scope: in **Expose an API**, select **Add a scope**, and fill in **Scope name** (for example `records.read`), **Who can consent**, the consent display names and descriptions, and **State** **Enabled**. Select **Add scope**.
5. For roles, add app roles: under **Manage**, select **App roles**, then **Create app role**. Fill in **Display name**, **Allowed member types** (users and groups, applications, or both), **Value** (for example `ContractorPortal`; no spaces), and **Description**, keep the role enabled, and select **Apply** ([App roles](https://learn.microsoft.com/en-us/entra/identity-platform/howto-add-app-roles-in-apps)). The **Value** is what appears in the token's `roles` claim, and what the policy's `require.roles` names.
6. Set `api.requestedAccessTokenVersion` in the manifest for the version you chose (above).

Both this app and each client app need an owner (**Manage** > **Owners** > **Add owners**), or the API is not listed when a client asks for API permissions ([Expose a web API](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-configure-app-expose-web-apis)).

## Register a client-credentials app (a service caller)

An app that calls the older system with no user, such as a sync job, uses the client credentials flow.

1. Register it as above (**New registration**, single tenant). Note its **Application (client) ID**; a policy rule can name it in `require.client`.
2. Give it a credential under **Certificates & secrets**. Microsoft recommends a certificate rather than a client secret before production ([Add credentials](https://learn.microsoft.com/en-us/entra/identity-platform/how-to-add-credentials)).
3. Give it an app role of the API app whose **Allowed member types** include applications: in the client app, select **API permissions** > **Add a permission**, the **My APIs** tab, the API app, **Application permissions**, the roles under **Permission**, then **Add permissions**. These are application permissions, so an admin must select **Grant admin consent for <tenant name>** and **Yes** ([App roles](https://learn.microsoft.com/en-us/entra/identity-platform/howto-add-app-roles-in-apps)).
4. Ask for a token at the tenant's v2.0 token endpoint with the API's Application ID URI and `/.default` as the scope ([Client credentials flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow)):

   ```http
   POST /<tenant-id>/oauth2/v2.0/token HTTP/1.1
   Host: login.microsoftonline.com
   Content-Type: application/x-www-form-urlencoded

   client_id=<client-app-id>&scope=api%3A%2F%2F<api-client-id>%2F.default&grant_type=client_credentials&client_secret=<secret>
   ```

   The token's version is still the API's choice, whichever endpoint the client calls ([Access tokens](https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens), [App manifest, Microsoft Graph format](https://learn.microsoft.com/en-us/entra/identity-platform/reference-microsoft-graph-app-manifest)).

## Assign roles to users

For tokens that a user signs in for: browse to **Entra ID** > **Enterprise apps**, select **All applications** and the API app, then under **Manage** select **Users and groups**, **Add user**, pick the users or groups, **Select a role**, and **Assign** ([App roles](https://learn.microsoft.com/en-us/entra/identity-platform/howto-add-app-roles-in-apps)). The client app that signs users in needs the API's scope as a delegated permission: in the client app, select **API permissions** > **Add a permission**, the **My APIs** tab, the API app, **Delegated permissions**, the scope, then **Add permissions** ([Web API app registration and API permissions](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-configure-app-access-web-apis)).

## How roles, scopes and the client appear in the token

From Microsoft's [access token claims reference](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference):

| Claim | v1.0 token | v2.0 token | Gateway default mapping (IDN-6) |
|---|---|---|---|
| `iss` | `https://sts.windows.net/<tenant-id>/` | `https://login.microsoftonline.com/<tenant-id>/v2.0` | Chooses the issuer (IDN-11) |
| `aud` | The client ID or the Application ID URI | The API's client ID | Checked against `audiences` |
| `appid` | The client app's ID | Not present | Client: `azp`, then `appid`, then `client_id` |
| `azp` | Not present | The client app's ID | Client, as above |
| `roles` | Array of app role values | The same | Roles: `roles` |
| `scp` | Space-separated scopes, user tokens only | The same | Scopes: `scp`, then `scope`, split on spaces |
| `sub` | Subject, unique per app | The same | Subject: `sub` |
| `ver` | `1.0` | `2.0` | Not used |

In a client-credentials token, the client's application permissions are in `roles`, and there is no `scp`. In a user token, the user's assigned app roles are in `roles`, and the consented scopes are in `scp`. The default client list reads `azp` first and then `appid`, so the same mapping works for both versions.

The gateway's mapping is set per issuer in `claims` (section 6.2 of [requirements.md](requirements.md#62-rules-for-the-file-pol-9-enforces-these)). The defaults need no `claims` block. To log the user's `oid`, which is the same for the user across apps, instead of the per-app `sub`, set `claims: { subject: oid }`; the other keys keep their defaults.

## Policy issuer blocks

v2.0 tokens (`requestedAccessTokenVersion` is `2`):

```yaml
issuers:
  - name: entra
    authority: https://login.microsoftonline.com/<tenant-id>/v2.0
    audiences: [<api-client-id>]
```

v1.0 tokens (`requestedAccessTokenVersion` is `null` or `1`):

```yaml
issuers:
  - name: entra
    authority: https://login.microsoftonline.com/<tenant-id>
    audiences: [api://<api-client-id>, <api-client-id>]
```

For v1.0, the audience can be the Application ID URI or the client ID, depending on how the client asked for the token ([Access token claims reference](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference)). List both, as above, if callers may ask either way. If you set a custom Application ID URI, put that in place of `api://<api-client-id>`.

Replace every `<...>` before use. Rules then name roles, scopes, clients and the issuer by its `name`:

```yaml
    rules:
      - id: portal-submit
        effect: allow
        soap_operation: [SubmitPermit, GetPermitStatus]
        require: { roles: [ContractorPortal], issuer: entra }
      - id: integration-read
        effect: allow
        soap_operation: [GetPermit]
        require: { client: <client-app-id> }
```

A `require.client` rule matches any token whose client claim holds that ID, which includes a user's token obtained through that client app, not only its client-credentials tokens. Microsoft says that an API that authorizes by `appid` or `azp` must validate the optional `idtyp` claim, so that only tokens of type `app` are authorized that way ([Validating claims](https://learn.microsoft.com/en-us/entra/identity-platform/claims-validation)), and the gateway does not read `idtyp`. To allow an operation to the service alone, also require an app role that only applications can be assigned: an app role whose **Allowed member types** is applications only, which then appears as an application permission ([App roles](https://learn.microsoft.com/en-us/entra/identity-platform/howto-add-app-roles-in-apps#declare-roles-for-an-application)).

Check a policy before you deploy it, without a tenant:

```sh
gravenward policy test --policy policy.yaml --method POST --path /PermitService.asmx \
  --soap-operation GetPermit --issuer entra --client <client-app-id> --expect allow
```

## When a token is refused

| Reason | Likely cause |
|---|---|
| `wrong_issuer` | The token's version does not match the issuer block: a v1.0 token (`iss` on `sts.windows.net`) against a v2.0 authority, or the other way round; or another tenant |
| `wrong_audience` | A v1.0 token with the Application ID URI in `aud` and only the client ID in `audiences`, or the other way round |
| `issuer_unavailable` (503) | The gateway has not yet loaded the issuer's discovery document and keys; readiness is false meanwhile (OPS-6) |
| `invalid_token` | Among others: a signature that does not verify with the issuer's keys, a missing `exp`, or a claim the mapping cannot read |
| `no_matching_rule` (403) | The token is valid but carries no role, scope or client a rule asks for: check the app role assignment and admin consent |

To see a token's claims without sending it anywhere, decode its middle part on your own machine. Keep the token in a file, not on a command line, and delete the file after:

```sh
python3 -c 'import base64,json,sys; p=open(sys.argv[1]).read().strip().split(".")[1]; print(json.dumps(json.loads(base64.urlsafe_b64decode(p+"="*(-len(p)%4))),indent=2))' token.txt
```

## TST-3: what the Entra run records

TST-3 is run by hand once per release with a free Entra ID tenant, following this page. It should record, for each token version:

- the discovery document's `issuer` value for the authority used, and the token's `iss`, `aud` and `ver`;
- a client-credentials token with an app role: allowed by a `require.roles` rule and by a `require.client` rule;
- a user token with an app role and a scope: allowed by `require.roles` and by `require.scopes`;
- a token for another audience: 401 `wrong_audience`; a token of the other version against this issuer block: 401 `wrong_issuer`;
- the decision entries' `caller` (issuer, sub, client, roles, scopes) for each allowed request;
- any portal label on this page that no longer matches, so this page can be corrected.

### Run of 29 Dec 2026 (gateway `0.1.0-rc.1`)

Both token versions passed. The app registrations were made through Microsoft Graph, not in the admin center, so this run did not check the portal labels on this page. Switching the API's `api.requestedAccessTokenVersion` from `2` to `1` took effect on the next token.

The tokens carried these claims (`<tenant-id>` and `<api-client-id>` stand for the test tenant's and API app's IDs):

v2.0 tokens:

| Token | `iss` | `aud` | `ver` | Also carried |
|---|---|---|---|---|
| Service | `https://login.microsoftonline.com/<tenant-id>/v2.0` | The API app's client ID | `2.0` | `roles`, `azp` |
| User | The same | The same | `2.0` | `roles`, `azp`, `scp` |

v1.0 tokens:

| Token | `iss` | `aud` | `ver` | Also carried |
|---|---|---|---|---|
| Service | `https://sts.windows.net/<tenant-id>/` | `api://<api-client-id>` | `1.0` | `roles`, `appid` (no `azp`) |
| User | The same | The same | `1.0` | `roles`, `appid`, `scp` (no `azp`) |

The discovery documents' `issuer` values matched the table at the top of this page exactly.

With each version's issuer block, the gateway answered:

- a `require.roles` rule: 200, with the service token and with the user token;
- a `require.client` rule: 200;
- a `require.scopes` rule: 200, with the user token;
- a token for another audience: 401 `wrong_audience`;
- a token of the other version: 401 `wrong_issuer`.

The decision entries' `caller` held `issuer`, `sub`, `client` and `roles`, and `scopes` as well for user tokens.
