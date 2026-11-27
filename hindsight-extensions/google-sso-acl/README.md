# google-sso-acl

Google Workspace sign-in and per-bank access control for Hindsight: many users on one
server, each with their own bank, plus banks shared read-only with everyone.

| Slot | Class | Does |
| --- | --- | --- |
| `TENANT` | `GoogleSsoTenantExtension` | Authenticates Hindsight-issued tokens; one shared schema |
| `OPERATION_VALIDATOR` | `BankAclValidatorExtension` | Reader / writer / owner per bank |
| `HTTP` | `SsoHttpExtension` | OAuth server for MCP clients and the control plane; account, API-key and grant API |

All three are configured together. The control plane gets Google sign-in from a few
small hooks in `hindsight-control-plane` (see [Control plane](#control-plane)).

## How it works

```
 MCP client ─┐                       ┌─ /oauth/authorize ──► Google ──► /oauth/google/callback
 (Claude     │  401 + resource_      │                                         │
  Code, ...) │  metadata ─► discover │◄──────────────── code ◄──────────────────┘
             └─ /oauth/token ────────┘  access token (1h) + refresh token (30d, rotated)

 Control plane ─ same flow as a confidential client; the browser keeps the tokens in an
                 encrypted cookie and every dataplane call runs as the signed-in user.

 Hooks / SDK ─── personal API key (hsk_…) created on the Account page
```

Hindsight is the OAuth authorization server and Google only proves who the user is.
MCP clients need dynamic client registration, which Google does not offer; and issuing
our own tokens lets an admin disable a user or revoke a key without touching Google.

**Roles.** Every user gets a personal bank (`<prefix><email local part>`) as owner on
first sign-in, and may create more named `<personal bank>-<anything>`. Banks listed in
`SHARED_BANK_IDS` are readable by everyone (a `*:reader` grant). Owners and admins share
banks with others through the grant API.

| Role | May |
| --- | --- |
| reader | recall, reflect, list and read documents, memories, mental models, pages |
| writer | + retain, upload files, edit and delete documents and memories, refresh mental models |
| owner | + bank config, mission, disposition, aliases, webhooks, clear, delete, manage grants |

A user with no grant on a bank gets 404 for it, and it is absent from their bank list.
Admins (`ADMIN_EMAILS`, or promoted through the API) own every bank.

Readers are given an empty *write tag scope*, which makes the server refuse every write
and every whole-bank operation to them — including audit logs, LLM request logs, stats,
export and clone. That closes the few routes the server serves without a dedicated
validator hook (file upload, audit/LLM logs), and keeps readers of a shared bank from
reading other users' queries out of its logs.

## Google setup

1. Google Cloud Console → APIs & Services → Credentials → **Create OAuth client ID**,
   type *Web application*.
2. Authorized redirect URI: `https://<api host>/oauth/google/callback`.
3. OAuth consent screen: *Internal* (only your Workspace), scopes `openid email profile`.

## Settings

All under the `TENANT` prefix; the other two slots read the same values.

| Variable | Required | Default | |
| --- | --- | --- | --- |
| `HINDSIGHT_API_TENANT_PUBLIC_URL` | yes | | Public base URL of the API (OAuth issuer), e.g. `https://mem.example.com` |
| `HINDSIGHT_API_TENANT_GOOGLE_CLIENT_ID` | yes | | |
| `HINDSIGHT_API_TENANT_GOOGLE_CLIENT_SECRET` | yes | | |
| `HINDSIGHT_API_TENANT_ALLOWED_DOMAINS` | yes | | Comma-separated email domains allowed to sign in |
| `HINDSIGHT_API_TENANT_ADMIN_EMAILS` | | | Bootstrap admins |
| `HINDSIGHT_API_TENANT_PERSONAL_BANK_PREFIX` | | `""` | `u-` gives `u-jane` for jane@… |
| `HINDSIGHT_API_TENANT_SHARED_BANK_IDS` | | | Banks every user can read |
| `HINDSIGHT_API_TENANT_ALLOW_USER_BANKS` | | `true` | Users may create `<personal bank>-*` banks |
| `HINDSIGHT_API_TENANT_SCHEMA` | | `public` | Schema of the banks and the `sso_*` tables |
| `HINDSIGHT_API_TENANT_ACCESS_TOKEN_TTL_SECONDS` | | `3600` | |
| `HINDSIGHT_API_TENANT_REFRESH_TOKEN_TTL_SECONDS` | | `2592000` | 30 days; users sign in again after this |
| `HINDSIGHT_API_TENANT_REDIRECT_URI_PREFIXES` | | | Extra redirect URI prefixes MCP clients may register (loopback, Cursor, VS Code, Windsurf and Claude are built in) |
| `HINDSIGHT_API_TENANT_CONTROL_PLANE_REDIRECT_URI` | | | `https://<cp host>/api/auth/sso/callback` |
| `HINDSIGHT_API_TENANT_CONTROL_PLANE_CLIENT_SECRET` | | | ≥ 32 chars, shared with the control plane |
| `HINDSIGHT_API_TENANT_GOOGLE_TOKEN_URL` | | Google's | Token endpoint override (egress proxy, tests) |
| `HINDSIGHT_API_TENANT_SERVICE_API_KEY` | | | Optional ≥ 32-char key acting as an admin (scripts, bootstrap) |

Plus the slot selectors (the Dockerfile sets these):

```bash
HINDSIGHT_API_TENANT_EXTENSION=hindsight_ext_google_sso_acl:GoogleSsoTenantExtension
HINDSIGHT_API_OPERATION_VALIDATOR_EXTENSION=hindsight_ext_google_sso_acl:BankAclValidatorExtension
HINDSIGHT_API_HTTP_EXTENSION=hindsight_ext_google_sso_acl:SsoHttpExtension
```

The reverse proxy must route `/oauth/*` and `/.well-known/*` to the API, besides `/v1`,
`/mcp` and `/ext`. **Block `/metrics` at the proxy**: it is unauthenticated and its
labels name every bank.

## Control plane

```bash
HINDSIGHT_CP_SSO_ISSUER=https://mem.example.com           # = TENANT_PUBLIC_URL
HINDSIGHT_CP_SSO_CLIENT_SECRET=<same as TENANT_CONTROL_PLANE_CLIENT_SECRET>
HINDSIGHT_CP_SSO_REDIRECT_URI=https://cp.example.com/api/auth/sso/callback
HINDSIGHT_CP_SSO_SESSION_SECRET=<random, >= 32 chars>     # encrypts the session cookie
HINDSIGHT_CP_DATAPLANE_API_URL=http://hindsight-api:8888  # server-side URL, as before
# Leave HINDSIGHT_CP_DATAPLANE_API_KEY and HINDSIGHT_CP_ACCESS_KEY unset.
```

With `HINDSIGHT_CP_SSO_ISSUER` set, pages redirect to Google sign-in, and every
dataplane call carries the signed-in user's token (never a shared key). The **Account**
page (header icon) shows the user's banks and roles, the MCP connect command, and
manages personal API keys.

## Agents

**MCP clients** sign in by themselves — no key to copy:

```bash
claude mcp add --transport http hindsight https://mem.example.com/mcp/u-jane/
```

The first call returns 401 with a `WWW-Authenticate` pointing at the discovery
document; the client registers, opens the browser for Google, and refreshes its token
on its own from then on.

**Hooks, SDKs, scripts** that send a fixed bearer token use a personal API key from the
Account page (`hsk_…`). It acts as its owner, with the owner's roles, until revoked.

## API

All under `/ext/sso`, authenticated with any of the user's tokens.

| | |
| --- | --- |
| `GET /me` | Email, admin flag, personal bank, grants |
| `GET/POST /me/api-keys`, `DELETE /me/api-keys/{id}` | Personal API keys |
| `GET /users?limit&offset`, `PATCH /users/{email}` | Admin: list, promote, disable |
| `GET/PUT /banks/{bank_id}/grants`, `DELETE /banks/{bank_id}/grants/{principal}` | Owner or admin: share a bank (`principal` = email or `*`) |

```bash
curl -X PUT https://mem.example.com/ext/sso/banks/u-jane/grants \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"principal": "bob@example.com", "role": "reader"}'
```

## Backups

Users, grants, API keys and sessions live in the `sso_*` tables of the configured
schema. `hindsight-admin backup` saves bank data only and does **not** include them, so
back up the database itself (e.g. `pg_dump`) to keep who-may-see-what across a restore.

## Keeping it upgradeable

Everything on the server side is this package; the server itself is not patched. The
control plane carries a handful of small hooks (`middleware.ts`, `instrumentation.ts`,
the logout and version routes, two header buttons) and otherwise only new files.

`tests/test_validator.py::test_every_authorization_hook_is_overridden` fails when an
upstream release adds a validator hook this extension has not decided on — the base
class accepts by default, so an unreviewed hook would silently open whatever it guards.
New bank *operations* need no change: reads default to reader and writes to writer.

## Develop

```bash
uv sync
uv run pytest tests -v
```

## Build

```bash
docker build -f hindsight-extensions/google-sso-acl/Dockerfile -t hindsight-sso .
```
