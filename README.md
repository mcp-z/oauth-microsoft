# @mcp-z/oauth-microsoft

OAuth 2.0 client for Microsoft Graph with multi-account support, PKCE security, and swappable storage backends

## Common uses

- Outlook OAuth in MCP servers
- CLI and desktop OAuth flows
- Device code auth for headless environments
- Resource Server bearer verification and RFC 9728 metadata for shared HTTP servers with an external Authorization Server

## Install

```bash
npm install @mcp-z/oauth-microsoft keyv keyv-file
```

`keyv` and `keyv-file` are only needed for loopback and device-code file storage.

## Create a Microsoft app

1. Go to [Azure Portal](https://portal.azure.com/).
2. Navigate to Azure Active Directory > App registrations.
3. Click New registration.
4. Choose a name and select a supported account type.
5. Copy the Application (client) ID and Directory (tenant) ID.
6. Select the credential platform that matches your deployment:
   - For a local stdio client, choose "Mobile and desktop applications" under Authentication and add the loopback redirect URI.
   - For an HTTP server, choose "Web" and add its public `/oauth/callback` URL. Local HTTP uses the port configured by the server.
   - For local hosting, add `http://localhost` for the [ephemeral redirect URL](https://en.wikipedia.org/wiki/Ephemeral_port).

## OAuth modes

### Redirect URI modes (loopback)
- No REDIRECT_URI: ephemeral loopback (random port), works for stdio and http.
- REDIRECT_URI set: persistent callback /oauth/callback (HTTP only).
  If you mount your own callback route instead of `createLoopbackCallbackRouter`, pass a successful callback to `handleOAuthCallback` and a failed one (the provider's `error`, or no code) to `failOAuthCallback`, so the waiting call fails at once.

### Loopback OAuth (interactive)

```ts
import { LoopbackOAuthProvider } from '@mcp-z/oauth-microsoft';
import Keyv from 'keyv';
import { KeyvFile } from 'keyv-file';

const provider = new LoopbackOAuthProvider({
  service: 'outlook',
  clientId: process.env.MS_CLIENT_ID!,
  tenantId: process.env.MS_TENANT_ID || 'common',
  scope: 'https://graph.microsoft.com/Mail.Read offline_access',
  headless: false,
  logger,
  tokenStore: new Keyv({ store: new KeyvFile({ filename: '.tokens/microsoft.json' }) }),
});

const accessToken = await provider.getAccessToken();
// Opens the browser for consent when no valid token is stored, then returns a token.
```

### Device code (headless)

```ts
import { DeviceCodeProvider } from '@mcp-z/oauth-microsoft';
import Keyv from 'keyv';
import { KeyvFile } from 'keyv-file';

const provider = new DeviceCodeProvider({
  service: 'outlook',
  clientId: process.env.MS_CLIENT_ID!,
  tenantId: process.env.MS_TENANT_ID || 'common',
  scope: 'https://graph.microsoft.com/Mail.Read offline_access',
  headless: true,
  logger,
  tokenStore: new Keyv({ store: new KeyvFile({ filename: '.tokens/microsoft.json' }) }),
});

const accessToken = await provider.getAccessToken();
// Prints a device code and verification URL for headless sign-in when needed.
```

### Authorization Server (`--auth=authorization-server`)

Use `AuthorizationServerProvider` when an MCP HTTP server delegates sign-in to a separate authorization server (any service that publishes RFC 8414 metadata). MCP clients discover that service from the server's RFC 9728 metadata and sign in with CIMD or DCR. No `MS_CLIENT_ID` or `MS_TENANT_ID` is needed on the MCP server in this mode.

```ts
import { AuthorizationServerProvider } from '@mcp-z/oauth-microsoft';
import { createHttpMcpRouter } from '@mcp-z/server';

const provider = new AuthorizationServerProvider({
  authorizationServer: {
    issuer: 'https://auth.example.com/api/auth',
    resource: 'https://mcp.example.com/mcp',
    clientId: process.env.AUTHORIZATION_SERVER_CLIENT_ID!,
    clientSecret: process.env.AUTHORIZATION_SERVER_CLIENT_SECRET!,
    tokenExchange: { endpoint: 'https://auth.example.com/exchange' },
  },
  logger,
});

await provider.start();
const { paths, document } = provider.protectedResourceMetadata(); // serve `document` at each of `paths`
createHttpMcpRouter({ mcpServer, logger, port, bearerAuth: provider.bearerAuth() });
const { withToolAuth } = provider.authMiddleware();
```

`AuthorizationServerProvider` wraps `@mcp-z/oauth`'s `AuthorizationServer` and asks Microsoft Graph (`https://graph.microsoft.com/v1.0/me`) for the signed-in person's email (`mail` or `userPrincipalName`). When the service has no token exchange endpoint, pass `getProviderAccess(verifiedToken)` in `authorizationServer` instead. A revoked sign-in is noticed at once with RFC 7662 introspection (Better Auth, Keycloak) and only when the token expires with JWT verification (Entra ID, Auth0).

#### CLI and environment settings

`parseConfig(args, env, transport)` reads these settings when `--auth=authorization-server` (or `AUTH_MODE=authorization-server`) is selected over HTTP transport. This server's own resource address comes from `--base-url` / `BASE_URL` plus `/mcp` (or `http://localhost:<port>/mcp` on localhost).

| Argument | Environment | Notes |
| --- | --- | --- |
| `--auth=authorization-server` | `AUTH_MODE=authorization-server` | Selects authorization-server mode; requires HTTP transport |
| `--authorization-server-url` | `AUTHORIZATION_SERVER_URL` | Required; the service's RFC 8414 issuer URL |
| `--authorization-server-client-id` | `AUTHORIZATION_SERVER_CLIENT_ID` | Required; this MCP server's client ID at the service |
| *(none — env only)* | `AUTHORIZATION_SERVER_CLIENT_SECRET` | Required; refused as a CLI argument |
| `--authorization-server-audience` | `AUTHORIZATION_SERVER_AUDIENCE` | Optional; exact `aud` claim when the service uses its own identifier instead of this server's address (such as an Entra API application ID). Replaces the resource check (never switches it off; empty is refused). |
| `--token-exchange-url` | `TOKEN_EXCHANGE_URL` | Optional; defaults to the service's `token_endpoint` |
| `--token-exchange-params` | `TOKEN_EXCHANGE_PARAMS` | Optional; form-encoded (`a=b&c=d`); may override `grant_type`, `subject_token_type`, `requested_token_type` (empty value omits the field) |
| `--token-exchange-token-field` | `TOKEN_EXCHANGE_TOKEN_FIELD` | Optional; form field carrying the person's MCP token (default `subject_token`) |

#### Examples

**Better Auth** (see `@mcp-z/oauth` README for the example service):

```bash
AUTHORIZATION_SERVER_CLIENT_SECRET=... \
  node server.js --port=3000 --base-url=https://mcp.example.com \
  --auth=authorization-server \
  --authorization-server-url=https://auth.example.com/api/auth \
  --authorization-server-client-id=mcp-microsoft \
  --token-exchange-url=https://auth.example.com/exchange
```

**Microsoft Entra ID (On-Behalf-Of)** (not run against a live Entra tenant, please report issues):

```bash
AUTHORIZATION_SERVER_CLIENT_SECRET=... \
  node server.js --port=3000 --base-url=https://mcp.example.com \
  --auth=authorization-server \
  --authorization-server-url=https://login.microsoftonline.com/YOUR_TENANT_ID/v2.0 \
  --authorization-server-client-id=YOUR_API_APP_ID \
  --authorization-server-audience=YOUR_API_APP_ID \
  --token-exchange-token-field=assertion \
  --token-exchange-params="grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&requested_token_use=on_behalf_of&scope=https://graph.microsoft.com/User.Read%20https://graph.microsoft.com/Mail.Read&subject_token_type=&requested_token_type="
```

## Config helpers

Use `parseConfig()` and `createConfig()` to load CLI + env settings for servers, passing the transport object from `@mcp-z/server`:

```ts
import { parseConfig } from '@mcp-z/oauth-microsoft';

const config = parseConfig(process.argv, process.env, { type: 'http', port: 3000 });
```

## Schemas and handler types

- `schemas` - Shared Zod schemas used by tools
- `EnrichedExtra` - Handler extra type with auth context

## Requirements

- Node.js >= 20

## Documentation

[API Docs](https://mcp-z.github.io/oauth-microsoft)
