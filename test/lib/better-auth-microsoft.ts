/**
 * Test helper: a real Better Auth authorization server on loopback talking to real Microsoft Graph / Entra,
 * with RFC 8693 token exchange at `/exchange`, DCR, and CIMD.
 */

import { cimd } from '@better-auth/cimd';
import { fetchClientMetadataResource } from '@better-auth/cimd/node';
import { oauthProvider } from '@better-auth/oauth-provider';
import { betterAuth } from 'better-auth';
import { memoryAdapter } from 'better-auth/adapters/memory';
import { toNodeHandler } from 'better-auth/node';
import { genericOAuth, jwt } from 'better-auth/plugins';
import { createHash, timingSafeEqual } from 'crypto';
import express from 'express';

export const CIMD_CLIENT_ID = 'https://client.mcp-test.dev/client-metadata.json';

export interface McpServerClient {
  clientId: string;
  clientSecret: string;
  resource: string;
}

export interface MicrosoftSignInServiceOptions {
  origin: string;
  secret: string;
  microsoft: {
    clientId: string;
    clientSecret: string;
    tenantId: string;
    scopes: string[];
    redirectUri?: string;
  };
  resources: string[];
  servers?: McpServerClient[];
  fetchClientMetadataResource?: typeof fetchClientMetadataResource;
  /** Mounts minimal `/login` and `/consent` HTML pages for interactive browser sign-in (`TEST_INCLUDE_MANUAL=true`). */
  interactivePages?: boolean;
}

export function createMicrosoftAuth(options: MicrosoftSignInServiceOptions) {
  const db: Record<string, unknown[]> = {};
  for (const table of ['user', 'session', 'account', 'verification', 'jwks', 'oauthClient', 'oauthAccessToken', 'oauthRefreshToken', 'oauthConsent', 'oauthResource', 'oauthClientResource', 'oauthClientAssertion']) db[table] = [];
  return betterAuth({
    baseURL: options.origin,
    secret: options.secret,
    database: memoryAdapter(db),
    emailAndPassword: { enabled: true },
    disabledPaths: ['/token'],
    plugins: [
      jwt({ disableSettingJwtHeader: true }),
      genericOAuth({
        config: [
          {
            providerId: 'microsoft',
            authorizationUrl: `https://login.microsoftonline.com/${options.microsoft.tenantId}/oauth2/v2.0/authorize`,
            tokenUrl: `https://login.microsoftonline.com/${options.microsoft.tenantId}/oauth2/v2.0/token`,
            clientId: options.microsoft.clientId,
            clientSecret: options.microsoft.clientSecret,
            scopes: options.microsoft.scopes,
            ...(options.microsoft.redirectUri ? { redirectURI: options.microsoft.redirectUri } : {}),
            pkce: true,
            getUserInfo: async (tokens) => {
              if (!tokens.accessToken) return null;
              const response = await fetch('https://graph.microsoft.com/v1.0/me', {
                headers: { Authorization: `Bearer ${tokens.accessToken}` },
              });
              if (!response.ok) return null;
              const profile = (await response.json()) as { id?: string; mail?: string; userPrincipalName?: string; displayName?: string };
              const email = profile.mail || profile.userPrincipalName;
              if (!profile.id || !email) return null;
              return {
                id: profile.id,
                email,
                name: profile.displayName || email,
                emailVerified: true,
              };
            },
          },
        ],
      }),
      oauthProvider({
        loginPage: '/login',
        consentPage: '/consent',
        allowDynamicClientRegistration: true,
        allowUnauthenticatedClientRegistration: true,
        resources: options.resources,
        clientRegistrationDefaultResources: options.resources,
        silenceWarnings: { oauthAuthServerConfig: true, openidConfig: true },
      }),
      cimd({ fetchClientMetadataResource: options.fetchClientMetadataResource ?? fetchClientMetadataResource, metadataProfile: 'mcp-2026-07-28' }),
    ],
  });
}

const sha256 = (value: string) => createHash('sha256').update(value).digest();
const sameSecret = (given: string, expected: string) => timingSafeEqual(sha256(given), sha256(expected));
const identity = (resource: string) => resource.replace(/\/$/, '');

function callerCredentials(req: express.Request): { clientId: string; clientSecret: string } | undefined {
  const basic = /^Basic (.+)$/i.exec(req.headers.authorization ?? '')?.[1];
  try {
    if (basic) {
      const decoded = Buffer.from(basic, 'base64').toString();
      const colon = decoded.indexOf(':');
      if (colon < 0) return undefined;
      return { clientId: decodeURIComponent(decoded.slice(0, colon).replace(/\+/g, ' ')), clientSecret: decodeURIComponent(decoded.slice(colon + 1).replace(/\+/g, ' ')) };
    }
  } catch {
    return undefined;
  }
  const body = req.body as Record<string, string>;
  return { clientId: body.client_id ?? '', clientSecret: body.client_secret ?? '' };
}

function tokenExchange(app: express.Express, auth: ReturnType<typeof createMicrosoftAuth>, issuer: string, servers: McpServerClient[], onExchangedToken?: (token: string) => void): void {
  app.post('/exchange', express.urlencoded({ extended: false }), async (req, res) => {
    try {
      const body = req.body as Record<string, string>;
      if (body.grant_type !== 'urn:ietf:params:oauth:grant-type:token-exchange' || !body.subject_token) return void res.status(400).json({ error: 'invalid_request' });
      const caller = callerCredentials(req);
      const server = caller && servers.find((s) => s.clientId === caller.clientId);
      if (!caller || !server || !sameSecret(caller.clientSecret, server.clientSecret)) return void res.status(401).json({ error: 'invalid_client' });
      const introspected = await fetch(`${issuer}/oauth2/introspect`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ client_id: server.clientId, client_secret: server.clientSecret, token: body.subject_token }),
      });
      const info = (await introspected.json()) as { active?: boolean; sub?: string; aud?: string | string[] };
      const audiences = typeof info.aud === 'string' ? [info.aud] : Array.isArray(info.aud) ? info.aud : [];
      if (!info.active || !info.sub || !audiences.some((aud) => identity(aud) === identity(server.resource))) return void res.status(400).json({ error: 'invalid_grant' });
      const context = await auth.$context;
      const account = (await context.internalAdapter.findAccounts(info.sub)).find((a) => a.providerId === 'microsoft');
      if (!account) return void res.status(400).json({ error: 'invalid_target' });
      const access = (await auth.api.getAccessToken({ body: { accountId: account.id, userId: account.userId } })) as { accessToken: string; accessTokenExpiresAt?: string | Date };
      onExchangedToken?.(access.accessToken);
      const expiresIn = access.accessTokenExpiresAt ? Math.max(0, Math.floor((new Date(access.accessTokenExpiresAt).getTime() - Date.now()) / 1000)) : undefined;
      res.json({ access_token: access.accessToken, issued_token_type: 'urn:ietf:params:oauth:token-type:access_token', token_type: 'Bearer', expires_in: expiresIn });
    } catch {
      res.status(502).json({ error: 'server_error' });
    }
  });
}

export async function registerMcpServer(service: ReturnType<typeof createMicrosoftSignInService>, headers: Headers, resource: string): Promise<McpServerClient> {
  const created = (await service.auth.api.adminCreateOAuthClient({
    headers,
    body: { client_name: `mcp-server ${resource}`, redirect_uris: ['https://mcp-server.example/unused'], token_endpoint_auth_method: 'client_secret_post', grant_types: ['authorization_code'], resources: [resource] },
  })) as { client_id: string; client_secret: string };
  const server = { clientId: created.client_id, clientSecret: created.client_secret, resource };
  service.servers.push(server);
  return server;
}

export function createMicrosoftSignInService(options: MicrosoftSignInServiceOptions) {
  const auth = createMicrosoftAuth(options);
  const app = express();
  const servers = options.servers ?? [];
  const exchangedTokens: string[] = [];
  tokenExchange(app, auth, `${options.origin}/api/auth`, servers, (token) => exchangedTokens.push(token));

  const handler = toNodeHandler(auth);
  if (options.microsoft.redirectUri) {
    app.get(new URL(options.microsoft.redirectUri).pathname, (req, res) => {
      const query = req.url.includes('?') ? req.url.slice(req.url.indexOf('?')) : '';
      req.url = `/api/auth/callback/microsoft${query}`;
      return handler(req, res);
    });
  }

  if (options.interactivePages) {
    app.get('/login', (req, res) => {
      const oauthQuery = req.url.includes('?') ? req.url.slice(req.url.indexOf('?') + 1) : '';
      res.type('html').send(`<!doctype html><html><body><p>Signing in with Microsoft...</p><script>
        fetch('/api/auth/sign-in/social', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ provider: 'microsoft', callbackURL: '/', oauth_query: ${JSON.stringify(oauthQuery)} })
        }).then(r => r.json()).then(d => { if (d.url) location.href = d.url; });
      </script></body></html>`);
    });
    app.get('/consent', (req, res) => {
      const oauthQuery = req.url.includes('?') ? req.url.slice(req.url.indexOf('?') + 1) : '';
      res.type('html').send(`<!doctype html><html><body><p>Approving MCP client...</p><script>
        fetch('/api/auth/oauth2/consent', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ accept: true, oauth_query: ${JSON.stringify(oauthQuery)} })
        }).then(r => r.json()).then(d => { if (d.url) location.href = d.url; });
      </script></body></html>`);
    });
  }

  app.all('/api/auth/*splat', handler);
  return { auth, app, servers, exchangedTokens, issuer: `${options.origin}/api/auth`, tokenExchangeEndpoint: `${options.origin}/exchange` };
}

/** Minimal cookie-jar HTTP client for non-browser Better Auth password sign-in and consent. */
export class CookieClient {
  private cookies = new Map<string, Map<string, string>>();

  cookieHeader(url: URL): string {
    return [...(this.cookies.get(url.host) ?? new Map())].map(([name, value]) => `${name}=${value}`).join('; ');
  }

  private store(url: URL, res: Response): void {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(';');
      const eq = (pair as string).indexOf('=');
      const jar = this.cookies.get(url.host) ?? new Map<string, string>();
      const name = (pair as string).slice(0, eq).trim();
      const value = (pair as string).slice(eq + 1).trim();
      if (/max-age=0|expires=thu, 01 jan 1970/i.test(line) || value === '') jar.delete(name);
      else jar.set(name, value);
      this.cookies.set(url.host, jar);
    }
  }

  async send(input: string | URL, init: Omit<RequestInit, 'headers'> & { headers?: Record<string, string> } = {}): Promise<Response> {
    const url = new URL(input);
    const headers: Record<string, string> = { accept: 'text/html,application/xhtml+xml', ...(init.headers ?? {}) };
    const cookie = this.cookieHeader(url);
    if (cookie) headers.cookie = cookie;
    const res = await fetch(url, { ...init, headers, redirect: 'manual' });
    this.store(url, res);
    return res;
  }

  async follow(input: string | URL, stopAt: (url: URL) => boolean): Promise<URL> {
    let url = new URL(input);
    for (let hops = 0; hops < 20; hops++) {
      if (stopAt(url)) return url;
      const res = await this.send(url);
      let location = res.headers.get('location');
      if (!location && res.status === 200 && (res.headers.get('content-type') ?? '').includes('application/json')) {
        const body = (await res.clone().json()) as { redirect?: boolean; url?: string };
        if (body.redirect === true && typeof body.url === 'string') location = body.url;
      }
      if (!location) throw new Error(`Stopped unexpectedly at ${res.status} ${url.origin}${url.pathname}`);
      url = new URL(location, url);
    }
    throw new Error('Too many redirects');
  }
}
