import '../lib/env-loader.ts';
import { openUrl } from '@mcp-z/oauth';
import { AuthorizationServerProvider, type EnrichedExtra } from '@mcp-z/oauth-microsoft';
import { createHttpMcpRouter } from '@mcp-z/server';
import { Client, type OAuthClientInformationMixed, type OAuthClientProvider, type OAuthDiscoveryState, type OAuthTokens, StreamableHTTPClientTransport, UnauthorizedError } from '@modelcontextprotocol/client';
import { McpServer } from '@modelcontextprotocol/server';
import assert from 'assert';
import express from 'express';
import { createServer, type Server } from 'http';
import Keyv from 'keyv';
import { KeyvFile } from 'keyv-file';
import type { AddressInfo } from 'net';
import * as path from 'path';
import { requiredEnv } from 'portable-env';
import { CIMD_CLIENT_ID, CookieClient, createMicrosoftSignInService, registerMcpServer } from '../lib/better-auth-microsoft.ts';
import { MS_SCOPE } from '../lib/constants.ts';
import { logger } from '../lib/test-utils.ts';

const NODE_MAJOR = Number(process.versions.node.split('.')[0]);
const MANUAL_MODE = process.env.TEST_INCLUDE_MANUAL === 'true';

const listen = async (host = '127.0.0.1', port = 0): Promise<{ origin: string; server: Server; port: number }> => {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(port, host, resolve));
  const actualPort = (server.address() as AddressInfo).port;
  return { origin: `http://${host}:${actualPort}`, server, port: actualPort };
};

const closeServer = (server: Server): Promise<void> => {
  server.closeAllConnections?.();
  return new Promise((resolve) => server.close(() => resolve()));
};

class MemoryOAuthClientProvider implements OAuthClientProvider {
  authorizationUrl: URL | undefined;
  private information: OAuthClientInformationMixed | undefined;
  private saved: OAuthTokens | undefined;
  private verifier = '';
  private discovered: OAuthDiscoveryState | undefined;
  private readonly method: 'dcr' | 'cimd';
  private readonly redirect: string;

  constructor(method: 'dcr' | 'cimd', redirect: string) {
    this.method = method;
    this.redirect = redirect;
  }
  get redirectUrl() {
    return this.redirect;
  }
  get clientMetadataUrl() {
    return this.method === 'cimd' ? CIMD_CLIENT_ID : undefined;
  }
  get clientMetadata() {
    return { client_name: 'sdk-client', redirect_uris: [this.redirect], token_endpoint_auth_method: 'none', grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'], application_type: 'native' as const };
  }
  clientInformation() {
    return this.information;
  }
  saveClientInformation(information: OAuthClientInformationMixed) {
    this.information = information;
  }
  tokens() {
    return this.saved;
  }
  saveTokens(tokens: OAuthTokens) {
    this.saved = tokens;
  }
  redirectToAuthorization(url: URL) {
    this.authorizationUrl = url;
  }
  saveDiscoveryState(state: OAuthDiscoveryState) {
    this.discovered = state;
  }
  discoveryState() {
    return this.discovered;
  }
  saveCodeVerifier(verifier: string) {
    this.verifier = verifier;
  }
  codeVerifier() {
    return this.verifier;
  }
}

async function readSavedMicrosoftRefreshToken(): Promise<string> {
  const storePath = path.resolve('.tokens', 'dcr.json');
  const store = new Keyv({ store: new KeyvFile({ filename: storePath }) });
  try {
    const record = (await store.get('microsoft')) as { providerRefreshToken?: unknown } | undefined;
    if (!record || typeof record.providerRefreshToken !== 'string' || record.providerRefreshToken === '') {
      throw new Error(`No saved Microsoft refresh token in ${storePath} (key "microsoft"). Run ci-tokens seed or npm run test:setup.`);
    }
    return record.providerRefreshToken;
  } finally {
    await store.disconnect();
  }
}

function mountMicrosoftMcpServer(server: Server, provider: AuthorizationServerProvider, port: number): void {
  const app = express();
  const { withToolAuth } = provider.authMiddleware();
  const whoamiTool = withToolAuth({
    name: 'whoami',
    config: { description: "Returns the signed-in person's Microsoft email address." },
    handler: async (_args: unknown, extra: EnrichedExtra) => {
      const email = extra.authContext.accountId;
      return { content: [{ type: 'text' as const, text: JSON.stringify({ email }) }], structuredContent: { email } };
    },
  });

  const mcpServer = () => {
    const mcp = new McpServer({ name: 'oauth-microsoft-as-test', version: '1.0.0' });
    mcp.registerTool(whoamiTool.name, whoamiTool.config, async (extra) => whoamiTool.handler({}, extra as unknown as EnrichedExtra) as Promise<{ content: Array<{ type: 'text'; text: string }>; structuredContent: { email: string } }>);
    return mcp;
  };

  const metadata = provider.protectedResourceMetadata();
  for (const metadataPath of metadata.paths) app.get(metadataPath, (_req, res) => void res.json(metadata.document));
  app.use('/mcp', createHttpMcpRouter({ mcpServer, logger, port, bearerAuth: provider.bearerAuth() }));
  server.on('request', app);
}

const initializeRequest = (url: string, headers: Record<string, string>) =>
  fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'mcp-protocol-version': '2025-06-18', ...headers },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '0' } } }),
  });

// Better Auth and @modelcontextprotocol/client require Node >= 22 (URL.parse / WebCrypto / Better Auth runtime).
(NODE_MAJOR >= 22 ? describe : describe.skip)('integration/authorization-server: real Microsoft through Better Auth (CIMD and DCR)', () => {
  describe('automatic (local password sign-in, real Microsoft refresh token, no browser)', () => {
    const REDIRECT = 'http://127.0.0.1:59997/cb';
    let serviceShell: { origin: string; server: Server; port: number };
    let mcpShell: { origin: string; server: Server; port: number };
    let wrongAudShell: { origin: string; server: Server; port: number };
    let wrongResourceShell: { origin: string; server: Server; port: number };
    let service: ReturnType<typeof createMicrosoftSignInService>;
    let clientDocuments: Map<string, unknown>;
    let serverUrl: string;
    let wrongAudUrl: string;
    let wrongResourceUrl: string;
    const personEmail = 'local-test-person@example.test';
    const personPassword = 'test-password-at-least-16-chars';

    before(async () => {
      const clientId = requiredEnv('MS_TEST_DCR_CLIENT_ID');
      const clientSecret = requiredEnv('MS_TEST_DCR_CLIENT_SECRET');
      const tenantId = requiredEnv('MS_TEST_DCR_TENANT_ID');
      const scopes = (process.env.TEST_DCR_SCOPE || MS_SCOPE).split(/\s+/).filter(Boolean);
      const refreshToken = await readSavedMicrosoftRefreshToken();
      serviceShell = await listen('127.0.0.1');
      mcpShell = await listen('127.0.0.1');
      wrongAudShell = await listen('127.0.0.1');
      wrongResourceShell = await listen('127.0.0.1');
      serverUrl = `${mcpShell.origin}/mcp`;
      wrongAudUrl = `${wrongAudShell.origin}/mcp`;
      wrongResourceUrl = `${wrongResourceShell.origin}/mcp`;
      clientDocuments = new Map();

      service = createMicrosoftSignInService({
        origin: serviceShell.origin,
        secret: 'a-test-secret-that-is-at-least-thirty-two-characters-long',
        microsoft: { clientId, clientSecret, tenantId, scopes },
        resources: [serverUrl, wrongAudUrl, wrongResourceUrl],
        fetchClientMetadataResource: async (input) => {
          const doc = clientDocuments.get(String(input));
          return doc === undefined ? new Response('not found', { status: 404 }) : new Response(JSON.stringify(doc), { status: 200, headers: { 'content-type': 'application/json' } });
        },
      });
      serviceShell.server.on('request', service.app);

      // Sign up the local test person and link their real Microsoft refresh token (expired access token so Better Auth renews at Microsoft).
      const signup = new CookieClient();
      const signupRes = await signup.send(`${service.issuer}/sign-up/email`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: serviceShell.origin },
        body: JSON.stringify({ email: personEmail, password: personPassword, name: 'Test Person' }),
      });
      assert.strictEqual(signupRes.status, 200, `sign-up answered ${signupRes.status}`);
      const signupBody = (await signupRes.json()) as { user?: { id?: string } };
      const userId = signupBody.user?.id;
      assert.ok(userId, 'signed-up user has an id');

      const context = await service.auth.$context;
      await context.internalAdapter.createAccount({
        userId,
        providerId: 'microsoft',
        accountId: 'microsoft-real-test-account',
        refreshToken,
        accessToken: 'expired-access-token',
        accessTokenExpiresAt: new Date(Date.now() - 60_000),
        scope: scopes.join(' '),
      });

      const operatorHeaders = new Headers({ cookie: signup.cookieHeader(new URL(serviceShell.origin)) });
      const registered = await registerMcpServer(service, operatorHeaders, serverUrl);
      const provider = new AuthorizationServerProvider({
        authorizationServer: {
          issuer: service.issuer,
          resource: serverUrl,
          clientId: registered.clientId,
          clientSecret: registered.clientSecret,
          tokenExchange: { endpoint: service.tokenExchangeEndpoint },
        },
        logger,
      });
      await provider.start();
      mountMicrosoftMcpServer(mcpShell.server, provider, mcpShell.port);

      // Second server with a custom audience configured: must refuse a token issued for serverUrl.
      const wrongAudProvider = new AuthorizationServerProvider({
        authorizationServer: {
          issuer: service.issuer,
          resource: serverUrl,
          audience: 'api://different-audience',
          clientId: registered.clientId,
          clientSecret: registered.clientSecret,
          tokenExchange: { endpoint: service.tokenExchangeEndpoint },
        },
        logger,
      });
      await wrongAudProvider.start();
      mountMicrosoftMcpServer(wrongAudShell.server, wrongAudProvider, wrongAudShell.port);

      // Third server with a different default `resource` URL and NO `audience` override: must refuse a token issued for serverUrl.
      const wrongResourceProvider = new AuthorizationServerProvider({
        authorizationServer: {
          issuer: service.issuer,
          resource: wrongResourceUrl,
          clientId: registered.clientId,
          clientSecret: registered.clientSecret,
          tokenExchange: { endpoint: service.tokenExchangeEndpoint },
        },
        logger,
      });
      await wrongResourceProvider.start();
      mountMicrosoftMcpServer(wrongResourceShell.server, wrongResourceProvider, wrongResourceShell.port);
    });

    after(async () => {
      await Promise.all([serviceShell && closeServer(serviceShell.server), mcpShell && closeServer(mcpShell.server), wrongAudShell && closeServer(wrongAudShell.server), wrongResourceShell && closeServer(wrongResourceShell.server)]);
    });

    async function signInWithPassword(method: 'dcr' | 'cimd') {
      if (method === 'cimd') {
        clientDocuments.set(CIMD_CLIENT_ID, {
          client_id: CIMD_CLIENT_ID,
          client_name: 'sdk-client',
          redirect_uris: [REDIRECT],
          token_endpoint_auth_method: 'none',
          grant_types: ['authorization_code', 'refresh_token'],
          response_types: ['code'],
          application_type: 'native',
        });
      }
      const oauthProvider = new MemoryOAuthClientProvider(method, REDIRECT);
      const connect = async (): Promise<Client> => {
        const client = new Client({ name: 'sdk-client', version: '1.0.0' });
        await client.connect(new StreamableHTTPClientTransport(new URL(serverUrl), { authProvider: oauthProvider }));
        return client;
      };
      await assert.rejects(connect, UnauthorizedError);
      const authorize = oauthProvider.authorizationUrl;
      assert.ok(authorize, 'SDK client produced an authorization URL');

      const browser = new CookieClient();
      const atLogin = await browser.follow(authorize, (u) => u.pathname === '/login');
      const signInRes = await browser.send(`${service.issuer}/sign-in/email`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: serviceShell.origin },
        body: JSON.stringify({ email: personEmail, password: personPassword }),
      });
      assert.strictEqual(signInRes.status, 200, `sign-in answered ${signInRes.status}`);

      const atConsent = await browser.follow(authorize, (u) => u.pathname === '/consent' || u.href.startsWith(REDIRECT));
      let callback = atConsent;
      if (atConsent.pathname === '/consent') {
        const consentRes = await browser.send(`${service.issuer}/oauth2/consent`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', origin: serviceShell.origin },
          body: JSON.stringify({ accept: true, oauth_query: atConsent.search.slice(1) }),
        });
        assert.strictEqual(consentRes.status, 200, `consent answered ${consentRes.status}`);
        callback = new URL(((await consentRes.json()) as { url: string }).url);
      }
      assert.ok(atLogin.pathname === '/login');
      const code = callback.searchParams.get('code');
      assert.ok(code, 'callback carried authorization code');

      await new StreamableHTTPClientTransport(new URL(serverUrl), { authProvider: oauthProvider }).finishAuth(code, callback.searchParams.get('iss') ?? undefined);
      const tokens = await oauthProvider.tokens();
      assert.ok(tokens?.access_token, 'SDK client obtained an MCP access token');
      const registered = await oauthProvider.clientInformation();

      const client = await connect();
      try {
        const result = await client.callTool({ name: 'whoami', arguments: {} });
        return {
          clientId: registered?.client_id ?? '',
          accessToken: tokens.access_token,
          email: (result.structuredContent as { email?: string } | undefined)?.email,
          rawText: JSON.stringify(result.content),
        };
      } finally {
        await client.close();
      }
    }

    const emailsByMethod: Record<string, string> = {};

    for (const method of ['dcr', 'cimd'] as const) {
      it(`signs in as a ${method.toUpperCase()} client, renews at real Microsoft, and returns the real Microsoft account email`, async () => {
        const result = await signInWithPassword(method);
        if (method === 'cimd') {
          assert.strictEqual(result.clientId, CIMD_CLIENT_ID);
        } else {
          assert.ok(result.clientId && result.clientId !== CIMD_CLIENT_ID);
        }
        assert.ok(typeof result.email === 'string' && result.email.includes('@'), 'real Microsoft email returned');
        emailsByMethod[method] = result.email;

        // Provider token must never reach the MCP client.
        assert.ok(service.exchangedTokens.length > 0, 'token exchange produced a Microsoft access token');
        for (const msToken of service.exchangedTokens) {
          assert.ok(!result.accessToken.includes(msToken), 'Microsoft token must not appear in MCP access token');
          assert.ok(!result.rawText.includes(msToken), 'Microsoft token must not appear in tool response');
        }

        // Custom audience mismatch check.
        const refused = await initializeRequest(wrongAudUrl, { authorization: `Bearer ${result.accessToken}` });
        assert.strictEqual(refused.status, 401);

        // Default resource audience mismatch check (F6).
        const refusedResource = await initializeRequest(wrongResourceUrl, { authorization: `Bearer ${result.accessToken}` });
        assert.strictEqual(refusedResource.status, 401);
      });
    }

    it('returns the same real Microsoft account for both DCR and CIMD and challenges unauthenticated requests', async () => {
      assert.strictEqual(emailsByMethod.dcr, emailsByMethod.cimd);
      const unauth = await initializeRequest(serverUrl, {});
      assert.strictEqual(unauth.status, 401);
      assert.match(unauth.headers.get('www-authenticate') ?? '', /resource_metadata="[^"]*\/\.well-known\/oauth-protected-resource\/mcp"/);
    });
  });

  // Manual browser suite: runs only when TEST_INCLUDE_MANUAL=true.
  (MANUAL_MODE ? describe : describe.skip)('manual (real Microsoft browser sign-in, CIMD and DCR)', () => {
    let serviceShell: { origin: string; server: Server; port: number };
    let mcpShell: { origin: string; server: Server; port: number };
    let service: ReturnType<typeof createMicrosoftSignInService>;
    let clientDocuments: Map<string, unknown>;
    let serverUrl: string;

    before(async () => {
      const clientId = requiredEnv('MS_TEST_DCR_CLIENT_ID');
      const clientSecret = requiredEnv('MS_TEST_DCR_CLIENT_SECRET');
      const tenantId = requiredEnv('MS_TEST_DCR_TENANT_ID');
      const scopes = (process.env.TEST_DCR_SCOPE || MS_SCOPE).split(/\s+/).filter(Boolean);
      const redirectUri = requiredEnv('MS_TEST_DCR_REDIRECT_URI');
      const redirectUrl = new URL(redirectUri);
      const serviceHost = redirectUrl.hostname;
      const servicePort = Number(redirectUrl.port);
      serviceShell = await listen(serviceHost, servicePort);
      mcpShell = await listen('127.0.0.1');
      serverUrl = `${mcpShell.origin}/mcp`;
      clientDocuments = new Map();

      service = createMicrosoftSignInService({
        origin: serviceShell.origin,
        secret: 'a-test-secret-that-is-at-least-thirty-two-characters-long',
        microsoft: { clientId, clientSecret, tenantId, scopes, redirectUri },
        resources: [serverUrl],
        interactivePages: true,
        fetchClientMetadataResource: async (input) => {
          const doc = clientDocuments.get(String(input));
          return doc === undefined ? new Response('not found', { status: 404 }) : new Response(JSON.stringify(doc), { status: 200, headers: { 'content-type': 'application/json' } });
        },
      });
      serviceShell.server.on('request', service.app);

      const operator = new CookieClient();
      const opRes = await operator.send(`${service.issuer}/sign-up/email`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: serviceShell.origin },
        body: JSON.stringify({ email: 'operator@example.test', password: 'operator-password-16-chars', name: 'Operator' }),
      });
      assert.strictEqual(opRes.status, 200);
      const operatorHeaders = new Headers({ cookie: operator.cookieHeader(new URL(serviceShell.origin)) });
      const registered = await registerMcpServer(service, operatorHeaders, serverUrl);

      const provider = new AuthorizationServerProvider({
        authorizationServer: {
          issuer: service.issuer,
          resource: serverUrl,
          clientId: registered.clientId,
          clientSecret: registered.clientSecret,
          tokenExchange: { endpoint: service.tokenExchangeEndpoint },
        },
        logger,
      });
      await provider.start();
      mountMicrosoftMcpServer(mcpShell.server, provider, mcpShell.port);
    });

    after(async () => {
      await Promise.all([serviceShell && closeServer(serviceShell.server), mcpShell && closeServer(mcpShell.server)]);
    });

    for (const method of ['dcr', 'cimd'] as const) {
      it(`signs in via real Microsoft in the browser as a ${method.toUpperCase()} client and returns the real Microsoft account email`, async () => {
        const callbackShell = await listen('127.0.0.1');
        const redirect = `${callbackShell.origin}/cb`;
        try {
          if (method === 'cimd') {
            clientDocuments.set(CIMD_CLIENT_ID, {
              client_id: CIMD_CLIENT_ID,
              client_name: 'sdk-client',
              redirect_uris: [redirect],
              token_endpoint_auth_method: 'none',
              grant_types: ['authorization_code', 'refresh_token'],
              response_types: ['code'],
              application_type: 'native',
            });
          }
          const oauthProvider = new MemoryOAuthClientProvider(method, redirect);
          const connect = async (): Promise<Client> => {
            const client = new Client({ name: 'sdk-client', version: '1.0.0' });
            await client.connect(new StreamableHTTPClientTransport(new URL(serverUrl), { authProvider: oauthProvider }));
            return client;
          };
          await assert.rejects(connect, UnauthorizedError);
          const authorize = oauthProvider.authorizationUrl;
          assert.ok(authorize, 'SDK client produced an authorization URL');

          const codePromise = new Promise<{ code: string; iss?: string }>((resolve, reject) => {
            callbackShell.server.on('request', (req, res) => {
              const url = new URL(req.url ?? '/', callbackShell.origin);
              const code = url.searchParams.get('code');
              const error = url.searchParams.get('error');
              if (error) {
                res.statusCode = 400;
                res.end('Sign-in failed');
                reject(new Error(`Authorization error: ${error}`));
                return;
              }
              if (code) {
                res.statusCode = 200;
                res.end('Signed in. You may close this tab.');
                resolve({ code, iss: url.searchParams.get('iss') ?? undefined });
              }
            });
          });

          await openUrl(authorize.href);
          const { code, iss } = await codePromise;
          await new StreamableHTTPClientTransport(new URL(serverUrl), { authProvider: oauthProvider }).finishAuth(code, iss);

          const client = await connect();
          try {
            const result = await client.callTool({ name: 'whoami', arguments: {} });
            const email = (result.structuredContent as { email?: string } | undefined)?.email;
            assert.ok(typeof email === 'string' && email.includes('@'), 'real Microsoft email returned');
          } finally {
            await client.close();
          }
        } finally {
          await closeServer(callbackShell.server);
        }
      });
    }
  });
});
