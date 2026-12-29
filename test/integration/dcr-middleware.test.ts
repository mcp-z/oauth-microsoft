/**
 * DcrOAuthProvider.authMiddleware() against the saved test account (live).
 *
 * Reaches Microsoft Graph /me with the real token from .tokens/test/store.json
 * (renewed and saved back when needed). /oauth/verify is answered by the package's real
 * createDcrRouter over a real store holding that account's token as a stored DCR access token. Validates bearer token extraction, token verification,
 * auth context enrichment, and error handling.
 */

import '../lib/env-loader.ts';
import { dcrUtils, type ProviderTokens } from '@mcp-z/oauth';
import { createDcrRouter, DcrOAuthProvider, type EnrichedExtra, type ToolModule } from '@mcp-z/oauth-microsoft';
import type { CallToolResult } from '@modelcontextprotocol/server';
import assert from 'assert';
import express from 'express';
import type { Server } from 'http';
import Keyv from 'keyv';
import { z } from 'zod';
import { createConfig } from '../lib/config.ts';
import { MS_SCOPE } from '../lib/constants.ts';
import { listenOnFreePort } from '../lib/listen-on-free-port.ts';
import { getTestAccountToken, type TestAccountToken } from '../lib/test-account-token.ts';
import { createTestExtra, logger } from '../lib/test-utils.ts';

const config = createConfig();

// Set from the address the test server bound in startTestServer
let BASE_URL = '';
let VERIFY_ENDPOINT = '';

// The saved test account's real provider tokens and email, fetched once in before().
let realAccount: TestAccountToken;
let realProviderTokens: ProviderTokens;

// Simple test tool for middleware validation
const testTool = {
  name: 'test-tool',
  config: {
    title: 'Test Tool',
    description: 'Tool for testing authMiddleware',
    inputSchema: z.object({ message: z.string() }),
    outputSchema: z.object({ result: z.string() }),
  },
  handler: async (_args: unknown, extra: unknown) => {
    // Handler expects authContext to be present
    assert.ok((extra as EnrichedExtra).authContext, 'authContext should be present');
    assert.ok((extra as EnrichedExtra).authContext.auth, 'auth should be present');

    return {
      content: [{ type: 'text', text: JSON.stringify({ result: 'success' }) }],
      structuredContent: { result: 'success' },
    };
  },
} satisfies ToolModule;

// The package's real DCR router (real store) answers /oauth/verify; a plain middleware in front of it counts requests.
let testServer: Server | undefined;
const validBearerToken = 'valid_dcr_token';
let verifyCalls = 0;

async function startTestServer(): Promise<void> {
  const app = express();
  const bound = await listenOnFreePort(app, '127.0.0.1');
  testServer = bound.server;
  BASE_URL = `http://127.0.0.1:${bound.port}`;
  VERIFY_ENDPOINT = `${BASE_URL}/oauth/verify`;

  app.use('/oauth/verify', (_req, _res, next) => {
    verifyCalls++;
    next();
  });
  const store = new Keyv();
  app.use('/', createDcrRouter({ store, issuerUrl: BASE_URL, baseUrl: BASE_URL, scopesSupported: [MS_SCOPE], clientConfig: { clientId: config.clientId, ...(config.clientSecret && { clientSecret: config.clientSecret }), tenantId: config.tenantId } }));

  // A real stored access token for the real account, created through the package's own DCR utilities.
  const client = await dcrUtils.registerClient(store, { redirect_uris: ['http://localhost/cb'], token_endpoint_auth_method: 'client_secret_post' });
  await dcrUtils.setAccessToken(store, validBearerToken, {
    access_token: validBearerToken,
    token_type: 'Bearer',
    expires_in: 3600,
    scope: MS_SCOPE,
    client_id: client.client_id,
    providerTokens: realProviderTokens,
    created_at: Date.now(),
  });
}

function stopTestServer(): Promise<void> {
  return new Promise((resolve, reject) => {
    if (!testServer) {
      resolve();
      return;
    }

    testServer.close((err) => {
      if (err) reject(err);
      else resolve();
    });
  });
}

describe('DcrOAuthProvider.authMiddleware()', () => {
  let provider: DcrOAuthProvider;

  before(async () => {
    realAccount = await getTestAccountToken();
    realProviderTokens = { accessToken: realAccount.accessToken, scope: MS_SCOPE };
    await startTestServer();

    provider = new DcrOAuthProvider({
      clientId: config.clientId,
      ...(config.clientSecret && { clientSecret: config.clientSecret }),
      tenantId: config.tenantId,
      scope: MS_SCOPE,
      verifyEndpoint: VERIFY_ENDPOINT,
      logger,
    });
  });

  after(async () => {
    await stopTestServer();
  });

  it('throws error when Authorization header missing', async () => {
    const middleware = provider.authMiddleware();
    const wrappedTool = middleware.withToolAuth(testTool);

    const extra = createTestExtra({
      http: { req: new Request('http://test.local') }, // No Authorization header
    });

    try {
      await (wrappedTool.handler as (args: unknown, extra: unknown) => Promise<CallToolResult>)({ message: 'test' }, extra);
      assert.fail('Should have thrown error');
    } catch (error) {
      assert.ok(error instanceof Error);
      assert.ok(error.message.includes('Authorization') || error.message.includes('bearer'), `Expected auth error, got: ${error.message}`);
    }
  });

  it('throws error when bearer token is invalid', async () => {
    const middleware = provider.authMiddleware();
    const wrappedTool = middleware.withToolAuth(testTool);

    const extra = createTestExtra({
      http: { req: new Request('http://test.local', { headers: { authorization: 'Bearer invalid_token_12345' } }) },
    });

    try {
      await (wrappedTool.handler as (args: unknown, extra: unknown) => Promise<CallToolResult>)({ message: 'test' }, extra);
      assert.fail('Should have thrown error');
    } catch (error) {
      assert.ok(error instanceof Error);
      assert.ok(error.message.includes('verification failed') || error.message.includes('401'), `Expected verification error, got: ${error.message}`);
    }
  });

  it('enriches extra with authContext when token is valid', async () => {
    const middleware = provider.authMiddleware();
    const wrappedTool = middleware.withToolAuth(testTool);

    const extra = createTestExtra({
      http: { req: new Request('http://test.local', { headers: { authorization: `Bearer ${validBearerToken}` } }) },
    });

    // Tool handler validates authContext presence (will throw if missing)
    const result = await (wrappedTool.handler as (args: unknown, extra: unknown) => Promise<CallToolResult>)({ message: 'test' }, extra);

    assert.ok(result);
    assert.strictEqual((result.structuredContent as { result?: string }).result, 'success');
  });

  it('extracts bearer token from authInfo when present', async () => {
    const middleware = provider.authMiddleware();
    const wrappedTool = middleware.withToolAuth(testTool);

    const extra = createTestExtra({
      http: {
        req: new Request('http://test.local'),
        authInfo: {
          token: validBearerToken, // SDK already extracted token
          clientId: 'test-client',
          scopes: [],
        },
      },
    });

    // Tool handler validates authContext presence (will throw if missing)
    const result = await (wrappedTool.handler as (args: unknown, extra: unknown) => Promise<CallToolResult>)({ message: 'test' }, extra);

    assert.ok(result);
    assert.strictEqual((result.structuredContent as { result?: string }).result, 'success');
  });

  it('uses the provider tokens the bearer gate supplied without a second verify call', async () => {
    const middleware = provider.authMiddleware();
    const wrappedTool = middleware.withToolAuth(testTool);
    const extra = createTestExtra({
      http: {
        req: new Request('http://test.local'),
        // A token the verify endpoint does not know: only the gate's providerTokens can make this succeed.
        authInfo: { token: 'known-only-to-the-gate', clientId: 'test-client', scopes: [], providerTokens: realProviderTokens } as { token: string; clientId: string; scopes: string[] },
      },
    });

    const before = verifyCalls;
    const result = await (wrappedTool.handler as (args: unknown, extra: unknown) => Promise<CallToolResult>)({ message: 'test' }, extra);

    assert.strictEqual((result.structuredContent as { result?: string }).result, 'success');
    assert.strictEqual(verifyCalls, before, 'no verify request may be made');
  });

  it('verifies through the verify endpoint when no gate supplied provider tokens', async () => {
    const middleware = provider.authMiddleware();
    const wrappedTool = middleware.withToolAuth(testTool);
    const extra = createTestExtra({
      http: { req: new Request('http://test.local', { headers: { authorization: `Bearer ${validBearerToken}` } }) },
    });

    const before = verifyCalls;
    await (wrappedTool.handler as (args: unknown, extra: unknown) => Promise<CallToolResult>)({ message: 'test' }, extra);
    assert.strictEqual(verifyCalls, before + 1);

    const unknown = createTestExtra({
      http: { req: new Request('http://test.local', { headers: { authorization: 'Bearer unknown-token' } }) },
    });
    await assert.rejects((wrappedTool.handler as (args: unknown, extra: unknown) => Promise<CallToolResult>)({ message: 'test' }, unknown), /Token verification failed/);
  });

  it('handles case-insensitive Bearer prefix', async () => {
    const middleware = provider.authMiddleware();
    const wrappedTool = middleware.withToolAuth(testTool);

    // Test lowercase 'bearer'
    const extraLower = createTestExtra({
      http: { req: new Request('http://test.local', { headers: { authorization: `bearer ${validBearerToken}` } }) },
    });

    const resultLower = await (wrappedTool.handler as (args: unknown, extra: unknown) => Promise<CallToolResult>)({ message: 'test' }, extraLower);
    assert.ok(resultLower);

    // Test mixed case 'BeArEr'
    const extraMixed = createTestExtra({
      http: { req: new Request('http://test.local', { headers: { authorization: `BeArEr ${validBearerToken}` } }) },
    });

    const resultMixed = await (wrappedTool.handler as (args: unknown, extra: unknown) => Promise<CallToolResult>)({ message: 'test' }, extraMixed);
    assert.ok(resultMixed);
  });

  it('auth provider can get access token from provider tokens', async () => {
    const auth = provider.toAuthProvider(realProviderTokens);

    const accessToken = await auth.getAccessToken();

    assert.ok(accessToken);
    assert.strictEqual(accessToken, realProviderTokens.accessToken);
  });

  it('sets accountId to the real account email from getUserEmail()', async () => {
    const middleware = provider.authMiddleware();

    // Create tool that captures accountId
    let capturedAccountId: string | undefined;
    const captureTool = {
      name: 'capture-tool',
      config: testTool.config,
      handler: async (_args: unknown, extra: unknown) => {
        capturedAccountId = (extra as EnrichedExtra).authContext.accountId;
        return { content: [], structuredContent: { result: 'ok' } };
      },
    } satisfies ToolModule;

    const wrappedTool = middleware.withToolAuth(captureTool);

    const extra = createTestExtra({
      http: { req: new Request('http://test.local', { headers: { authorization: `Bearer ${validBearerToken}` } }) },
    });

    await (wrappedTool.handler as (args: unknown, extra: unknown) => Promise<CallToolResult>)({ message: 'test' }, extra);

    assert.strictEqual(capturedAccountId, realAccount.accountId, 'accountId should be the real account email');
  });
});
