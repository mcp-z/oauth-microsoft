/**
 * DcrTokenVerifier Unit Tests
 *
 * The verifier calls the package's real createDcrRouter over a real in-memory store. Its tokens are
 * stored through dcrUtils, as the router itself stores them; no request leaves the machine.
 */

import '../../lib/env-loader.ts';
import { dcrUtils } from '@mcp-z/oauth';
import { createDcrRouter, DcrTokenVerifier } from '@mcp-z/oauth-microsoft';
import assert from 'assert';
import express from 'express';
import type { Server } from 'http';
import Keyv from 'keyv';
import { listenOnFreePort } from '../../lib/listen-on-free-port.ts';

describe('DcrTokenVerifier', () => {
  let server: Server;
  let verifier: DcrTokenVerifier;
  let clientId: string;
  let storedAt: number;
  const providerTokens = { accessToken: 'stored-provider-access-token', refreshToken: 'stored-provider-refresh-token', expiresAt: Date.now() + 3600000, scope: 'Mail.Read Mail.Send' };

  before(async () => {
    const store = new Keyv();
    const app = express();
    const bound = await listenOnFreePort(app, '127.0.0.1');
    server = bound.server;
    const baseUrl = `http://127.0.0.1:${bound.port}`;
    app.use('/', createDcrRouter({ store, issuerUrl: baseUrl, baseUrl, scopesSupported: ['Mail.Read', 'Mail.Send'], clientConfig: { clientId: 'test-client-id', tenantId: 'common' } }));
    verifier = new DcrTokenVerifier(`${baseUrl}/oauth/verify`);

    clientId = (await dcrUtils.registerClient(store, { redirect_uris: ['http://localhost/cb'], token_endpoint_auth_method: 'client_secret_post' })).client_id;
    storedAt = Date.now();
    const stored = { token_type: 'Bearer' as const, expires_in: 3600, scope: 'Mail.Read Mail.Send', client_id: clientId, providerTokens };
    await dcrUtils.setAccessToken(store, 'valid_token', { ...stored, access_token: 'valid_token', created_at: storedAt });
    // Stored two hours ago with a one hour lifetime.
    await dcrUtils.setAccessToken(store, 'expired_token', { ...stored, access_token: 'expired_token', created_at: storedAt - 2 * 3600000 });
  });

  after(() => {
    server.close();
  });

  it('verifies a valid token', async () => {
    const authInfo = await verifier.verifyAccessToken('valid_token');

    assert.ok(authInfo);
    assert.strictEqual(authInfo.token, 'valid_token');
    assert.strictEqual(authInfo.clientId, clientId);
    assert.deepStrictEqual(authInfo.scopes, ['Mail.Read', 'Mail.Send']);
    assert.strictEqual(authInfo.expiresAt, storedAt + 3600000);
    assert.ok(authInfo.expiresAt > Date.now());
    assert.ok(authInfo.providerTokens);
    assert.strictEqual(authInfo.providerTokens.accessToken, providerTokens.accessToken);
  });

  it('throws error for expired token', async () => {
    await assert.rejects(async () => {
      await verifier.verifyAccessToken('expired_token');
    }, /Access token has expired/);
  });

  it('throws error for invalid token', async () => {
    await assert.rejects(async () => {
      await verifier.verifyAccessToken('invalid_token');
    }, /Unknown or expired access token/);
  });

  it('throws error for missing token', async () => {
    await assert.rejects(async () => {
      await verifier.verifyAccessToken('');
    }, /Token verification failed.*Missing or invalid Authorization header/);
  });
});
