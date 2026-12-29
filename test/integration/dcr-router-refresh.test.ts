/**
 * DCR router refresh refusals against the real Microsoft token endpoint (live).
 *
 * A refresh token Microsoft does not recognize is refused by Microsoft itself with invalid_grant; the
 * test app's real saved refresh token with a wrong client secret is refused with invalid_client.
 * No fake token server and no redirected fetch.
 */
import '../lib/env-loader.ts';
import { dcrUtils } from '@mcp-z/oauth';
import { createDcrRouter } from '@mcp-z/oauth-microsoft';
import { OAuthError as ClientOAuthError, OAuthErrorCode as ClientOAuthErrorCode, refreshAuthorization } from '@modelcontextprotocol/client';
import assert from 'assert';
import express from 'express';
import Keyv from 'keyv';
import { KeyvFile } from 'keyv-file';
import * as path from 'path';
import { requiredEnv } from 'portable-env';
import { listenOnFreePort } from '../lib/listen-on-free-port.ts';

describe('integration/dcr-router-refresh', () => {
  const tenantId = process.env.MS_TEST_DCR_TENANT_ID || 'common';

  const setup = async (clientConfig: { clientId: string; clientSecret?: string; tenantId: string }, providerRefreshToken: string) => {
    const store = new Keyv();
    const app = express();
    const { server, port } = await listenOnFreePort(app, '127.0.0.1');
    const baseUrl = `http://127.0.0.1:${port}`;
    app.use('/', createDcrRouter({ store, issuerUrl: baseUrl, baseUrl, scopesSupported: ['read'], clientConfig }));
    const client = await dcrUtils.registerClient(store, { redirect_uris: ['http://localhost/cb'], token_endpoint_auth_method: 'client_secret_post' });
    await dcrUtils.setRefreshToken(store, 'refresh-1', {
      access_token: 'access-1',
      token_type: 'Bearer',
      expires_in: 3600,
      refresh_token: 'refresh-1',
      scope: 'read',
      client_id: client.client_id,
      providerTokens: { accessToken: 'provider-access', refreshToken: providerRefreshToken },
      created_at: Date.now(),
    });
    return { baseUrl, server, client };
  };
  const refreshRequest = (baseUrl: string, client: { client_id: string; client_secret?: string }) =>
    fetch(`${baseUrl}/oauth/token`, {
      method: 'POST',
      body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: 'refresh-1', client_id: client.client_id, client_secret: client.client_secret ?? '' }),
    });

  it('answers 400 invalid_grant for a refresh token Microsoft refuses, which the SDK client raises as its InvalidGrant error', async () => {
    const { baseUrl, server, client } = await setup({ clientId: requiredEnv('MS_TEST_DCR_CLIENT_ID'), ...(process.env.MS_TEST_DCR_CLIENT_SECRET && { clientSecret: process.env.MS_TEST_DCR_CLIENT_SECRET }), tenantId }, 'bogus-provider-refresh-token');
    try {
      const response = await refreshRequest(baseUrl, client);
      assert.strictEqual(response.status, 400);
      assert.strictEqual(response.headers.get('www-authenticate'), null);
      assert.strictEqual(((await response.json()) as { error?: string }).error, 'invalid_grant');

      await assert.rejects(
        refreshAuthorization(baseUrl, {
          metadata: { issuer: baseUrl, authorization_endpoint: `${baseUrl}/oauth/authorize`, token_endpoint: `${baseUrl}/oauth/token`, response_types_supported: ['code'] },
          clientInformation: client,
          refreshToken: 'refresh-1',
        }),
        (error: unknown) => error instanceof ClientOAuthError && error.code === ClientOAuthErrorCode.InvalidGrant
      );
    } finally {
      server.close();
    }
  });

  it('keeps 502 for a refusal that is not invalid_grant (Microsoft answers invalid_client for a wrong client secret)', async () => {
    const dcrStore = new Keyv({ store: new KeyvFile({ filename: path.join(process.cwd(), '.tokens/dcr.json') }) });
    let saved: { providerRefreshToken?: string } | undefined;
    try {
      saved = (await dcrStore.get('microsoft')) as { providerRefreshToken?: string } | undefined;
    } finally {
      await dcrStore.disconnect();
    }
    assert.ok(saved?.providerRefreshToken, 'No stored DCR tokens - run the DCR flow first');
    const { baseUrl, server, client } = await setup({ clientId: requiredEnv('MS_TEST_DCR_CLIENT_ID'), clientSecret: 'wrong-client-secret', tenantId }, saved.providerRefreshToken);
    try {
      assert.strictEqual((await refreshRequest(baseUrl, client)).status, 502);
    } finally {
      server.close();
    }
  });
});
