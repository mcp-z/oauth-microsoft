/**
 * DcrOAuthProvider Tests
 *
 * Tests for the DcrOAuthProvider class which implements stateless OAuth 2.0 for
 * Dynamic Client Registration scenarios. authMiddleware() is covered, against the
 * saved test account, in test/integration/dcr-middleware.test.ts.
 */

import '../../lib/env-loader.ts';
import type { ProviderTokens } from '@mcp-z/oauth';
import { DcrOAuthProvider } from '@mcp-z/oauth-microsoft';
import assert from 'assert';
import Keyv from 'keyv';
import { KeyvFile } from 'keyv-file';
import * as path from 'path';
import { requiredEnv } from 'portable-env';

describe('DcrOAuthProvider', () => {
  // None of these tests makes a request: every token is valid, has no expiry, or cannot be refreshed.
  // Renewal through toAuthProvider() is covered against the real service in the live block below.
  const provider = new DcrOAuthProvider({
    clientId: 'test_client_id',
    clientSecret: 'test_client_secret',
    tenantId: 'common',
    scope: 'Mail.Read Mail.Send',
    verifyEndpoint: 'http://test.invalid/oauth/verify', // Not used in these tests
    logger: { info: () => {}, error: () => {}, warn: () => {}, debug: () => {} },
  });

  it('creates auth provider from valid tokens', async () => {
    const tokens: ProviderTokens = {
      accessToken: 'valid_access_token',
      refreshToken: 'valid_refresh_token',
      expiresAt: Date.now() + 3600000, // Valid for 1 hour
      scope: 'Mail.Read',
    };

    const auth = provider.toAuthProvider(tokens);
    const accessToken = await auth.getAccessToken();

    assert.strictEqual(accessToken, 'valid_access_token');
  });

  it('throws error when token expired and no refresh token', async () => {
    const tokens: ProviderTokens = {
      accessToken: 'expired_access_token',
      expiresAt: Date.now() - 1000, // Expired
      // No refresh token
    };

    const auth = provider.toAuthProvider(tokens);

    await assert.rejects(async () => {
      await auth.getAccessToken();
    }, /Access token expired and no refresh token available/);
  });

  it('handles tokens without expiry (assumes valid)', async () => {
    const tokens: ProviderTokens = {
      accessToken: 'no_expiry_token',
      // No expiresAt field
    };

    const auth = provider.toAuthProvider(tokens);
    const accessToken = await auth.getAccessToken();

    assert.strictEqual(accessToken, 'no_expiry_token');
  });

  it('supports multiple auth providers from same tokens', async () => {
    const tokens: ProviderTokens = {
      accessToken: 'shared_token',
      expiresAt: Date.now() + 3600000,
    };

    const auth1 = provider.toAuthProvider(tokens);
    const auth2 = provider.toAuthProvider(tokens);

    const token1 = await auth1.getAccessToken();
    const token2 = await auth2.getAccessToken();

    // Both should return the same token (stateless)
    assert.strictEqual(token1, 'shared_token');
    assert.strictEqual(token2, 'shared_token');
  });
});

// Integration tests with real Microsoft endpoints (require tokens from test-setup)
describe('DcrOAuthProvider - Integration with Microsoft APIs', () => {
  it('should refresh provider tokens with real Microsoft endpoint', async () => {
    // Load stored DCR tokens from test-setup
    const dcrTokenPath = path.join(process.cwd(), '.tokens/dcr.json');
    const dcrStore = new Keyv({
      store: new KeyvFile({ filename: dcrTokenPath }),
    });

    interface DcrTokenData {
      clientId: string;
      clientSecret: string;
      providerRefreshToken: string;
      providerAccessToken: string;
      providerExpiresAt: number;
    }

    let storedTokens: DcrTokenData | undefined;
    try {
      storedTokens = (await dcrStore.get('microsoft')) as DcrTokenData | undefined;
    } finally {
      await dcrStore.disconnect();
    }
    assert.ok(storedTokens, 'No stored DCR tokens - run the DCR flow first');

    const clientId = requiredEnv('MS_TEST_DCR_CLIENT_ID');
    const tenantId = process.env.MS_TEST_DCR_TENANT_ID || 'common';

    const realProvider = new DcrOAuthProvider({
      clientId,
      ...(process.env.MS_TEST_DCR_CLIENT_SECRET && { clientSecret: process.env.MS_TEST_DCR_CLIENT_SECRET }),
      tenantId,
      scope: 'https://graph.microsoft.com/Mail.Read https://graph.microsoft.com/User.Read',
      verifyEndpoint: 'http://test.invalid/oauth/verify',
      logger: { info: () => {}, error: () => {}, warn: () => {}, debug: () => {} },
    });

    // Test refresh with real Microsoft endpoint
    console.log('🔄 Refreshing tokens with real Microsoft endpoint...');
    const refreshedTokens = await realProvider.refreshAccessToken(storedTokens.providerRefreshToken);

    const updatedDcrStore = new Keyv({ store: new KeyvFile({ filename: dcrTokenPath }) });
    try {
      const latest = (await updatedDcrStore.get('microsoft')) as DcrTokenData | undefined;
      if (!latest) throw new Error('Stored Microsoft DCR credentials disappeared during refresh');
      await updatedDcrStore.set('microsoft', {
        ...latest,
        providerAccessToken: refreshedTokens.accessToken,
        providerRefreshToken: refreshedTokens.refreshToken ?? latest.providerRefreshToken,
        providerExpiresAt: refreshedTokens.expiresAt ?? latest.providerExpiresAt,
      });
    } finally {
      await updatedDcrStore.disconnect();
    }

    assert.ok(refreshedTokens.accessToken, 'Should return new access token');
    assert.ok(refreshedTokens.accessToken !== storedTokens.providerAccessToken || refreshedTokens.expiresAt, 'Should have new token or fresh expiry');
    console.log('✅ Refreshed token received');

    // Verify the refreshed token works by calling getUserEmail
    console.log('🔍 Verifying refreshed token with Microsoft Graph API...');
    const email = await realProvider.getUserEmail(refreshedTokens);
    assert.ok(email, 'Should get user email with refreshed token');
    assert.ok(email.includes('@'), 'Email should be valid format');
    console.log('✅ Verified user email');

    // The toAuthProvider() renewal path: expired tokens carrying the real saved refresh token get a new access token.
    // The replacement refresh token stays inside the closure; Microsoft keeps the refresh token just saved above valid.
    const expired = { accessToken: 'expired-access-token', refreshToken: refreshedTokens.refreshToken ?? storedTokens.providerRefreshToken, expiresAt: Date.now() - 1000 };
    const renewed = await realProvider.toAuthProvider(expired).getAccessToken();
    assert.ok(renewed && renewed !== expired.accessToken, 'toAuthProvider should renew an expired token with the real refresh token');
  });

  it('toAuthProvider fails with Token refresh failed for a bogus refresh token', async () => {
    const realProvider = new DcrOAuthProvider({
      clientId: requiredEnv('MS_TEST_DCR_CLIENT_ID'),
      ...(process.env.MS_TEST_DCR_CLIENT_SECRET && { clientSecret: process.env.MS_TEST_DCR_CLIENT_SECRET }),
      tenantId: process.env.MS_TEST_DCR_TENANT_ID || 'common',
      scope: 'https://graph.microsoft.com/Mail.Read',
      verifyEndpoint: 'http://test.invalid/oauth/verify',
      logger: { info: () => {}, error: () => {}, warn: () => {}, debug: () => {} },
    });

    await assert.rejects(() => realProvider.toAuthProvider({ accessToken: 'expired-access-token', refreshToken: 'invalid_refresh_token_12345', expiresAt: Date.now() - 1000 }).getAccessToken(), /Token refresh failed/);
  });

  it('should fail refresh with invalid token', async () => {
    const clientId = requiredEnv('MS_TEST_DCR_CLIENT_ID');
    const tenantId = process.env.MS_TEST_DCR_TENANT_ID || 'common';

    const realProvider = new DcrOAuthProvider({
      clientId,
      ...(process.env.MS_TEST_DCR_CLIENT_SECRET && { clientSecret: process.env.MS_TEST_DCR_CLIENT_SECRET }),
      tenantId,
      scope: 'https://graph.microsoft.com/Mail.Read',
      verifyEndpoint: 'http://test.invalid/oauth/verify',
      logger: { info: () => {}, error: () => {}, warn: () => {}, debug: () => {} },
    });

    // Test refresh with invalid token
    await assert.rejects(
      async () => {
        await realProvider.refreshAccessToken('invalid_refresh_token_12345');
      },
      /Token refresh failed/,
      'Should throw error for invalid refresh token'
    );
    console.log('✅ Invalid refresh token correctly rejected by Microsoft');
  });
});
