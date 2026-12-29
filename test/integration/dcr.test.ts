/**
 * DCR Integration Test
 * Validates complete DCR + OAuth + MCP flow using safe CLI APIs
 * No dangerous internal store manipulation helpers used
 */

import '../lib/env-loader.ts';
import { createServerRegistry } from '@mcp-z/client';
import assert from 'assert';
import Keyv from 'keyv';
import { requiredEnv } from 'portable-env';
import { MS_SCOPE } from '../lib/constants.ts';
import { startDcrTestServer } from '../lib/servers/dcr-test-server.ts';
import { logger } from '../lib/test-utils.ts';

// Check if manual mode is enabled (for OAuth flow tests only)
const MANUAL_MODE = process.env.TEST_INCLUDE_MANUAL === 'true';

describe('DCR Integration Test (Microsoft)', () => {
  it('should validate Microsoft DCR auth using registry.connect()', async function () {
    if (!MANUAL_MODE) {
      console.log('\n⚠️  Skipped: Set TEST_INCLUDE_MANUAL=true to run Microsoft DCR integration test\n');
      this.skip();
    }

    // DCR credentials - completely separate from loopback credentials
    const clientId = requiredEnv('MS_TEST_DCR_CLIENT_ID');
    const clientSecret = process.env.MS_TEST_DCR_CLIENT_SECRET;
    const tenantId = requiredEnv('MS_TEST_DCR_TENANT_ID');
    const redirectUri = requiredEnv('MS_TEST_DCR_REDIRECT_URI');

    // Parse redirect URI to get base URL (strip /oauth/callback path)
    const redirectUrl = new URL(redirectUri);
    const port = parseInt(redirectUrl.port, 10);
    const baseUrl = `${redirectUrl.protocol}//${redirectUrl.host}`;

    const redirects: string[] = [];
    let dcrCleanup: (() => Promise<void>) | undefined;
    try {
      // Note: CLI uses isolated token store per test - no production files touched

      // Start DCR test server
      console.log('🔧 Starting Microsoft DCR test server...');
      const serverResult = await startDcrTestServer({
        port,
        baseUrl,
        scopes: [MS_SCOPE],
        clientId,
        ...(clientSecret && { clientSecret }),
        tenantId,
        onCallbackRedirect: (location) => redirects.push(location),
      });
      dcrCleanup = serverResult.close;
      console.log(`✅ Microsoft DCR server running at ${serverResult.url}`);

      console.log('\n🚀 Testing Microsoft DCR authentication using registry.connect()...');

      const registry = createServerRegistry({
        'test-dcr': {
          type: 'http',
          url: `${baseUrl}/mcp`,
          env: {
            AUTH_MODE: 'dcr',
            DCR_MODE: 'self-hosted',
            MS_CLIENT_ID: clientId,
            MS_CLIENT_SECRET: clientSecret || '',
            MS_TENANT_ID: tenantId,
          },
        },
      });

      try {
        // connect should automatically handle self-hosted DCR authentication
        // Use in-memory token store for this test
        const testTokenStore = new Keyv();

        const client = await registry.connect('test-dcr', {
          oauth: { tokenStore: testTokenStore },
          logger,
        });
        console.log('✅ Connected to MCP server with Microsoft DCR authentication');

        // Verify we can list tools (proves DCR authentication worked)
        const toolsResponse = await client.listTools();
        const tools = toolsResponse.tools || [];
        assert.ok(Array.isArray(tools), 'Should return tools array after Microsoft DCR auth');
        assert.ok(tools.length > 0, 'Should have at least one tool');
        console.log(`✅ Found ${tools.length} tools via authenticated connection`);

        // Call echo tool to trigger auth middleware (which calls getUserEmail() to validate provider tokens)
        // This proves the Microsoft access tokens are actually valid and usable
        const echoResult = await client.callTool({ name: 'echo', arguments: { message: 'token-validation-test' } });
        const echoContent = echoResult.json<{ accountId?: string }>();
        assert.ok(echoContent.accountId, 'Should have accountId from Microsoft Graph API call');
        console.log(`✅ Provider tokens validated - user email: ${echoContent.accountId}`);

        // The real sign-in above went through the router's provider exchange; its redirect back to the client carries iss.
        assert.ok(redirects.length >= 1, 'the sign-in must have produced a callback redirect');
        const redirect = new URL(redirects[redirects.length - 1] as string);
        assert.ok(redirect.searchParams.get('code'), 'the redirect must carry the authorization code');
        assert.ok(redirect.searchParams.get('state'), 'the redirect must carry the client state');
        assert.strictEqual(redirect.searchParams.get('iss'), baseUrl, 'iss must be the issuer the metadata advertises');

        console.log('✅ Microsoft DCR integration test passed!');
      } catch (error) {
        console.error('❌ Microsoft DCR test failed:', error instanceof Error ? error.message : String(error));
        console.error('This may be expected - Microsoft credentials may not be properly configured');
        throw error;
      } finally {
        await registry.close();
      }
    } finally {
      if (dcrCleanup) {
        await dcrCleanup();
        console.log('🔒 Microsoft DCR test server closed');
      }
    }
  });

  it('should re-authenticate when tokens are expired (triggers browser)', async function () {
    if (!MANUAL_MODE) {
      console.log('\n⚠️  Skipped: Set TEST_INCLUDE_MANUAL=true to run expired token re-auth test\n');
      this.skip();
    }

    // DCR credentials - completely separate from loopback credentials
    const clientId = requiredEnv('MS_TEST_DCR_CLIENT_ID');
    const clientSecret = process.env.MS_TEST_DCR_CLIENT_SECRET;
    const tenantId = requiredEnv('MS_TEST_DCR_TENANT_ID');
    const redirectUri = requiredEnv('MS_TEST_DCR_REDIRECT_URI');

    // Parse redirect URI to get base URL
    const redirectUrl = new URL(redirectUri);
    const port = parseInt(redirectUrl.port, 10);
    const baseUrl = `${redirectUrl.protocol}//${redirectUrl.host}`;

    let dcrCleanup: (() => Promise<void>) | undefined;
    try {
      console.log('🔧 Starting Microsoft DCR test server...');
      const serverResult = await startDcrTestServer({
        port,
        baseUrl,
        scopes: [MS_SCOPE],
        clientId,
        ...(clientSecret && { clientSecret }),
        tenantId,
      });
      dcrCleanup = serverResult.close;

      const registry = createServerRegistry({
        'test-dcr': {
          type: 'http',
          url: `${baseUrl}/mcp`,
          env: {
            AUTH_MODE: 'dcr',
            DCR_MODE: 'self-hosted',
            MS_CLIENT_ID: clientId,
            MS_CLIENT_SECRET: clientSecret || '',
            MS_TENANT_ID: tenantId,
          },
        },
      });

      try {
        // Create token store with EXPIRED tokens to simulate stale state
        const testTokenStore = new Keyv();

        // Pre-populate with expired tokens (simulates stale cache)
        await testTokenStore.set(`dcr-tokens:${baseUrl}`, {
          accessToken: 'expired_access_token',
          refreshToken: 'invalid_refresh_token',
          expiresAt: Date.now() - 3600000, // Expired 1 hour ago
          clientId: 'old_client',
          clientSecret: 'old_secret',
        });

        console.log('\n🔄 Testing re-authentication with expired tokens...');
        console.log('   (Browser should open for fresh authorization)');

        // This should detect expired tokens and trigger full re-auth flow
        const client = await registry.connect('test-dcr', {
          oauth: { tokenStore: testTokenStore },
          logger,
        });

        // Verify connection works with fresh tokens
        const toolsResponse = await client.listTools();
        assert.ok((toolsResponse.tools?.length ?? 0) > 0, 'Should have tools after re-auth');

        // Verify provider tokens work
        const echoResult = await client.callTool({ name: 'echo', arguments: { message: 're-auth-test' } });
        const echoContent = echoResult.json<{ accountId?: string }>();
        assert.ok(echoContent.accountId, 'Should have accountId after re-authentication');

        console.log(`✅ Re-authenticated successfully - user: ${echoContent.accountId}`);
      } finally {
        await registry.close();
      }
    } finally {
      if (dcrCleanup) {
        await dcrCleanup();
      }
    }
  });
});
