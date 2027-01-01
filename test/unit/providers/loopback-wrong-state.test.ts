/**
 * Loopback OAuth wrong-state callback regression test (audit finding 14).
 *
 * Proves that a stray or forged callback with a mismatched state returns 400
 * and does NOT abort or close the ephemeral loopback callback server waiting
 * for the real sign-in flow.
 */

import '../../lib/env-loader.ts';
import { AuthRequiredError, LoopbackOAuthProvider } from '@mcp-z/oauth-microsoft';
import assert from 'assert';
import * as http from 'http';
import Keyv from 'keyv';

describe('LoopbackOAuthProvider wrong-state callback resilience', () => {
  it('answers 400 for wrong state and keeps listening for the real state', async () => {
    const provider = new LoopbackOAuthProvider({
      service: 'outlook',
      clientId: 'test-client-id',
      tenantId: 'common',
      scope: 'Mail.Read',
      headless: true,
      logger: { info: () => {}, error: () => {}, warn: () => {}, debug: () => {} },
      tokenStore: new Keyv(),
    });

    let authUrlStr = '';
    try {
      await provider.getAccessToken();
      assert.fail('Expected AuthRequiredError');
    } catch (err) {
      assert.ok(err instanceof AuthRequiredError);
      assert.strictEqual(err.descriptor.kind, 'auth_url');
      authUrlStr = err.descriptor.url;
    }

    const authUrl = new URL(authUrlStr);
    const redirectUri = authUrl.searchParams.get('redirect_uri');
    const realState = authUrl.searchParams.get('state');
    assert.ok(redirectUri, 'Expected redirect_uri in auth URL');
    assert.ok(realState, 'Expected state in auth URL');

    // 1. Send a wrong-state callback: must return 400 and keep the server alive.
    const wrongStateRes = await fetch(`${redirectUri}?code=forged-code&state=wrong-state`);
    const wrongStateBody = await wrongStateRes.text();
    assert.strictEqual(wrongStateRes.status, 400);
    assert.match(wrongStateBody, /Invalid or missing state parameter/i);

    // 2. Send a missing-state callback: must also return 400 and keep the server alive.
    const missingStateRes = await fetch(`${redirectUri}?code=forged-code`);
    const missingStateBody = await missingStateRes.text();
    assert.strictEqual(missingStateRes.status, 400);
    assert.match(missingStateBody, /Invalid or missing state parameter/i);

    // 3. Prove the server is STILL listening for the real state by sending an OAuth error with the real state.
    const realStateErrorRes = await fetch(`${redirectUri}?error=access_denied&state=${encodeURIComponent(realState)}`);
    const realStateBody = await realStateErrorRes.text();
    assert.strictEqual(realStateErrorRes.status, 400);
    assert.match(realStateBody, /access_denied/i);

    // 4. Prove the server closed AFTER handling the real-state callback (use agent: false so a fresh TCP connection is attempted).
    await assert.rejects(
      () =>
        new Promise((resolve, reject) => {
          const req = http.get(`${redirectUri}?error=access_denied&state=${encodeURIComponent(realState)}`, { agent: false }, resolve);
          req.on('error', reject);
        })
    );
  });
});
