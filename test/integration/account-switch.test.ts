import '../lib/env-loader.ts';
import { createLoopback, getActiveAccount } from '@mcp-z/oauth';
import { createLoopbackCallbackRouter, LoopbackOAuthProvider } from '@mcp-z/oauth-microsoft';
import type { CallToolResult } from '@modelcontextprotocol/server';
import assert from 'assert';
import express from 'express';
import Keyv from 'keyv';
import { requiredEnv } from 'portable-env';
import { MS_SCOPE } from '../lib/constants.ts';
import { listenOnFreePort } from '../lib/listen-on-free-port.ts';
import { logger } from '../lib/test-utils.ts';

const MANUAL_MODE = process.env.TEST_INCLUDE_MANUAL === 'true';

type SwitchResult = { type: string; email: string; isNew: boolean; totalAccounts: number };

describe('Account switch Integration Test (Microsoft)', () => {
  it('adds two accounts through real sign-ins', async function () {
    if (!MANUAL_MODE) {
      console.log('\n⚠️  Skipped: Set TEST_INCLUDE_MANUAL=true to run Microsoft two-account sign-in test\n');
      this.skip();
    }

    const clientId = requiredEnv('MS_CLIENT_ID');
    const clientSecret = process.env.MS_CLIENT_SECRET || undefined;
    const tenantId = requiredEnv('MS_TENANT_ID');

    const store = new Keyv();
    const auth = new LoopbackOAuthProvider({ service: 'outlook', clientId, clientSecret, tenantId, scope: MS_SCOPE, headless: false, logger, tokenStore: store });
    const { tools } = createLoopback({ service: 'outlook', store, logger, auth });
    const switchTool = tools.find((t) => t.name === 'account-switch');
    assert.ok(switchTool);
    const signIn = async (): Promise<SwitchResult> => (((await switchTool.handler({})) as CallToolResult).structuredContent as { result: SwitchResult }).result;

    console.log('\n🔐 Sign in as account A\n');
    const first = await signIn();
    assert.strictEqual(first.type, 'success');
    assert.strictEqual(first.isNew, true);
    assert.strictEqual(first.totalAccounts, 1);

    console.log('\n🔐 Sign in as a DIFFERENT account (B)\n');
    const second = await signIn();
    assert.notStrictEqual(second.email, first.email, `The provider returned the same account twice: ${second.email}`);
    assert.strictEqual(second.type, 'success');
    assert.strictEqual(second.isNew, true);
    assert.strictEqual(second.totalAccounts, 2);
    assert.strictEqual(await getActiveAccount(store, { service: 'outlook' }), second.email);

    // A real API call with each account's own token.
    assert.strictEqual(await auth.getUserEmail(first.email), first.email);
    assert.strictEqual(await auth.getUserEmail(second.email), second.email);
  });

  // One real sign-in through the persistent callback router; the person only signs in, the test sends every other request.
  it('keeps a completed persistent-callback sign-in completed after a repeated and a cancelled callback', async function () {
    if (!MANUAL_MODE) {
      console.log('\n⚠️  Skipped: Set TEST_INCLUDE_MANUAL=true to run Microsoft persistent-callback sign-in test\n');
      this.skip();
    }

    const clientId = requiredEnv('MS_CLIENT_ID');
    const clientSecret = process.env.MS_CLIENT_SECRET || undefined;
    const tenantId = requiredEnv('MS_TENANT_ID');

    const app = express();
    const { server, port } = await listenOnFreePort(app, '127.0.0.1');
    try {
      // A loopback redirect on a fresh port with the /callback path the ephemeral flow already uses with this client.
      const auth = new LoopbackOAuthProvider({ service: 'outlook', clientId, clientSecret, tenantId, scope: MS_SCOPE, headless: false, logger, tokenStore: new Keyv(), redirectUri: `http://localhost:${port}/callback` });
      const router = createLoopbackCallbackRouter(auth);
      let firstCallback: URL | undefined;
      const firstCallbackAnswered = new Promise<URL>((resolve) => {
        app.get('/callback', (req, res, next) => {
          if (!firstCallback) {
            const url = new URL(req.originalUrl, `http://127.0.0.1:${port}`);
            firstCallback = url;
            res.once('finish', () => resolve(url));
          }
          // The router serves /oauth/callback; the redirect path is the one the test client is known to accept.
          req.url = `/oauth/callback${req.url.slice('/callback'.length)}`;
          router(req, res, next);
        });
      });

      console.log('\n🔐 Sign in once; the test then repeats and cancels the callback itself\n');
      const signIn = auth.login();
      const first = await firstCallbackAnswered;
      const state = first.searchParams.get('state');
      assert.ok(state, 'the provider redirect must carry the sign-in state');

      // A repeated callback (the provider has already used the code) and a cancelled one, both after the sign-in completed.
      const repeated = await fetch(`http://127.0.0.1:${port}${first.pathname}${first.search}`);
      await repeated.text();
      const cancelled = await fetch(`http://127.0.0.1:${port}/callback?error=access_denied&state=${state}`);
      await cancelled.text();

      assert.strictEqual(repeated.status, 500);
      assert.strictEqual(cancelled.status, 400);
      const email = await signIn; // rejects if either callback was reported as a failed sign-in
      assert.ok(email.includes('@'), 'the completed sign-in must still resolve with the account email');
    } finally {
      server.close();
    }
  });
});
