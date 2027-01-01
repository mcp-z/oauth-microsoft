import '../../lib/env-loader.ts';
import { createLoopbackCallbackRouter, LoopbackOAuthProvider } from '@mcp-z/oauth-microsoft';
import assert from 'assert';
import express from 'express';
import type { Server } from 'http';
import { request as httpRequest } from 'http';
import Keyv from 'keyv';
import type { AddressInfo } from 'net';
import { createConfig } from '../../lib/config.ts';
import { assertRejected, waitOn } from '../../lib/oauth-callback-helpers.ts';
import { logger } from '../../lib/test-utils.ts';
import waitFor from '../../lib/wait-for.ts';

const config = createConfig();
const base = { service: 'outlook' as const, clientId: config.clientId, ...(config.clientSecret && { clientSecret: config.clientSecret }), tenantId: config.tenantId, scope: 'User.Read', headless: false };

describe('unit/loopback-callbacks', () => {
  describe('failed loopback callback', () => {
    // Starts a real sign-in and waits on it the way the middleware does, without opening a browser.
    async function startSignIn(provider: LoopbackOAuthProvider) {
      let descriptorUrl = '';
      await provider.getAccessToken().catch((error: unknown) => {
        descriptorUrl = (error as { descriptor: { url: string } }).descriptor.url;
      });
      const authUrl = new URL(descriptorUrl);
      const state = authUrl.searchParams.get('state') as string;
      const callback = new URL(authUrl.searchParams.get('redirect_uri') as string);
      callback.searchParams.set('state', state);
      return { callback, state, outcome: waitOn(provider, state) };
    }

    it('rejects the waiting call with the provider error when consent is cancelled', async () => {
      const store = new Keyv();
      const provider = new LoopbackOAuthProvider({ ...base, logger, tokenStore: store });
      const { callback, outcome } = await startSignIn(provider);
      callback.searchParams.set('error', 'access_denied');
      callback.searchParams.set('error_description', 'The user denied access');

      const response = await fetch(callback);
      await response.text();

      assert.strictEqual(response.status, 400);
      assertRejected(outcome, /access_denied.*The user denied access/);
    });

    it('rejects the waiting call when the callback carries no code', async () => {
      const store = new Keyv();
      const provider = new LoopbackOAuthProvider({ ...base, logger, tokenStore: store });
      const { callback, outcome } = await startSignIn(provider);

      const response = await fetch(callback);
      await response.text();

      assert.strictEqual(response.status, 400);
      assertRejected(outcome, /No authorization code received/);
    });

    it('returns 400 and keeps listening when the callback has no state', async () => {
      const store = new Keyv();
      const provider = new LoopbackOAuthProvider({ ...base, logger, tokenStore: store });
      const { callback, state, outcome } = await startSignIn(provider);
      const missingState = new URL(callback);
      missingState.searchParams.delete('state');
      missingState.searchParams.set('code', 'some-code');

      const response = await fetch(missingState);
      await response.text();

      assert.strictEqual(response.status, 400);
      assert.ok(!outcome.settled, 'a callback with no state must not settle the waiting call');

      // Prove the ephemeral server is still listening for the real state
      const cancelled = new URL(callback);
      cancelled.searchParams.set('error', 'access_denied');
      cancelled.searchParams.set('state', state);
      const cancelRes = await fetch(cancelled);
      await cancelRes.text();
      assert.strictEqual(cancelRes.status, 400);
      await waitFor('the loopback outcome to settle', () => (outcome.settled ? true : undefined));
      assertRejected(outcome, /^OAuth error: access_denied$/);
    });

    it('returns 400 and keeps listening when the callback state is not the flow state', async () => {
      const store = new Keyv();
      const provider = new LoopbackOAuthProvider({ ...base, logger, tokenStore: store });
      const { callback, state, outcome } = await startSignIn(provider);
      const wrongState = new URL(callback);
      wrongState.searchParams.set('state', 'some-other-state');
      wrongState.searchParams.set('code', 'some-code');

      const response = await fetch(wrongState);
      await response.text();

      assert.strictEqual(response.status, 400);
      assert.ok(!outcome.settled, 'a callback with a wrong state must not settle the waiting call');

      // Prove the ephemeral server is still listening for the real state
      const cancelled = new URL(callback);
      cancelled.searchParams.set('error', 'access_denied');
      cancelled.searchParams.set('state', state);
      const cancelRes = await fetch(cancelled);
      await cancelRes.text();
      assert.strictEqual(cancelRes.status, 400);
      await waitFor('the loopback outcome to settle', () => (outcome.settled ? true : undefined));
      assertRejected(outcome, /^OAuth error: access_denied$/);
    });

    it('rejects the waiting call when the callback request cannot be parsed', async () => {
      const store = new Keyv();
      const provider = new LoopbackOAuthProvider({ ...base, logger, tokenStore: store });
      const { callback, outcome } = await startSignIn(provider);

      // `//` is not a URL once resolved against the loopback base.
      const status = await new Promise<number>((resolve, reject) => {
        const request = httpRequest({ host: callback.hostname, port: callback.port, path: '//' }, (response) => {
          response.resume();
          response.on('end', () => resolve(response.statusCode as number));
        });
        request.on('error', reject);
        request.end();
      });

      assert.strictEqual(status, 500);
      assertRejected(outcome, /Invalid URL/);
    });
  });

  describe('failed persistent callback', () => {
    let callbackServer: Server;
    let callbackBase: string;
    let provider: LoopbackOAuthProvider;

    beforeEach(async () => {
      provider = new LoopbackOAuthProvider({ ...base, logger, tokenStore: new Keyv(), redirectUri: 'https://example.com/oauth/callback' });
      const app = express();
      app.use(createLoopbackCallbackRouter(provider));
      callbackServer = app.listen(0, '127.0.0.1');
      await new Promise<void>((resolve) => callbackServer.once('listening', resolve));
      callbackBase = `http://127.0.0.1:${(callbackServer.address() as AddressInfo).port}`;
    });

    afterEach(() => {
      callbackServer.close();
    });

    async function startPersistentSignIn() {
      let descriptorUrl = '';
      await provider.getAccessToken().catch((error: unknown) => {
        descriptorUrl = (error as { descriptor: { url: string } }).descriptor.url;
      });
      const state = new URL(descriptorUrl).searchParams.get('state') as string;
      return { state, outcome: waitOn(provider, state) };
    }

    // A failed callback that names no open sign-in fails nothing: the waiter is still open, which a cancelled
    // callback carrying the right state then proves by reaching it. No provider is involved.
    async function assertStillWaiting(state: string, outcome: { settled: boolean; value?: unknown; error?: unknown }) {
      assert.ok(!outcome.settled, 'a callback that names no open sign-in must not settle the waiting call');
      const cancelled = await fetch(`${callbackBase}/oauth/callback?error=access_denied&state=${state}`);
      await cancelled.text();
      assert.strictEqual(cancelled.status, 400);
      await waitFor('the loopback outcome to settle', () => (outcome.settled ? true : undefined));
      assertRejected(outcome, /^OAuth error: access_denied$/);
    }

    it('rejects the waiting call at once when consent is cancelled', async () => {
      const { state, outcome } = await startPersistentSignIn();

      const response = await fetch(`${callbackBase}/oauth/callback?error=access_denied&error_description=${encodeURIComponent('The user cancelled')}&state=${state}`);
      await response.text();

      assert.strictEqual(response.status, 400);
      assertRejected(outcome, /^OAuth error: access_denied: The user cancelled$/);
    });

    it('rejects the waiting call at once when the callback carries no code', async () => {
      const { state, outcome } = await startPersistentSignIn();

      const response = await fetch(`${callbackBase}/oauth/callback?state=${state}`);
      await response.text();

      assert.strictEqual(response.status, 400);
      assertRejected(outcome, /^No authorization code received$/);
    });

    it('fails nothing when an error callback carries no state', async () => {
      const { state, outcome } = await startPersistentSignIn();

      const response = await fetch(`${callbackBase}/oauth/callback?error=access_denied`);
      await response.text();

      assert.strictEqual(response.status, 400);
      await assertStillWaiting(state, outcome);
    });

    it('fails nothing when an error callback carries a state this process did not open', async () => {
      const { state, outcome } = await startPersistentSignIn();

      const response = await fetch(`${callbackBase}/oauth/callback?error=access_denied&state=unknown-state`);
      await response.text();

      assert.strictEqual(response.status, 400);
      await assertStillWaiting(state, outcome);
    });

    // An application with its own callback route reports a failed callback through the public method.
    it('failOAuthCallback rejects the waiting call for an open state', async () => {
      const { state, outcome } = await startPersistentSignIn();

      provider.failOAuthCallback({ state, error: 'access_denied', errorDescription: 'The user cancelled' });
      await waitFor('the loopback outcome to settle', () => (outcome.settled ? true : undefined));

      assertRejected(outcome, /^OAuth error: access_denied: The user cancelled$/);
    });

    it('failOAuthCallback fails nothing when it is given no state', async () => {
      const { state, outcome } = await startPersistentSignIn();

      provider.failOAuthCallback({ error: 'access_denied' });

      await assertStillWaiting(state, outcome);
    });

    it('failOAuthCallback fails nothing when it is given a state this process did not open', async () => {
      const { state, outcome } = await startPersistentSignIn();

      provider.failOAuthCallback({ state: 'unknown-state', error: 'access_denied' });

      await assertStillWaiting(state, outcome);
    });
  });
});
