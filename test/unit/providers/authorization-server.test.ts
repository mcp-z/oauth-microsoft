import '../../lib/env-loader.ts';
import type { VerifiedToken } from '@mcp-z/oauth';
import { AuthorizationServerProvider } from '@mcp-z/oauth-microsoft';
import { ProtocolError, ProtocolErrorCode } from '@modelcontextprotocol/server';
import assert from 'assert';
import { logger } from '../../lib/test-utils.ts';

describe('unit/providers/authorization-server', () => {
  const baseConfig = {
    issuer: 'https://auth.example.com',
    resource: 'https://mcp.example.com/mcp',
    clientId: 'mcp-microsoft',
    clientSecret: 'test-secret',
  };

  it('builds from plain config without parseConfig and exposes RFC 9728 metadata and bearerAuth', () => {
    const provider = new AuthorizationServerProvider({ authorizationServer: baseConfig, logger });
    const metadata = provider.protectedResourceMetadata();
    assert.strictEqual(metadata.document.resource, 'https://mcp.example.com/mcp');
    assert.deepStrictEqual(metadata.document.authorization_servers, ['https://auth.example.com']);
    assert.ok(metadata.paths.includes('/.well-known/oauth-protected-resource/mcp'));

    const bearer = provider.bearerAuth();
    assert.strictEqual(typeof bearer.verifier.verifyAccessToken, 'function');
    assert.strictEqual(bearer.expectedResource, 'https://mcp.example.com/mcp');
    assert.strictEqual(bearer.resourceMetadataUrl, 'https://mcp.example.com/.well-known/oauth-protected-resource/mcp');
  });

  it('passes audience through to AuthorizationServer when configured and refuses empty audience', () => {
    const provider = new AuthorizationServerProvider({
      authorizationServer: { ...baseConfig, audience: 'api://custom-aud' },
      logger,
    });
    assert.ok(provider.bearerAuth());

    assert.throws(() => new AuthorizationServerProvider({ authorizationServer: { ...baseConfig, audience: '' }, logger }), /audience/i);
  });

  it('toAuthProvider delegates to AuthorizationServer.providerAccess (custom getProviderAccess)', async () => {
    let seenSubject: string | undefined;
    const provider = new AuthorizationServerProvider({
      authorizationServer: {
        ...baseConfig,
        getProviderAccess: async (verified) => {
          seenSubject = verified.subject;
          return { accessToken: 'provider-access-tok', expiresAt: Date.now() + 300_000 };
        },
      },
      logger,
    });

    const verified: VerifiedToken = {
      token: 'mcp-tok',
      subject: 'user-123',
      clientId: 'client-1',
      scopes: ['openid', 'email'],
      expiresAt: Math.floor(Date.now() / 1000) + 600,
      resource: new URL('https://mcp.example.com/mcp'),
      claims: {},
    };

    const auth = provider.toAuthProvider(verified);
    assert.strictEqual(await auth.getAccessToken(), 'provider-access-tok');
    assert.strictEqual(seenSubject, 'user-123');
  });

  it('reads mail or falls back to userPrincipalName from Microsoft Graph /v1.0/me', async () => {
    const originalFetch = globalThis.fetch;
    try {
      const verified: VerifiedToken = {
        token: 'mcp-tok',
        subject: 'user-1',
        clientId: 'c',
        scopes: [],
        expiresAt: Math.floor(Date.now() / 1000) + 600,
        resource: new URL('https://mcp.example.com/mcp'),
        claims: {},
      };

      globalThis.fetch = (async (input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
        if (String(input) === 'https://graph.microsoft.com/v1.0/me') {
          return new Response(JSON.stringify({ mail: 'alice@contoso.com', userPrincipalName: 'alice_upn@contoso.onmicrosoft.com' }), { status: 200, headers: { 'content-type': 'application/json' } });
        }
        return originalFetch(input, init);
      }) as typeof fetch;

      const providerMail = new AuthorizationServerProvider({
        authorizationServer: { ...baseConfig, getProviderAccess: async () => ({ accessToken: 'tok-mail' }) },
        logger,
      });
      assert.strictEqual(await providerMail.getUserEmail(verified), 'alice@contoso.com');

      globalThis.fetch = (async (input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
        if (String(input) === 'https://graph.microsoft.com/v1.0/me') {
          return new Response(JSON.stringify({ mail: null, userPrincipalName: 'bob@contoso.onmicrosoft.com' }), { status: 200, headers: { 'content-type': 'application/json' } });
        }
        return originalFetch(input, init);
      }) as typeof fetch;

      const providerUpn = new AuthorizationServerProvider({
        authorizationServer: { ...baseConfig, getProviderAccess: async () => ({ accessToken: 'tok-upn' }) },
        logger,
      });
      assert.strictEqual(await providerUpn.getUserEmail(verified), 'bob@contoso.onmicrosoft.com');
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('authMiddleware refuses tool, resource, and prompt calls without a verified token from bearerAuth()', async () => {
    const provider = new AuthorizationServerProvider({ authorizationServer: baseConfig, logger });
    const { withToolAuth, withResourceAuth, withPromptAuth } = provider.authMiddleware();

    const tool = withToolAuth({ name: 'test', config: {}, handler: async (_args: unknown, _extra: unknown) => 'ok' });
    const resource = withResourceAuth({ name: 'test', config: {}, handler: async (_uri: URL, _vars: unknown, _extra: unknown) => 'ok' });
    const prompt = withPromptAuth({ name: 'test', config: {}, handler: async (_extra: unknown) => 'ok' });

    const assertRefused = async (fn: () => Promise<unknown>) => {
      await assert.rejects(fn, (error: unknown) => {
        assert.ok(error instanceof ProtocolError);
        assert.strictEqual(error.code, ProtocolErrorCode.InvalidRequest);
        assert.match(error.message, /bearerAuth\(\)/);
        return true;
      });
    };

    // Missing authInfo
    await assertRefused(() => tool.handler({}, {}));
    await assertRefused(() => resource.handler(new URL('file:///x'), {}, {}));
    await assertRefused(() => prompt.handler({}));

    // Forged authInfo not created by bearerAuth()
    const forgedExtra = { http: { authInfo: { token: 'forged', clientId: 'c', scopes: [], expiresAt: Math.floor(Date.now() / 1000) + 600 } } };
    await assertRefused(() => tool.handler({}, forgedExtra));
    await assertRefused(() => resource.handler(new URL('file:///x'), {}, forgedExtra));
    await assertRefused(() => prompt.handler(forgedExtra));
  });

  it('rejects a VerifiedToken issued by a different AuthorizationServerProvider instance', async () => {
    const { createServer } = await import('http');
    const server = createServer((req, res) => {
      const origin = `http://127.0.0.1:${(server.address() as import('net').AddressInfo).port}`;
      res.setHeader('content-type', 'application/json');
      if (req.url?.includes('.well-known')) return void res.end(JSON.stringify({ issuer: origin, introspection_endpoint: `${origin}/introspect`, token_endpoint: `${origin}/token` }));
      if (req.url === '/introspect') return void res.end(JSON.stringify({ active: true, sub: 'user-1', aud: 'https://mcp.example.com/mcp', client_id: 'c', scope: 'openid', exp: Math.floor(Date.now() / 1000) + 600 }));
      res.statusCode = 404;
      res.end('{}');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const origin = `http://127.0.0.1:${(server.address() as import('net').AddressInfo).port}`;
    try {
      const config = { ...baseConfig, issuer: origin };
      const providerA = new AuthorizationServerProvider({ authorizationServer: config, logger });
      const providerB = new AuthorizationServerProvider({ authorizationServer: config, logger });
      const authInfoFromA = await providerA.bearerAuth().verifier.verifyAccessToken('mcp-tok-a');

      assert.strictEqual(providerA.verifiedToken(authInfoFromA)?.subject, 'user-1');
      assert.strictEqual(providerB.verifiedToken(authInfoFromA), undefined);

      const toolB = providerB.authMiddleware().withToolAuth({ name: 'test', config: {}, handler: async (_args: unknown, _extra: unknown) => 'ok' });
      await assert.rejects(
        () => toolB.handler({}, { http: { authInfo: authInfoFromA } }),
        (error: unknown) => error instanceof ProtocolError && error.code === ProtocolErrorCode.InvalidRequest
      );
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('gives prompts the signed-in person, with and without arguments', async () => {
    const { createServer } = await import('http');
    const server = createServer((req, res) => {
      const origin = `http://127.0.0.1:${(server.address() as import('net').AddressInfo).port}`;
      res.setHeader('content-type', 'application/json');
      if (req.url?.includes('.well-known')) return void res.end(JSON.stringify({ issuer: origin, introspection_endpoint: `${origin}/introspect`, token_endpoint: `${origin}/token` }));
      return void res.end(JSON.stringify({ active: true, sub: 'user-1', aud: 'https://mcp.example.com/mcp', client_id: 'c', scope: 'openid', exp: Math.floor(Date.now() / 1000) + 600 }));
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const origin = `http://127.0.0.1:${(server.address() as import('net').AddressInfo).port}`;
    const originalFetch = globalThis.fetch;
    try {
      globalThis.fetch = (async (input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => (String(input).includes('graph.microsoft.com/v1.0/me') ? Response.json({ mail: 'person@example.com' }) : originalFetch(input, init))) as typeof fetch;
      const provider = new AuthorizationServerProvider({ authorizationServer: { ...baseConfig, issuer: origin, getProviderAccess: async () => ({ accessToken: 'tok' }) }, logger });
      const authInfo = await provider.bearerAuth().verifier.verifyAccessToken('mcp-tok');
      const { withPromptAuth } = provider.authMiddleware();
      type Extra = { http: unknown; authContext?: { accountId: string } };

      const plain = withPromptAuth({ name: 'plain', config: {}, handler: async (extra: Extra) => extra.authContext?.accountId });
      assert.strictEqual(await plain.handler({ http: { authInfo } }), 'person@example.com');

      const args = { topic: 'x' };
      const withArgs = withPromptAuth({ name: 'with-args', config: { argsSchema: {} }, handler: async (given: unknown, extra: Extra) => ({ given, accountId: extra.authContext?.accountId }) });
      assert.deepStrictEqual(await withArgs.handler(args, { http: { authInfo } }), { given: { topic: 'x' }, accountId: 'person@example.com' });
      await assert.rejects(
        () => withArgs.handler({ http: { authInfo } }, { http: {} }),
        (error: unknown) => error instanceof ProtocolError && error.code === ProtocolErrorCode.InvalidRequest
      );
    } finally {
      globalThis.fetch = originalFetch;
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('does not leak non-JSON Graph userinfo body in error or logger', async () => {
    const logged: unknown[] = [];
    const capturingLogger = {
      ...logger,
      error: (...args: unknown[]) => logged.push(args),
    };
    const { createServer } = await import('http');
    const server = createServer((req, res) => {
      const origin = `http://127.0.0.1:${(server.address() as import('net').AddressInfo).port}`;
      res.setHeader('content-type', 'application/json');
      if (req.url?.includes('.well-known')) return void res.end(JSON.stringify({ issuer: origin, introspection_endpoint: `${origin}/introspect`, token_endpoint: `${origin}/token` }));
      if (req.url === '/introspect') return void res.end(JSON.stringify({ active: true, sub: 'user-1', aud: 'https://mcp.example.com/mcp', client_id: 'c', scope: 'openid', exp: Math.floor(Date.now() / 1000) + 600 }));
      res.statusCode = 404;
      res.end('{}');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const origin = `http://127.0.0.1:${(server.address() as import('net').AddressInfo).port}`;
    const originalFetch = globalThis.fetch;
    try {
      globalThis.fetch = (async (input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
        if (String(input).includes('graph.microsoft.com/v1.0/me')) {
          return new Response('<html>SECRET_SENTINEL_BODY</html>', { status: 200, headers: { 'content-type': 'text/html' } });
        }
        return originalFetch(input, init);
      }) as typeof fetch;

      const provider = new AuthorizationServerProvider({
        authorizationServer: { ...baseConfig, issuer: origin, getProviderAccess: async () => ({ accessToken: 'tok-non-json' }) },
        logger: capturingLogger,
      });
      const authInfo = await provider.bearerAuth().verifier.verifyAccessToken('mcp-tok');
      const tool = provider.authMiddleware().withToolAuth({ name: 'test', config: {}, handler: async (_args: unknown, _extra: unknown) => 'ok' });

      await assert.rejects(
        () => tool.handler({}, { http: { authInfo } }),
        (error: unknown) => error instanceof ProtocolError && error.message.includes('Microsoft user information was not valid JSON') && !error.message.includes('SECRET_SENTINEL_BODY')
      );
      assert.ok(!JSON.stringify(logged).includes('SECRET_SENTINEL_BODY'), 'logger must not contain raw userinfo body');
    } finally {
      globalThis.fetch = originalFetch;
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('cancels the userinfo stream promptly when the response exceeds MAX_USERINFO_BYTES', async () => {
    let cancelled = false;
    const originalFetch = globalThis.fetch;
    try {
      globalThis.fetch = (async (input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
        if (String(input).includes('graph.microsoft.com/v1.0/me')) {
          const stream = new ReadableStream<Uint8Array>({
            pull(controller) {
              controller.enqueue(new Uint8Array(256 * 1024));
            },
            cancel() {
              cancelled = true;
            },
          });
          return new Response(stream, { status: 200, headers: { 'content-type': 'application/json' } });
        }
        return originalFetch(input, init);
      }) as typeof fetch;

      const provider = new AuthorizationServerProvider({
        authorizationServer: { ...baseConfig, getProviderAccess: async () => ({ accessToken: 'tok-huge' }) },
        logger,
      });
      const verified: VerifiedToken = {
        token: 'mcp-tok',
        subject: 'user-1',
        clientId: 'c',
        scopes: [],
        expiresAt: Math.floor(Date.now() / 1000) + 600,
        resource: new URL('https://mcp.example.com/mcp'),
        claims: {},
      };
      await assert.rejects(() => provider.getUserEmail(verified), /exceeded 1048576 bytes/);
      assert.strictEqual(cancelled, true, 'userinfo response stream must be cancelled when exceeding maxBytes');
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
