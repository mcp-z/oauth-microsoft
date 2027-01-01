import '../../lib/env-loader.ts';
import { type OAuthConfig, parseConfig } from '@mcp-z/oauth-microsoft';
import assert from 'assert';
import type { LocalOAuthConfig } from '../../lib/config.ts';

/** The configuration of the modes with a Microsoft client of their own. */
const local = (config: OAuthConfig): LocalOAuthConfig => {
  assert.notStrictEqual(config.auth, 'authorization-server');
  return config as LocalOAuthConfig;
};

describe('parseConfig', () => {
  describe('Environment variables', () => {
    it('parses config with all environment variables', () => {
      const env = {
        MS_CLIENT_ID: 'test-client-id',
        MS_CLIENT_SECRET: 'test-client-secret',
        MS_TENANT_ID: 'common',
      };

      const config = local(parseConfig([], env));

      assert.strictEqual(config.clientId, 'test-client-id');
      assert.strictEqual(config.clientSecret, 'test-client-secret');
      assert.strictEqual(config.tenantId, 'common');
    });

    it('parses config with optional client secret omitted', () => {
      const env = {
        MS_CLIENT_ID: 'test-client-id',
        MS_TENANT_ID: 'organizations',
      };

      const config = local(parseConfig([], env));

      assert.strictEqual(config.clientId, 'test-client-id');
      assert.strictEqual(config.clientSecret, undefined);
      assert.strictEqual(config.tenantId, 'organizations');
    });

    it('throws error when MS_CLIENT_ID is missing', () => {
      const env = {
        MS_CLIENT_SECRET: 'test-client-secret',
        MS_TENANT_ID: 'common',
      };

      assert.throws(() => parseConfig([], env), {
        name: 'Error',
        message: 'Environment variable MS_CLIENT_ID is required for Microsoft OAuth',
      });
    });

    it('throws error when MS_TENANT_ID is missing', () => {
      const env = {
        MS_CLIENT_ID: 'test-client-id',
        MS_CLIENT_SECRET: 'test-client-secret',
      };

      assert.throws(() => parseConfig([], env), {
        name: 'Error',
        message: 'Environment variable MS_TENANT_ID is required for Microsoft OAuth',
      });
    });

    it('throws error when MS_CLIENT_ID is empty string', () => {
      const env = {
        MS_CLIENT_ID: '',
        MS_CLIENT_SECRET: 'test-client-secret',
        MS_TENANT_ID: 'common',
      };

      assert.throws(() => parseConfig([], env), {
        name: 'Error',
        message: 'Environment variable MS_CLIENT_ID is required for Microsoft OAuth',
      });
    });

    it('throws error when MS_TENANT_ID is empty string', () => {
      const env = {
        MS_CLIENT_ID: 'test-client-id',
        MS_CLIENT_SECRET: 'test-client-secret',
        MS_TENANT_ID: '',
      };

      assert.throws(() => parseConfig([], env), {
        name: 'Error',
        message: 'Environment variable MS_TENANT_ID is required for Microsoft OAuth',
      });
    });

    it('handles undefined environment variables correctly', () => {
      const env = {
        MS_CLIENT_ID: 'test-client-id',
        MS_CLIENT_SECRET: undefined,
        MS_TENANT_ID: 'consumers',
      };

      const config = local(parseConfig([], env));

      assert.strictEqual(config.clientId, 'test-client-id');
      assert.strictEqual(config.clientSecret, undefined);
      assert.strictEqual(config.tenantId, 'consumers');
    });

    it('supports all tenant ID variations', () => {
      const tenantIds = ['common', 'organizations', 'consumers', 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx'];

      for (const tenantId of tenantIds) {
        const env = {
          MS_CLIENT_ID: 'test-client-id',
          MS_TENANT_ID: tenantId,
        };

        const config = local(parseConfig([], env));
        assert.strictEqual(config.tenantId, tenantId);
      }
    });
  });

  describe('Default values', () => {
    it('defaults to loopback-oauth auth mode', () => {
      const env = { MS_CLIENT_ID: 'test-id', MS_TENANT_ID: 'common' };
      const config = local(parseConfig([], env));

      assert.strictEqual(config.auth, 'loopback-oauth');
    });

    it('defaults headless to false when not specified', () => {
      const env = { MS_CLIENT_ID: 'test-id', MS_TENANT_ID: 'common' };
      const config = local(parseConfig([], env));

      assert.strictEqual(config.headless, false);
    });
  });

  describe('CLI arguments', () => {
    it('parses --headless flag', () => {
      const env = { MS_CLIENT_ID: 'test-id', MS_TENANT_ID: 'common' };
      const config = local(parseConfig(['--headless'], env));

      assert.strictEqual(config.headless, true);
    });

    it('parses --redirect-uri', () => {
      const env = { MS_CLIENT_ID: 'test-id', MS_TENANT_ID: 'common' };
      const config = local(parseConfig(['--redirect-uri=https://api.example.com/callback'], env));

      assert.strictEqual(config.redirectUri, 'https://api.example.com/callback');
    });

    it('parses --tenant-id', () => {
      const env = { MS_CLIENT_ID: 'test-id', MS_TENANT_ID: 'common' };
      const config = local(parseConfig(['--tenant-id=organizations'], env));

      assert.strictEqual(config.tenantId, 'organizations');
    });

    it('CLI --headless overrides env HEADLESS', () => {
      const env = { MS_CLIENT_ID: 'test-id', MS_TENANT_ID: 'common', HEADLESS: 'false' };
      const config = local(parseConfig(['--headless'], env));

      assert.strictEqual(config.headless, true);
    });

    it('CLI --tenant-id overrides env MS_TENANT_ID', () => {
      const env = { MS_CLIENT_ID: 'test-id', MS_TENANT_ID: 'common' };
      const config = local(parseConfig(['--tenant-id=organizations'], env));

      assert.strictEqual(config.tenantId, 'organizations');
    });

    it('CLI --redirect-uri overrides env REDIRECT_URI', () => {
      const env = { MS_CLIENT_ID: 'test-id', MS_TENANT_ID: 'common', REDIRECT_URI: 'http://localhost:3000/old' };
      const config = local(parseConfig(['--redirect-uri=http://localhost:8080/oauth/callback'], env));

      assert.strictEqual(config.redirectUri, 'http://localhost:8080/oauth/callback');
    });
  });

  describe('Environment variable fallbacks', () => {
    it('uses HEADLESS env var', () => {
      const env = { MS_CLIENT_ID: 'test-id', MS_TENANT_ID: 'common', HEADLESS: 'true' };
      const config = local(parseConfig([], env));

      assert.strictEqual(config.headless, true);
    });

    it('refuses an argument without a value', () => {
      for (const name of ['redirect-uri', 'tenant-id']) {
        for (const args of [[`--${name}=`], [`--${name}`], [`--${name}`, '--headless']]) assert.throws(() => parseConfig(args, { MS_CLIENT_ID: 'test-id', MS_TENANT_ID: 'common' }), new RegExp(`--${name} is empty or has no value`));
      }
    });

    it('refuses a value for --headless and --no-headless', () => {
      for (const arg of ['--headless=', '--headless=true', '--no-headless=', '--no-headless=true']) assert.throws(() => parseConfig([arg], { MS_CLIENT_ID: 'test-id', MS_TENANT_ID: 'common' }), /do not pass a value/);
    });

    it('takes an empty REDIRECT_URI as not set', () => {
      const env = { MS_CLIENT_ID: 'test-id', MS_TENANT_ID: 'common' };
      assert.deepStrictEqual(parseConfig([], { ...env, REDIRECT_URI: '' }), parseConfig([], env));
    });

    it('uses REDIRECT_URI env var', () => {
      const env = { MS_CLIENT_ID: 'test-id', MS_TENANT_ID: 'common', REDIRECT_URI: 'http://localhost:8080/oauth/callback' };
      const config = local(parseConfig([], env));

      assert.strictEqual(config.redirectUri, 'http://localhost:8080/oauth/callback');
    });
  });

  describe('--auth argument', () => {
    describe('Valid modes', () => {
      it('parses --auth=loopback-oauth', () => {
        const env = { MS_CLIENT_ID: 'test-id', MS_TENANT_ID: 'common' };
        const config = local(parseConfig(['--auth=loopback-oauth'], env));

        assert.strictEqual(config.auth, 'loopback-oauth');
      });

      it('parses --auth=device-code', () => {
        const env = { MS_CLIENT_ID: 'test-id', MS_TENANT_ID: 'common' };
        const config = local(parseConfig(['--auth=device-code'], env));

        assert.strictEqual(config.auth, 'device-code');
      });
    });

    describe('Invalid modes', () => {
      it('throws error for invalid auth mode', () => {
        const env = { MS_CLIENT_ID: 'test-id', MS_TENANT_ID: 'common' };

        assert.throws(() => parseConfig(['--auth=invalid'], env), {
          message: /Invalid --auth value: "invalid"/,
        });
      });
    });

    describe('AUTH_MODE environment variable', () => {
      it('uses AUTH_MODE env var', () => {
        const env = { MS_CLIENT_ID: 'test-id', MS_TENANT_ID: 'common', AUTH_MODE: 'loopback-oauth' };
        const config = local(parseConfig([], env));

        assert.strictEqual(config.auth, 'loopback-oauth');
      });

      it('CLI --auth overrides AUTH_MODE env var', () => {
        const env = { MS_CLIENT_ID: 'test-id', MS_TENANT_ID: 'common', AUTH_MODE: 'loopback-oauth' };
        const config = local(parseConfig(['--auth=device-code'], env));

        assert.strictEqual(config.auth, 'device-code');
      });
    });
  });

  describe('Type structure', () => {
    it('returns correct type structure', () => {
      const env = {
        MS_CLIENT_ID: 'test-client-id',
        MS_CLIENT_SECRET: 'test-secret',
        MS_TENANT_ID: 'common',
      };

      const config = local(parseConfig([], env));

      assert.ok(typeof config.clientId === 'string');
      assert.ok(typeof config.clientSecret === 'string' || config.clientSecret === undefined);
      assert.ok(typeof config.tenantId === 'string');
      assert.ok(config.auth === 'loopback-oauth' || config.auth === 'device-code');
      assert.ok(typeof config.headless === 'boolean');
      assert.ok(typeof config.redirectUri === 'string' || config.redirectUri === undefined);
    });
  });

  describe('Transport validation', () => {
    it('allows loopback-oauth mode with stdio transport', () => {
      const env = { MS_CLIENT_ID: 'test-id', MS_TENANT_ID: 'common' };
      const config = local(parseConfig(['--auth=loopback-oauth'], env, { type: 'stdio' }));

      assert.strictEqual(config.auth, 'loopback-oauth');
    });

    it('allows device-code mode with stdio transport', () => {
      const env = { MS_CLIENT_ID: 'test-id', MS_TENANT_ID: 'common' };
      const config = local(parseConfig(['--auth=device-code'], env, { type: 'stdio' }));

      assert.strictEqual(config.auth, 'device-code');
    });

    it('refuses REDIRECT_URI with stdio transport', () => {
      const env = { MS_CLIENT_ID: 'test-id', MS_TENANT_ID: 'common', REDIRECT_URI: 'http://localhost:8080/oauth/callback' };

      assert.throws(() => parseConfig([], env, { type: 'stdio' }), /REDIRECT_URI requires HTTP transport/);
    });
  });
});

describe('parseConfig: --auth=authorization-server', () => {
  const HTTP = { type: 'http' as const, port: 3000 };
  const args = ['--auth=authorization-server', '--authorization-server-url=https://auth.example.com', '--authorization-server-client-id=mcp-microsoft'];
  const env = { AUTHORIZATION_SERVER_CLIENT_SECRET: 'the-secret-value' };

  it('returns the authorization server settings and needs no Microsoft client id or tenant id', () => {
    const config = parseConfig(args, env, HTTP);
    assert.strictEqual(config.auth, 'authorization-server');
    assert.ok(config.auth === 'authorization-server');
    assert.deepStrictEqual(config.authorizationServer, { issuer: 'https://auth.example.com', resource: 'http://localhost:3000/mcp', clientId: 'mcp-microsoft', clientSecret: 'the-secret-value' });
    assert.ok(!('clientId' in config), "no Microsoft client of this server's own");
    assert.ok(!('tenantId' in config), "no Microsoft tenant of this server's own");
  });

  it('reads the mode from AUTH_MODE, the address from BASE_URL, and the optional settings', () => {
    const config = parseConfig(
      ['--authorization-server-audience=api://the-api', '--token-exchange-url=https://auth.example.com/exchange', '--token-exchange-params=requested_token_use=on_behalf_of&grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer', '--token-exchange-token-field=assertion'],
      { ...env, AUTH_MODE: 'authorization-server', AUTHORIZATION_SERVER_URL: 'https://auth.example.com', AUTHORIZATION_SERVER_CLIENT_ID: 'c', BASE_URL: 'https://mcp.example.com' },
      HTTP
    );
    assert.ok(config.auth === 'authorization-server');
    assert.strictEqual(config.authorizationServer.resource, 'https://mcp.example.com/mcp');
    assert.strictEqual(config.authorizationServer.audience, 'api://the-api');
    assert.deepStrictEqual(config.authorizationServer.tokenExchange, {
      endpoint: 'https://auth.example.com/exchange',
      grantType: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      subjectTokenField: 'assertion',
      parameters: { requested_token_use: 'on_behalf_of' },
    });
  });

  it('refuses to start, naming the setting, when one is missing, empty, secret as CLI arg, non-HTTP, or --auth=dcr or a removed setting is used', () => {
    assert.throws(() => parseConfig(args.slice(0, 2), env, HTTP), /--authorization-server-client-id/);
    assert.throws(() => parseConfig(args, {}, HTTP), /AUTHORIZATION_SERVER_CLIENT_SECRET/);
    assert.throws(() => parseConfig([...args, '--authorization-server-client-secret=nope'], env, HTTP), /AUTHORIZATION_SERVER_CLIENT_SECRET/);
    assert.throws(() => parseConfig([...args, '--authorization-server-audience='], env, HTTP), /--authorization-server-audience/);
    assert.throws(() => parseConfig([...args, '--authorization-server-audience'], env, HTTP), /--authorization-server-audience/);
    assert.throws(() => parseConfig([...args, '--authorization-server-audience='], env, HTTP), /--authorization-server-audience is empty or has no value/);
    assert.deepStrictEqual(parseConfig(args, { ...env, AUTHORIZATION_SERVER_AUDIENCE: '' }, HTTP), parseConfig(args, env, HTTP));
    assert.throws(() => parseConfig(args, env, { type: 'stdio' }), /HTTP transport/);
    assert.throws(() => parseConfig(args, env), /HTTP transport/);
    assert.throws(() => parseConfig(['--auth=dcr'], { MS_CLIENT_ID: 'id', MS_TENANT_ID: 'common' }, HTTP), /--auth=dcr.*--auth=authorization-server/);
    assert.throws(() => parseConfig([], { MS_CLIENT_ID: 'id', MS_TENANT_ID: 'common', AUTH_MODE: 'dcr' }, HTTP), /--auth=dcr.*--auth=authorization-server/);
    assert.throws(() => parseConfig([], { MS_CLIENT_ID: 'id', MS_TENANT_ID: 'common', DCR_MODE: 'external' }, HTTP), /DCR_MODE.*--auth=authorization-server/);
    assert.throws(() => parseConfig([], { MS_CLIENT_ID: 'id', MS_TENANT_ID: 'common', DCR_STORE_URI: 'file:///x' }, HTTP), /DCR_STORE_URI.*--auth=authorization-server/);
    assert.throws(() => parseConfig([], { MS_CLIENT_ID: 'id', MS_TENANT_ID: 'common', DCR_VERIFY_URL: 'https://x.example.com' }, HTTP), /DCR_VERIFY_URL.*--auth=authorization-server/);
    assert.throws(() => parseConfig(['--dcr-mode=external'], { MS_CLIENT_ID: 'id', MS_TENANT_ID: 'common' }), /--dcr-mode.*--auth=authorization-server/);
    assert.throws(() => parseConfig(['--dcr-store-uri=file:///x'], { MS_CLIENT_ID: 'id', MS_TENANT_ID: 'common' }), /--dcr-store-uri.*--auth=authorization-server/);
    assert.throws(() => parseConfig(['--dcr-verify-url=https://x.example.com'], { MS_CLIENT_ID: 'id', MS_TENANT_ID: 'common' }), /--dcr-verify-url.*--auth=authorization-server/);
  });

  it('refuses the settings in any other mode, including the default, by argument or environment, and never shows the secret', () => {
    assert.throws(() => parseConfig(['--authorization-server-url=https://auth.example.com'], { MS_CLIENT_ID: 'id', MS_TENANT_ID: 'common' }, HTTP), /only used with --auth=authorization-server/);
    assert.throws(() => parseConfig(['--auth=loopback-oauth'], { MS_CLIENT_ID: 'id', MS_TENANT_ID: 'common', TOKEN_EXCHANGE_URL: 'https://auth.example.com/t' }, HTTP), /TOKEN_EXCHANGE_URL is only used with --auth=authorization-server/);
    assert.throws(
      () => parseConfig([], { MS_CLIENT_ID: 'id', MS_TENANT_ID: 'common', AUTHORIZATION_SERVER_CLIENT_SECRET: 'the-secret-value' }, HTTP),
      (error: unknown) => error instanceof Error && /AUTHORIZATION_SERVER_CLIENT_SECRET/.test(error.message) && !error.message.includes('the-secret-value')
    );
  });

  it('refuses --auth given without a value, and an invalid --auth value', () => {
    assert.throws(() => parseConfig(['--auth'], { MS_CLIENT_ID: 'id', MS_TENANT_ID: 'common' }, HTTP), /--auth is empty or has no value/);
    assert.throws(() => parseConfig(['--auth=external'], { MS_CLIENT_ID: 'id', MS_TENANT_ID: 'common' }, HTTP), /Invalid --auth value: "external".*authorization-server/);
  });

  it("does not look at other programs' variables", () => {
    assert.strictEqual(parseConfig([], { MS_CLIENT_ID: 'id', MS_TENANT_ID: 'common', TOKEN_EXCHANGE_SECRET: 'x', AUTHORIZATION_SERVER_PORT: '1' }, HTTP).auth, 'loopback-oauth');
  });

  it('rejects a non-object transport (such as a v2.6.5 string) with a clear error naming the expected shape', () => {
    for (const bad of ['stdio', 'http', null, { type: 'ws' }] as unknown[]) {
      assert.throws(() => parseConfig([], { MS_CLIENT_ID: 'id', MS_TENANT_ID: 'common' }, bad as never), /Invalid transport: expected \{ type: 'stdio' \| 'http', port\?: number \}/);
    }
  });
});
