/**
 * Microsoft OAuth configuration parsing from CLI arguments and environment variables.
 *
 * This module provides utilities to parse Microsoft OAuth configuration from
 * CLI arguments and environment variables, following the same pattern as @mcp-z/server's
 * parseConfig().
 */

import { parseAuthorizationServerConfig } from '@mcp-z/oauth';
import { parseArgs } from 'util';
import type { OAuthConfig } from '../types.ts';

// Re-export for direct imports from config.ts
export type { OAuthConfig };

/**
 * Auth mode type (from OAuthConfig)
 */
type AuthMode = 'loopback-oauth' | 'device-code' | 'authorization-server';

/**
 * Parse OAuth mode string into auth mode.
 *
 * @param value - OAuth mode string ('loopback-oauth', 'device-code', or 'authorization-server')
 * @returns Parsed auth mode
 * @throws Error if value is invalid
 *
 * @example Valid formats
 * ```typescript
 * parseAuthMode('loopback-oauth')       // { auth: 'loopback-oauth' }
 * parseAuthMode('device-code')          // { auth: 'device-code' }
 * parseAuthMode('authorization-server') // { auth: 'authorization-server' }
 * ```
 */
function parseAuthMode(value: string): {
  auth: AuthMode;
} {
  if (value === 'dcr') {
    throw new Error('--auth=dcr is no longer supported: use --auth=authorization-server to let an authorization server sign people in (see the README)');
  }
  if (value !== 'loopback-oauth' && value !== 'device-code' && value !== 'authorization-server') {
    throw new Error(`Invalid --auth value: "${value}". Valid values: loopback-oauth, device-code, authorization-server`);
  }

  return {
    auth: value as AuthMode,
  };
}

/**
 * Transport type for MCP servers
 *
 * - 'stdio': Standard input/output transport
 * - 'http': HTTP transport
 */
export type TransportType = 'stdio' | 'http';

/**
 * Parse Microsoft OAuth configuration from CLI arguments and environment variables.
 *
 * CLI Arguments:
 * - --auth: OAuth mode ('loopback-oauth' | 'device-code' | 'authorization-server')
 *   - Default: 'loopback-oauth' (if flag is omitted)
 * - --headless: Disable browser opening for OAuth flow (default: false, true in test env)
 * - --redirect-uri: Override OAuth redirect URI (default: ephemeral loopback)
 * - --tenant-id: Override Microsoft tenant ID
 * - --authorization-server-url, --authorization-server-client-id, --authorization-server-audience,
 *   --token-exchange-url, --token-exchange-params, --token-exchange-token-field (and AUTHORIZATION_SERVER_CLIENT_SECRET in the
 *   environment): with --auth=authorization-server, see `parseAuthorizationServerConfig` in @mcp-z/oauth
 *
 * Required environment variables (not in authorization-server mode, where no Microsoft client of this server's own is involved):
 * - MS_CLIENT_ID: Azure AD application (client) ID
 * - MS_TENANT_ID: Azure AD tenant ID ('common', 'organizations', 'consumers', or tenant GUID)
 *
 * Optional environment variables:
 * - MS_CLIENT_SECRET: Azure AD client secret (optional for public clients)
 * - AUTH_MODE: OAuth mode (same format as --auth flag)
 * - HEADLESS: Headless mode flag ('true' to enable)
 * - REDIRECT_URI: OAuth redirect URI (overridden by --redirect-uri CLI flag)
 *
 * @param args - CLI arguments array (typically process.argv)
 * @param env - Environment variables object (typically process.env)
 * @param transport - The transport, as `@mcp-z/server`'s `parseConfig` gives it. Needed for --auth=authorization-server (HTTP and a port) and to refuse a redirect URI over stdio.
 * @returns Parsed Microsoft OAuth configuration
 * @throws Error that names the setting and what to do, when required values are missing, values are invalid or a setting does not fit the mode
 *
 * @example Default mode (no flags)
 * ```typescript
 * const config = parseConfig(process.argv, process.env);
 * // { auth: 'loopback-oauth', ... }
 * ```
 *
 * @example An authorization server signs people in
 * ```typescript
 * parseConfig(['--auth=authorization-server', '--authorization-server-url=https://auth.example.com', '--authorization-server-client-id=mcp'], { AUTHORIZATION_SERVER_CLIENT_SECRET: '...' }, { type: 'http', port: 3000 });
 * // { auth: 'authorization-server', authorizationServer: { issuer, resource: 'http://localhost:3000/mcp', clientId, clientSecret } }
 * ```
 */
export function parseConfig(args: string[], env: Record<string, string | undefined>, transport?: { type: TransportType; port?: number | undefined }): OAuthConfig {
  if (transport !== undefined && (typeof transport !== 'object' || transport === null || (transport.type !== 'stdio' && transport.type !== 'http'))) {
    throw new Error(`Invalid transport: expected { type: 'stdio' | 'http', port?: number }, got ${JSON.stringify(transport)}`);
  }

  function requiredEnv(key: string): string {
    const value = env[key];
    if (!value) {
      throw new Error(`Environment variable ${key} is required for Microsoft OAuth`);
    }
    return value;
  }

  // The authorization server settings are read (and refused when they do not fit) in one place, for every mode.
  const authorizationServer = parseAuthorizationServerConfig(args, env, transport ?? { type: 'stdio' });
  if (authorizationServer) return { auth: 'authorization-server', authorizationServer };

  // Parse CLI arguments
  const { values } = parseArgs({
    args,
    options: {
      auth: { type: 'string' },
      headless: { type: 'boolean' },
      'redirect-uri': { type: 'string' },
      'tenant-id': { type: 'string' },
    },
    strict: false, // Allow other arguments
    allowPositionals: true,
  });

  for (const name of ['redirect-uri', 'tenant-id'] as const) {
    const value = values[name];
    // parseArgs gives true for a last argument without a value, and takes a following option as the value.
    if (value !== undefined && (typeof value !== 'string' || value.trim() === '' || value.startsWith('--'))) throw new Error(`--${name} is empty or has no value: give it a value (--${name}=<value>) or remove it`);
  }

  // Parse OAuth mode
  const authArg = typeof values.auth === 'string' ? values.auth : undefined;
  const envAuthMode = env.AUTH_MODE;
  const mode = authArg || envAuthMode;

  // DEFAULT: No flags provided, use loopback-oauth
  const auth = mode ? parseAuthMode(mode).auth : 'loopback-oauth';
  if (auth === 'authorization-server') throw new Error('unreachable: authorization-server is read above');

  // Parse redirect-uri (CLI overrides ENV)
  const cliRedirectUri = typeof values['redirect-uri'] === 'string' ? values['redirect-uri'] : undefined;
  const envRedirectUri = env.REDIRECT_URI || undefined;
  const redirectUri = cliRedirectUri ?? envRedirectUri;
  if (redirectUri && transport?.type === 'stdio') {
    throw new Error('REDIRECT_URI requires HTTP transport. The OAuth callback must be served over HTTP.');
  }

  // Parse headless mode
  if (typeof values.headless === 'string' || typeof values['no-headless'] === 'string') throw new Error('Use --headless or --no-headless (do not pass a value)');
  const cliHeadless = values['no-headless'] ? false : values.headless === true ? true : undefined;
  const envHeadless = env.HEADLESS === 'true' ? true : env.HEADLESS === 'false' ? false : undefined;
  const headless = cliHeadless ?? envHeadless ?? redirectUri !== undefined;

  // Parse tenant-id (CLI overrides environment)
  const cliTenantId = typeof values['tenant-id'] === 'string' ? values['tenant-id'] : undefined;
  const tenantId = cliTenantId ?? requiredEnv('MS_TENANT_ID');

  // Parse credentials
  const clientId = requiredEnv('MS_CLIENT_ID');
  const clientSecret = env.MS_CLIENT_SECRET;

  return {
    clientId,
    tenantId,
    ...(clientSecret && { clientSecret }),
    auth,
    headless,
    ...(redirectUri && { redirectUri }),
  };
}

/**
 * Build production configuration from process globals.
 * Entry point for production server.
 */
export function createConfig(transport?: { type: TransportType; port?: number | undefined }): OAuthConfig {
  return parseConfig(process.argv, process.env, transport);
}
