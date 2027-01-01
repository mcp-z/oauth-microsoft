/**
 * Sign-in by an authorization server, for an MCP HTTP server whose tools call Microsoft Graph on behalf of each signed-in person.
 *
 * The authorization server signs people in and issues the MCP access tokens; this server checks each token and gets the person's own Microsoft Graph access
 * through `@mcp-z/oauth`'s `AuthorizationServer` (token check, RFC 8693 token exchange, or your own `getProviderAccess`). Nothing here checks a token
 * itself, and a request that the bearer gate did not verify is refused, never guessed at from its headers.
 */

import { AuthorizationServer, type AuthorizationServerBearerAuth, type AuthorizationServerConfig, type VerifiedToken } from '@mcp-z/oauth';
import { ProtocolError, ProtocolErrorCode } from '@modelcontextprotocol/server';
import type { AuthContext, EnrichedExtra, Logger, MicrosoftAuthProvider } from '../types.ts';

/** Where Microsoft Graph says who a person is, for the access token the person's own sign-in produced. */
const USERINFO_URL = 'https://graph.microsoft.com/v1.0/me';
/** A person's address is asked for again after this long, or when their Microsoft access changes. */
const EMAIL_TTL_MS = 3600000;
const MAX_EMAILS = 1000;
const MAX_USERINFO_BYTES = 1024 * 1024;

async function readBoundedText(response: Response, maxBytes: number): Promise<string> {
  const reader = response.body?.getReader();
  if (!reader) return '';
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error(`Microsoft user information response exceeded ${maxBytes} bytes`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, total).toString('utf8');
}

export interface AuthorizationServerProviderConfig {
  /** The authorization server, this server's address and client there: plain values, see `@mcp-z/oauth`'s `AuthorizationServerConfig`. */
  authorizationServer: AuthorizationServerConfig;
  logger: Logger;
}

/**
 * Microsoft sign-in through an authorization server.
 *
 * ```typescript
 * const provider = new AuthorizationServerProvider({ authorizationServer: { issuer, resource, clientId, clientSecret }, logger });
 * const { paths, document } = provider.protectedResourceMetadata(); // serve `document` at each of `paths`
 * createHttpMcpRouter({ mcpServer, logger, port, bearerAuth: provider.bearerAuth() });
 * const { withToolAuth } = provider.authMiddleware();
 * ```
 */
export class AuthorizationServerProvider {
  readonly authorizationServer: AuthorizationServer;
  private readonly logger: Logger;
  private readonly emails = new Map<string, { email: string; expiresAt: number }>();

  constructor(config: AuthorizationServerProviderConfig) {
    this.authorizationServer = new AuthorizationServer(config.authorizationServer);
    this.logger = config.logger;
  }

  /** The gate for `/mcp`: checks every request's bearer token with the authorization server, for this server only. */
  bearerAuth(): AuthorizationServerBearerAuth {
    return this.authorizationServer.bearerAuth();
  }

  /** RFC 9728 document and the paths it is served at. */
  protectedResourceMetadata(): ReturnType<AuthorizationServer['protectedResourceMetadata']> {
    return this.authorizationServer.protectedResourceMetadata();
  }

  /** What this provider's `bearerAuth()` verified for this request, from `ctx.http.authInfo`. Undefined when verified by another instance or forged. */
  verifiedToken(authInfo: unknown): VerifiedToken | undefined {
    return this.authorizationServer.verifiedToken(authInfo);
  }

  /** Looks the authorization server up now, so a server that cannot work stops at start-up. */
  start(): Promise<void> {
    return this.authorizationServer.start();
  }

  /** Microsoft Graph access for the person a verified token belongs to: obtained from the authorization server, renewed by it, kept until shortly before it expires. */
  toAuthProvider(verified: VerifiedToken): MicrosoftAuthProvider {
    return { getAccessToken: async () => (await this.authorizationServer.providerAccess(verified)).accessToken };
  }

  /** The person's own Microsoft address (`mail` or `userPrincipalName`), asked of Microsoft Graph with their own access. */
  async getUserEmail(verified: VerifiedToken): Promise<string> {
    const access = await this.authorizationServer.providerAccess(verified);
    const cached = this.emails.get(access.accessToken);
    if (cached && Date.now() < cached.expiresAt) return cached.email;

    const response = await fetch(USERINFO_URL, { headers: { Authorization: `Bearer ${access.accessToken}` }, redirect: 'error', signal: AbortSignal.timeout(30000) });
    if (!response.ok) throw new Error(`Microsoft user information was refused: ${response.status}`);
    const body = await readBoundedText(response, MAX_USERINFO_BYTES);
    let parsed: { mail?: unknown; userPrincipalName?: unknown };
    try {
      parsed = JSON.parse(body) as { mail?: unknown; userPrincipalName?: unknown };
    } catch {
      throw new Error('Microsoft user information was not valid JSON');
    }
    const email = typeof parsed.mail === 'string' && parsed.mail !== '' ? parsed.mail : typeof parsed.userPrincipalName === 'string' && parsed.userPrincipalName !== '' ? parsed.userPrincipalName : undefined;
    if (!email) throw new Error('Microsoft user information has no email: the sign-in needs the User.Read scope');

    if (this.emails.size >= MAX_EMAILS) this.emails.clear();
    this.emails.set(access.accessToken, { email, expiresAt: Math.min(access.expiresAt ?? Number.POSITIVE_INFINITY, Date.now() + EMAIL_TTL_MS) });
    return email;
  }

  /**
   * Wraps tools, resources and prompts so that each call carries the signed-in person's Microsoft Graph access (`extra.authContext`).
   * Requires `bearerAuth()` in front of the handler: a call whose token was not verified by it is refused.
   */
  authMiddleware() {
    const wrapAtPosition = <T extends { name: string; handler: unknown; [key: string]: unknown }>(module: T, extraPosition: number): T => {
      const originalHandler = module.handler as (...args: unknown[]) => Promise<unknown>;
      const wrappedHandler = async (...allArgs: unknown[]) => {
        const extra = allArgs[extraPosition] as EnrichedExtra;
        const verified = this.authorizationServer.verifiedToken(extra.http?.authInfo);
        if (!verified) throw new ProtocolError(ProtocolErrorCode.InvalidRequest, 'The request was not authenticated: put bearerAuth() of this provider in front of the MCP handler');

        let accountId: string;
        try {
          accountId = await this.getUserEmail(verified);
        } catch (error) {
          // The message never carries a token: the errors above are ours and name none.
          this.logger.error('authorization-server.user-email.failed', { error: error instanceof Error ? error.message : String(error) });
          throw new ProtocolError(ProtocolErrorCode.InternalError, `Failed to get the signed-in person's Microsoft address: ${error instanceof Error ? error.message : String(error)}`);
        }

        (extra as { authContext?: AuthContext }).authContext = { auth: this.toAuthProvider(verified), accountId };
        (extra as { logger?: unknown }).logger = this.logger;
        return await originalHandler(...allArgs);
      };
      return { ...module, handler: wrappedHandler } as T;
    };

    return {
      withToolAuth: <T extends { name: string; config: unknown; handler: unknown }>(module: T) => wrapAtPosition(module, 1),
      withResourceAuth: <T extends { name: string; template?: unknown; config?: unknown; handler: unknown }>(module: T) => wrapAtPosition(module, 2),
      // The SDK calls a prompt that declares argsSchema as (args, ctx), and any other prompt as (ctx).
      withPromptAuth: <T extends { name: string; config: unknown; handler: unknown }>(module: T) => wrapAtPosition(module, (module.config as { argsSchema?: unknown } | undefined)?.argsSchema ? 1 : 0),
    };
  }
}
