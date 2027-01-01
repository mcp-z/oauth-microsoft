/**
 * Standalone types for Microsoft OAuth
 * No dependencies on other @mcp-z packages except @mcp-z/oauth
 */

// Shared types from base @mcp-z/oauth package
import type { AuthFlowDescriptor, AuthorizationServerBearerAuth, AuthorizationServerConfig, CachedToken, Logger, OAuth2TokenStorageProvider, ProviderAccess, TokenExchangeSettings, ToolHandler, ToolModule, VerifiedToken } from '@mcp-z/oauth';
import type { ServerContext } from '@modelcontextprotocol/server';
import type { Keyv } from 'keyv';

// Re-export error class
export { AuthRequiredError } from '@mcp-z/oauth';
// Re-export only essential shared types for public API
export type { AuthFlowDescriptor, AuthorizationServerBearerAuth, AuthorizationServerConfig, CachedToken, Logger, OAuth2TokenStorageProvider, ProviderAccess, ServerContext, TokenExchangeSettings, ToolHandler, ToolModule, VerifiedToken };

// ============================================================================
// Core Authentication Types
// ============================================================================

/**
 * Microsoft service types that support OAuth
 * OAuth clients support all Microsoft services provided by Microsoft Graph
 * @public
 */
export type MicrosoftService = string;

// ============================================================================
// Configuration Types
// ============================================================================

/**
 * Microsoft OAuth configuration, as `parseConfig` reads it: the sign-in method and what that method needs.
 * @public
 */
export type OAuthConfig =
  | {
      auth: 'loopback-oauth' | 'device-code';
      /** OAuth client ID */
      clientId: string;
      /** OAuth client secret (optional for public clients) */
      clientSecret?: string;
      /** Azure AD tenant ID */
      tenantId: string;
      /** Whether to run in headless mode (no browser interaction) */
      headless: boolean;
      /** Optional redirect URI override (defaults to ephemeral loopback) */
      redirectUri?: string;
    }
  | {
      /** An authorization server signs people in; no Microsoft client of this server's own is involved. */
      auth: 'authorization-server';
      authorizationServer: AuthorizationServerConfig;
    };

/**
 * Configuration for loopback OAuth client
 * @public
 */
export interface LoopbackOAuthConfig {
  /** Microsoft service type (e.g., 'outlook') */
  service: MicrosoftService;
  /** OAuth client ID */
  clientId: string;
  /** OAuth client secret (optional for public clients) */
  clientSecret?: string | undefined;
  /** Azure AD tenant ID */
  tenantId: string;
  /** OAuth scopes to request */
  scope: string;
  /** Whether to run in headless mode (no browser interaction) */
  headless: boolean;
  /** Logger instance */
  logger: Logger;
  /** Token storage */
  tokenStore: Keyv<unknown>;
  /** Optional redirect URI override (defaults to ephemeral loopback) */
  redirectUri?: string;
}

// ============================================================================
// Middleware Types
// ============================================================================

/**
 * Microsoft Graph AuthenticationProvider interface
 * Used by Microsoft Graph SDK for API authentication
 * @public
 */
export interface MicrosoftAuthProvider {
  getAccessToken: () => Promise<string>;
}

/**
 * Auth context injected into extra by middleware
 * @public
 */
export interface AuthContext {
  /**
   * Microsoft Graph AuthenticationProvider ready for Graph SDK
   * GUARANTEED to exist when handler runs
   */
  auth: MicrosoftAuthProvider;

  /**
   * Account being used (for logging, debugging)
   */
  accountId: string;
}

/**
 * Enriched extra with guaranteed auth context and logger
 * Handlers receive this type - never plain ServerContext
 *
 * Extending `ServerContext` is deliberate: this is middleware, so it adds to the
 * SDK's request context rather than replacing it. A handler is still an SDK
 * handler and may need what the SDK put there - `signal` to honour cancellation,
 * `mcpReq._meta.progressToken` and notifications to report progress, `mcpReq.id`
 * to correlate logs. Narrowing this to `{ authContext, logger }` would read as a
 * simplification, because the servers in this workspace happen to use none of it,
 * and would silently remove those capabilities from every other consumer.
 *
 * @public
 */
export interface EnrichedExtra extends ServerContext {
  /**
   * Auth context injected by middleware
   * GUARANTEED to exist (middleware catches auth failures)
   */
  authContext: AuthContext;

  /**
   * Logger injected by middleware
   * GUARANTEED to exist
   */
  logger: Logger;

  /**
   * HTTP request object (for HTTP transport scenarios)
   * Optional - present when using HTTP transport with JWT/session auth
   */
  req?: unknown;
}

// ============================================================================
// Schema Types
// ============================================================================

/**
 * Auth required response interface
 * Re-exported from @mcp-z/oauth for consistency
 * @public
 */
export type { AuthRequired, AuthRequiredBranch } from './schemas/index.ts';
