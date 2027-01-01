/**
 * @mcp-z/oauth-microsoft - Shared Microsoft OAuth implementation
 *
 * Provides OAuth authentication:
 * - Loopback OAuth (RFC 8252) - Server-managed, file-based tokens
 * - Device Code flow (RFC 8628) - For headless/limited-input scenarios
 * - Sign-in by an authorization server (`AuthorizationServerProvider`)
 */

export { createLoopbackCallbackRouter } from './lib/loopback-router.ts';
export { AuthorizationServerProvider, type AuthorizationServerProviderConfig } from './providers/authorization-server.ts';
export { type DeviceCodeConfig, DeviceCodeProvider } from './providers/device-code.ts';
export { LoopbackOAuthProvider } from './providers/loopback-oauth.ts';
export * as schemas from './schemas/index.ts';
export { createConfig, parseConfig, type TransportType } from './setup/config.ts';
export * from './types.ts';
