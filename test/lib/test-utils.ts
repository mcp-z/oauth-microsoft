import type { EnrichedExtra } from '../../src/index.ts';

/**
 * Create test extra object for handler tests
 */
export function createTestExtra(overrides?: Partial<Omit<EnrichedExtra, 'mcpReq'>> & { mcpReq?: Partial<EnrichedExtra['mcpReq']> }): EnrichedExtra {
  const { mcpReq, ...rest } = overrides ?? {};
  return {
    http: { req: new Request('http://test.local', { method: 'POST' }) },
    ...rest,
    mcpReq: { _meta: {}, ...mcpReq },
  } as EnrichedExtra;
}

/**
 * Silent logger for tests
 */
export const logger = {
  debug: () => {},
  info: () => {},
  warn: () => {},
  error: () => {},
};
