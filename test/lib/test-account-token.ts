// The saved loopback test account's real, fresh token, for tests that reach Microsoft Graph.
// A renewed credential is saved back to the store by getRefreshedToken.
import '../lib/env-loader.ts';
import { listAccountIds } from '@mcp-z/oauth';
import assert from 'assert';
import Keyv from 'keyv';
import { KeyvFile } from 'keyv-file';
import path from 'path';
import { createConfig } from './config.ts';
import { MS_SCOPE } from './constants.ts';
import { getRefreshedToken } from './token-refresh.ts';

const SERVICE = 'outlook';

export interface TestAccountToken {
  accountId: string;
  accessToken: string;
}

export async function getTestAccountToken(): Promise<TestAccountToken> {
  const config = createConfig();
  const store = new Keyv({ store: new KeyvFile({ filename: path.resolve('.tokens/test/store.json') }) });
  try {
    const accountId = (await listAccountIds(store, SERVICE)).find((id) => id !== 'device-code');
    assert.ok(accountId, 'No existing Outlook test account; run npm run test:setup');
    const accessToken = await getRefreshedToken(store, accountId, SERVICE, config.clientId, config.tenantId, MS_SCOPE, config.clientSecret);
    return { accountId, accessToken };
  } finally {
    await store.disconnect();
  }
}
