import { AuthorizationServerProvider, createConfig, createLoopbackCallbackRouter, DeviceCodeProvider, LoopbackOAuthProvider, parseConfig } from '@mcp-z/oauth-microsoft';
import assert from 'assert';

describe('exports .mjs', () => {
  it('named exports resolve', () => {
    for (const fn of [AuthorizationServerProvider, DeviceCodeProvider, LoopbackOAuthProvider, createLoopbackCallbackRouter, createConfig, parseConfig]) assert.equal(typeof fn, 'function');
  });
});
