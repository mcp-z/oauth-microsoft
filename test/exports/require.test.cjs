const assert = require('assert');
const { AuthorizationServerProvider, DeviceCodeProvider, LoopbackOAuthProvider, createLoopbackCallbackRouter, createConfig, parseConfig } = require('@mcp-z/oauth-microsoft');

describe('exports .cjs', () => {
  it('named exports resolve', () => {
    for (const fn of [AuthorizationServerProvider, DeviceCodeProvider, LoopbackOAuthProvider, createLoopbackCallbackRouter, createConfig, parseConfig]) assert.equal(typeof fn, 'function');
  });
});
