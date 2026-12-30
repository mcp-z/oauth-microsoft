import '../../lib/env-loader.ts';
import { LoopbackOAuthProvider, type ToolModule } from '@mcp-z/oauth-microsoft';
import assert from 'assert';
import { safeRmSync } from 'fs-remove-compat';
import Keyv from 'keyv';
import scratchDir from '../../lib/scratch.ts';
import { createTestExtra, logger } from '../../lib/test-utils.ts';
import waitFor from '../../lib/wait-for.ts';

type LogEntry = { level: string; message: string; meta?: { url?: string } };

describe('unit/loopback-launch-failure', () => {
  let dir: string;
  let savedPath: string | undefined;
  let savedSystemRoot: string | undefined;

  // No launcher can start: PATH holds no open or xdg-open, and SystemRoot no powershell.exe.
  before(() => {
    dir = scratchDir('loopback-launch-failure');
    savedPath = process.env.PATH;
    savedSystemRoot = process.env.SystemRoot;
    process.env.PATH = dir;
    process.env.SystemRoot = dir;
  });
  after(() => {
    process.env.PATH = savedPath;
    if (savedSystemRoot === undefined) delete process.env.SystemRoot;
    else process.env.SystemRoot = savedSystemRoot;
    safeRmSync(dir);
  });

  // Waits for the launch failure to be logged, checks it, then cancels consent to end the sign-in.
  async function assertWarnsWithUrl(entries: LogEntry[], signIn: Promise<unknown>) {
    const outcome = assert.rejects(signIn, /access_denied/);
    const entry = await waitFor('the launch failure log', () => entries.find((x) => x.message.indexOf('Failed to open browser') === 0));
    const authUrl = new URL(entry.meta?.url ?? '');
    const callback = new URL(authUrl.searchParams.get('redirect_uri') as string);
    callback.searchParams.set('state', authUrl.searchParams.get('state') as string);
    callback.searchParams.set('error', 'access_denied');
    await (await fetch(callback)).text();
    await outcome;
    assert.strictEqual(entry.level, 'warn');
  }

  function createProvider(entries: LogEntry[]) {
    const record = (level: string) => (message: string, meta?: LogEntry['meta']) => {
      entries.push({ level, message, meta });
    };
    return new LoopbackOAuthProvider({
      service: 'outlook',
      clientId: 'client-id',
      tenantId: 'common',
      scope: 'User.Read',
      headless: false,
      logger: { ...logger, info: record('info'), warn: record('warn') },
      tokenStore: new Keyv(),
    });
  }

  it('login() warns with the auth URL when the browser cannot be opened', async () => {
    const entries: LogEntry[] = [];
    await assertWarnsWithUrl(entries, createProvider(entries).login());
  });

  it('the middleware warns with the auth URL when the browser cannot be opened', async () => {
    const entries: LogEntry[] = [];
    const tool = createProvider(entries)
      .authMiddleware()
      .withToolAuth({ name: 'test-tool', config: {}, handler: async () => ({ content: [] }) } as unknown as ToolModule);
    await assertWarnsWithUrl(entries, (tool.handler as (args: unknown, extra: unknown) => Promise<unknown>)({}, createTestExtra()));
  });
});
