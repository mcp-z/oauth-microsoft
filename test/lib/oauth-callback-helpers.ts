import type { LoopbackOAuthProvider } from '@mcp-z/oauth-microsoft';
import assert from 'assert';

type Waiting = { waitForOAuthCompletion(state: string): Promise<unknown> };

export function waitOn(provider: LoopbackOAuthProvider, state: string) {
  const outcome: { settled: boolean; value?: unknown; error?: unknown } = { settled: false };
  (provider as unknown as Waiting).waitForOAuthCompletion(state).then(
    (value) => Object.assign(outcome, { settled: true, value }),
    (error: unknown) => Object.assign(outcome, { settled: true, error })
  );
  return outcome;
}

// The callback response is fully read before this runs, so a waiter that was told about the failure has settled;
// one that was not is still polling (it would give up only after 5 minutes).
export function assertRejected(outcome: { settled: boolean; error?: unknown }, message: RegExp) {
  assert.ok(outcome.settled, 'the waiting call must be rejected once the callback has failed');
  assert.ok(outcome.error instanceof Error, 'the waiting call must reject with an Error');
  assert.match((outcome.error as Error).message, message);
}
