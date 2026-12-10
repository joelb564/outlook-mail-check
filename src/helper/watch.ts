import type { ActivityReading } from './client';

const EVERY_MS = 3000;
/** One missed answer is a busy moment. This many in a row means the helper has gone. */
const MAX_MISSES = 5;

/**
 * Keeps asking the helper what the sandbox has logged for one file, until the
 * sandbox is closed, no log is coming, or the helper stops answering.
 */
export function watchActivity(
  client: { activity(sha256: string): Promise<ActivityReading | null> },
  sha256: string,
  onReading: (reading: ActivityReading) => void,
  wait: () => Promise<void> = () => new Promise((resolve) => setTimeout(resolve, EVERY_MS)),
): { stop(): void; done: Promise<void> } {
  let stopped = false;
  const done = (async () => {
    let misses = 0;
    while (!stopped) {
      const reading = await client.activity(sha256);
      if (stopped) return;
      if (reading) {
        misses = 0;
        onReading(reading);
        if (reading.status === 'finished' || reading.status === 'unavailable') return;
      } else if (++misses >= MAX_MISSES) {
        return;
      }
      await wait();
    }
  })();
  return { stop: () => { stopped = true; }, done };
}
