/**
 * Strict, zero-queue concurrency semaphore for Level 3 slow tarpit slots.
 * If all slots are occupied, tryAcquire() immediately returns false so
 * incoming bot swarms can never exhaust server threads or open sockets.
 */
export class TarpitSemaphore {
  private active = 0;
  private peak = 0;
  private readonly maxConcurrent: number;

  constructor(maxConcurrent: number) {
    this.maxConcurrent = Math.max(1, Math.floor(maxConcurrent));
  }

  tryAcquire(): boolean {
    if (this.active >= this.maxConcurrent) {
      return false;
    }
    this.active += 1;
    if (this.active > this.peak) {
      this.peak = this.active;
    }
    return true;
  }

  release(): void {
    if (this.active > 0) {
      this.active -= 1;
    }
  }

  getActive(): number {
    return this.active;
  }

  getPeak(): number {
    return this.peak;
  }

  getMax(): number {
    return this.maxConcurrent;
  }
}

export function boundedSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0 || signal?.aborted) return Promise.resolve();
  return new Promise<void>((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}
