export interface LifecycleLogger {
  warn(context: Record<string, unknown>, message: string): void;
}

export async function drainWithTimeout(
  drain: () => Promise<void>,
  timeoutMs: number,
  logger: LifecycleLogger,
): Promise<boolean> {
  let timeout: ReturnType<typeof setTimeout> | undefined;
  const timedOut = new Promise<false>((resolve) => {
    timeout = setTimeout(() => resolve(false), timeoutMs);
  });
  let completed: boolean;
  try {
    const drained = drain().then(() => true as const);
    completed = await Promise.race([drained, timedOut]);
  } finally {
    if (timeout !== undefined) clearTimeout(timeout);
  }
  if (!completed) {
    logger.warn({ timeoutMs }, "Timed out while draining agent jobs");
  }

  return completed;
}
