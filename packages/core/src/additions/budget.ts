/** Shared accounting for one owner-wide recovery, including derived documents. */
export class AdditionsBudgetExceeded extends Error {}

export interface ByteBudget {
  readonly signal?: AbortSignal;
  readonly maxResponseBytes?: number;
  readonly remaining: number;
  readonly remainingMilliseconds?: number;
  /** `false`: what arrives is charged, and the contiguous copy of it is not. */
  readonly chargesCopy?: false;
  charge(bytes?: number): void;
  /** Book an already-completed host receipt even when its deadline expired. */
  recordSpent(bytes: number): void;
}

export class AdditionsBudget implements ByteBudget {
  private used = 0;
  private exhausted = false;
  private readonly deadline: number;
  readonly signal: AbortSignal | undefined;
  constructor(
    private readonly bytes = Infinity,
    milliseconds?: number,
    signal?: AbortSignal,
    private readonly parent?: AdditionsBudget,
  ) {
    if (bytes < 0 || (!Number.isFinite(bytes) && bytes !== Infinity))
      throw new RangeError("Invalid additions byte budget");
    this.deadline = performance.now() + (milliseconds ?? Infinity);
    const timeout =
      milliseconds === undefined
        ? undefined
        : AbortSignal.timeout(milliseconds);
    this.signal =
      signal && timeout
        ? AbortSignal.any([signal, timeout])
        : (signal ?? timeout);
  }
  get remainingMilliseconds() {
    return Math.max(0, this.deadline - performance.now());
  }
  get remaining() {
    return Math.max(0, this.bytes - this.used);
  }
  charge(bytes = 0) {
    this.signal?.throwIfAborted();
    if (performance.now() >= this.deadline) this.exhausted = true;
    if (
      this.exhausted ||
      !Number.isSafeInteger(bytes) ||
      bytes < 0 ||
      bytes > this.remaining
    ) {
      this.exhausted = true;
      throw new AdditionsBudgetExceeded("Additions byte budget exhausted");
    }
    this.used += bytes;
    this.parent?.charge(bytes);
  }
  /** Hold an in-flight host allowance before another request can spend it.
   * Settle once with the actual receipt, even after cancellation. */
  reserve(bytes: number) {
    this.charge(bytes);
    let settled = false;
    return {
      settle: (spent: number) => {
        if (settled) throw new Error("Additions reservation already settled");
        if (!Number.isSafeInteger(spent) || spent < 0)
          throw new AdditionsBudgetExceeded("Invalid reserved-byte receipt");
        settled = true;
        this.refund(bytes);
        this.recordSpent(spent);
        if (spent > bytes) {
          this.exhausted = true;
          throw new AdditionsBudgetExceeded("Reserved host allowance exceeded");
        }
      },
    };
  }
  private refund(bytes: number) {
    this.used -= bytes;
    this.parent?.refund(bytes);
  }
  recordSpent(bytes: number) {
    if (!Number.isSafeInteger(bytes) || bytes < 0) {
      this.exhausted = true;
      throw new AdditionsBudgetExceeded("Invalid additions spent-byte receipt");
    }
    const overflow = bytes > this.remaining;
    // These bytes were actually consumed remotely. Cancellation must not erase
    // them, and every ancestor must observe the receipt before deadline checks.
    this.used += bytes;
    this.parent?.recordSpent(bytes);
    if (overflow) {
      this.exhausted = true;
      throw new AdditionsBudgetExceeded(
        "Additions byte receipt exceeds allowance",
      );
    }
  }
}

/** Cancel the actual response stream on overflow/abort, including absent or lying lengths. */
export async function readBoundedResponse(
  response: Response,
  budget: ByteBudget,
): Promise<Uint8Array> {
  const body = response.body;
  if (!body) {
    budget.charge();
    return new Uint8Array();
  }
  const reader = body.getReader();
  const abort = () => {
    void reader.cancel(budget.signal?.reason).catch(() => {});
  };
  budget.signal?.addEventListener("abort", abort, { once: true });
  try {
    budget.charge();
    const length = response.headers.get("content-length");
    const responseLimit = budget.maxResponseBytes ?? Infinity;
    if (
      length !== null &&
      (!/^\d+$/.test(length) ||
        Number(length) > Math.min(responseLimit, budget.remaining))
    )
      // Above the rest, so this throws. A budget may report the length.
      budget.charge(
        /^\d+$/.test(length) ? Number(length) : budget.remaining + 1,
      );
    const chunks: Uint8Array[] = [];
    let size = 0;
    while (true) {
      const { done, value } = await reader.read();
      budget.charge();
      if (done) break;
      if (size + value.byteLength > responseLimit)
        throw new AdditionsBudgetExceeded(
          "Response exceeds its declared byte limit",
        );
      budget.charge(value.byteLength);
      size += value.byteLength;
      chunks.push(value);
    }
    // Charge the contiguous copy as well as the incoming chunks.
    if (budget.chargesCopy !== false) budget.charge(size);
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return bytes;
  } catch (error) {
    await reader.cancel(error).catch(() => {});
    throw error;
  } finally {
    budget.signal?.removeEventListener("abort", abort);
    reader.releaseLock();
  }
}

export async function readBoundedJson(
  response: Response,
  budget?: ByteBudget,
): Promise<unknown> {
  if (!budget) return response.json();
  const bytes = await readBoundedResponse(response, budget);
  // UTF-16 decoding and JSON object materialization need room too. This bounds
  // input work, not a hard JS heap estimate for arbitrary engine object layouts.
  budget.charge(bytes.byteLength * 3);
  const result: unknown = JSON.parse(new TextDecoder().decode(bytes));
  budget.charge();
  return result;
}
