/**
 * Fixed-capacity ring buffer for bounded per-tab telemetry storage (default 2,000 events).
 */
export class RingBuffer<T> {
  private readonly buffer: Array<T | undefined>;
  private head = 0;
  private count = 0;

  constructor(public readonly capacity: number) {
    if (capacity <= 0) {
      throw new Error("RingBuffer capacity must be positive");
    }
    this.buffer = new Array<T | undefined>(capacity);
  }

  push(item: T): void {
    const writeIndex = (this.head + this.count) % this.capacity;
    this.buffer[writeIndex] = item;
    if (this.count === this.capacity) {
      this.head = (this.head + 1) % this.capacity;
    } else {
      this.count += 1;
    }
  }

  clear(): void {
    this.buffer.fill(undefined);
    this.head = 0;
    this.count = 0;
  }

  get size(): number {
    return this.count;
  }

  toArray(): T[] {
    const out: T[] = new Array(this.count);
    for (let i = 0; i < this.count; i++) {
      out[i] = this.buffer[(this.head + i) % this.capacity] as T;
    }
    return out;
  }
}
