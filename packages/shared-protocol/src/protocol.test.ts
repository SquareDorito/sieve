import { describe, expect, it } from "vitest";
import {
  DEVTOOLS_PORT_NAME,
  RING_BUFFER_CAPACITY,
  TELEMETRY_FLUSH_INTERVAL_MS,
} from "./messages.js";

describe("shared-protocol constants", () => {
  it("matches blueprint telemetry defaults", () => {
    expect(DEVTOOLS_PORT_NAME).toBe("devtools-inspector");
    expect(RING_BUFFER_CAPACITY).toBe(2000);
    expect(TELEMETRY_FLUSH_INTERVAL_MS).toBe(50);
  });
});
