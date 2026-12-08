import { describe, expect, it } from "vitest";
import { formatVerdict } from "./panels/CandidateFunnel.js";

describe("devtools-inspector formatting", () => {
  it("formats verdicts concisely", () => {
    expect(formatVerdict("BLOCKED")).toBe("BLOCKED");
    expect(formatVerdict("ALLOWED_BY_EXCEPTION")).toBe("ALLOWED");
    expect(formatVerdict("REDIRECTED")).toBe("REDIRECT");
    expect(formatVerdict("PARAM_STRIPPED")).toBe("STRIPPED");
    expect(formatVerdict("UNMODIFIED")).toBe("PASS");
  });
});
