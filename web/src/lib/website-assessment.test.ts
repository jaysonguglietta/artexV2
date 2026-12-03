import { describe, expect, it } from "vitest";

import {
  limitedWebsiteAssessment,
  shellQuote,
  targetFromDescription,
  websiteAssessment,
  websiteTarget,
} from "./website-assessment";

describe("guided website boundaries", () => {
  it("preserves custom ports and embeds an explicit test manifest", () => {
    const task = websiteAssessment("https://gugnet.us:5001/", "tls");
    expect(task.name).toContain("gugnet.us:5001");
    expect(task.description).toContain("exact origin https://gugnet.us:5001");
    expect(task.description).toContain('"groups":[{"id":"tls","name":"SSL & certificates"}]');
    expect(task.timeoutSeconds).toBe(600);
  });
  it("runs all nine groups in the complete pack with one shared budget", () => {
    const task = websiteAssessment("example.com", "complete");
    const line = task.description.split("\n").find((value) => value.startsWith("ARTEX_TEST_PLAN_V1: "));
    if (!line) throw new Error("Missing test plan manifest");
    const plan = JSON.parse(line.slice("ARTEX_TEST_PLAN_V1: ".length));
    expect(plan.groups).toHaveLength(9);
    expect(task.description).toContain("100 target requests/handshakes total across all workers");
    expect(task.description).toContain("Never disable certificate verification");
    expect(task.goal).toContain("hypothetical attack scenarios");
  });
  it("rejects unknown test packs", () => {
    expect(() => websiteAssessment("example.com", "made-up")).toThrow();
  });
  it("accepts a bare hostname and preserves the exact host", () => {
    expect(websiteTarget("gugnet.us").href).toBe("https://gugnet.us/");
    const task = limitedWebsiteAssessment("https://www.example.com/start");
    expect(task.description).toContain("HTTPS requests to www.example.com only");
    expect(task.description).toContain("at most five");
    expect(task.goal).toContain("blocked/not-tested reason");
  });
  it.each([
    "",
    "http://example.com",
    "https://user:pass@example.com",
    "file:///etc/passwd",
    "https://example.com:65536",
    "https://example.com:0",
    "https://example.com/?token=secret",
    "https://example.com/#secret",
  ])("rejects unsupported or sensitive URL %s", (value) => {
    expect(() => websiteTarget(value)).toThrow();
  });
  it("does not turn untrusted text into an executable shell argument", () => {
    expect(shellQuote("a'$(touch /tmp/unwanted)")).toBe("'a'\\''$(touch /tmp/unwanted)'");
    expect(targetFromDescription("No website here")).toBe("");
    expect(targetFromDescription("Target https://example.com/\nScope")).toBe("https://example.com/");
  });
});
