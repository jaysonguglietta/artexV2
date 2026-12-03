import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { api } from "@/lib/api";
import type { ManagedWebsiteStatus } from "@/lib/types";

import { WebsiteControls } from "./website-controls";

vi.mock("@/lib/api", () => ({ api: { resolveWebsite: vi.fn(), websiteControl: vi.fn() } }));
const status: ManagedWebsiteStatus = {
  target: "https://example.com:5001/",
  ips: ["93.184.216.34"],
  approved: true,
  max_requests: 100,
  interval_ms: 1000,
  used: 0,
  accounts: [],
};
beforeEach(() => {
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe = vi.fn();
      unobserve = vi.fn();
      disconnect = vi.fn();
    },
  );
  vi.mocked(api.resolveWebsite).mockResolvedValue({ target: status.target, ips: status.ips });
  vi.mocked(api.websiteControl).mockResolvedValue({ website: status });
});
afterEach(() => {
  cleanup();
  vi.resetAllMocks();
  vi.unstubAllGlobals();
});
describe("graphical website controls", () => {
  it("requires address review and ownership confirmation before approval", async () => {
    render(
      <WebsiteControls taskId="1" target={status.target} editable onChanged={vi.fn().mockResolvedValue(undefined)} />,
    );
    expect(api.websiteControl).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Resolve and review server addresses" }));
    await waitFor(() => expect(screen.getByText("93.184.216.34")).toBeDefined());
    const approve = screen.getByRole("button", { name: "Approve target and limits" }) as HTMLButtonElement;
    expect(approve.disabled).toBe(true);
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(approve);
    await waitFor(() =>
      expect(api.websiteControl).toHaveBeenCalledWith(
        "1",
        expect.objectContaining({
          action: "approve",
          target: status.target,
          ips: status.ips,
          authorized: true,
          max_requests: 100,
          interval_ms: 1000,
        }),
      ),
    );
  });
  it("requires pause before settings can be changed", () => {
    render(<WebsiteControls taskId="1" target={status.target} website={status} editable={false} onChanged={vi.fn()} />);
    expect(
      (screen.getByRole("button", { name: "Resolve and review server addresses" }) as HTMLButtonElement).disabled,
    ).toBe(true);
    expect(screen.getByText(/Pause the assessment/)).toBeDefined();
  });
  it("clears a secret after saving and never renders it in account metadata", async () => {
    render(
      <WebsiteControls
        taskId="1"
        target={status.target}
        website={status}
        editable
        onChanged={vi.fn().mockResolvedValue(undefined)}
      />,
    );
    fireEvent.click(screen.getByText("Optional · Dedicated test accounts (0/2)"));
    fireEvent.change(screen.getByLabelText("Account label"), { target: { value: "Reader" } });
    fireEvent.change(screen.getByLabelText("Test username"), { target: { value: "fixture-user" } });
    fireEvent.change(screen.getByLabelText("Test password"), { target: { value: "fixture-only-password" } });
    fireEvent.click(screen.getByRole("button", { name: "Save dedicated test account" }));
    await waitFor(() =>
      expect(api.websiteControl).toHaveBeenCalledWith(
        "1",
        expect.objectContaining({
          action: "account_add",
          account: { name: "Reader", kind: "basic", username: "fixture-user", secret: "fixture-only-password" },
        }),
      ),
    );
    await waitFor(() => expect((screen.getByLabelText("Test password") as HTMLInputElement).value).toBe(""));
    expect(screen.queryByText("fixture-only-password")).toBeNull();
  });
  it("shows an exhausted budget without pretending a restart resets it", () => {
    render(
      <WebsiteControls
        taskId="1"
        target={status.target}
        website={{ ...status, used: 100 }}
        editable
        onChanged={vi.fn()}
      />,
    );
    expect(screen.getByText(/Restarting does not reset usage/)).toBeDefined();
  });
});
