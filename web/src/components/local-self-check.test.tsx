import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";

import { api, type LocalSelfCheckPass } from "@/lib/api";

import { LocalSelfCheck } from "./local-self-check";

const oldPass: LocalSelfCheckPass = {
  completed_at: "2026-12-03T17:30:00Z",
  artex_version: "previous",
  worker_image_id: "sha256:old",
};

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

it("names both changes and clears the notice only after a new pass", async () => {
  const current = { artex_version: "current", worker_image_id: "sha256:new" };
  vi.spyOn(api, "localSelfCheckHistory").mockResolvedValue({ last_pass: oldPass, current_versions: current });
  vi.spyOn(api, "localSelfCheck")
    .mockResolvedValueOnce({
      last_pass: oldPass,
      current_versions: current,
      checks: [{ name: "Fixture", passed: false, detail: "Failed" }],
    })
    .mockResolvedValueOnce({
      last_pass: { ...oldPass, ...current },
      current_versions: current,
      checks: [{ name: "Fixture", passed: true, detail: "Passed" }],
    });

  render(<LocalSelfCheck />);
  await screen.findByText("ARTEX version changed from previous to current.");
  await screen.findByText("The pinned worker image changed since the last successful check.");
  const button = screen.getByRole("button", { name: "Run local self-check" });
  fireEvent.click(button);
  await screen.findByText("Fail · Fixture");
  expect(screen.queryByText("Run the self-check again")).not.toBeNull();
  fireEvent.click(button);
  await screen.findByText("Pass · Fixture");
  expect(screen.queryByText("Run the self-check again")).toBeNull();
});
