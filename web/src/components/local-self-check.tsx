"use client";

import { useEffect, useState } from "react";

import { Button } from "@/components/ui/button";
import { api, type LocalSelfCheckPass, type LocalSelfCheckVersions } from "@/lib/api";

export function LocalSelfCheck() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [lastPass, setLastPass] = useState<LocalSelfCheckPass | null>(null);
  const [versions, setVersions] = useState<LocalSelfCheckVersions | null>(null);
  const [historyLoading, setHistoryLoading] = useState(true);
  const [historyError, setHistoryError] = useState("");
  const [result, setResult] = useState<Awaited<ReturnType<typeof api.localSelfCheck>> | null>(null);

  useEffect(() => {
    let current = true;
    void api
      .localSelfCheckHistory()
      .then(
        ({ last_pass, current_versions }) => {
          if (current) {
            setLastPass(last_pass);
            setVersions(current_versions);
          }
        },
        () => {
          if (current) setHistoryError("Could not load the last successful self-check.");
        },
      )
      .finally(() => {
        if (current) setHistoryLoading(false);
      });
    return () => {
      current = false;
    };
  }, []);

  async function run() {
    setBusy(true);
    setError("");
    setResult(null);
    try {
      const response = await api.localSelfCheck();
      setResult(response);
      setVersions(response.current_versions);
      if (response.last_pass !== undefined) setLastPass(response.last_pass);
      setHistoryError(response.history_error ?? "");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not run the local self-check.");
    } finally {
      setBusy(false);
    }
  }

  const appChanged = !!(lastPass && versions && lastPass.artex_version !== versions.artex_version);
  const workerChanged = !!(
    lastPass &&
    versions?.worker_image_id &&
    lastPass.worker_image_id !== versions.worker_image_id
  );
  const changed = appChanged || workerChanged;
  const passed = result?.checks.filter((check) => check.passed).length ?? 0;
  const skipped = result?.checks.filter((check) => check.skipped).length ?? 0;
  const failed = result ? result.checks.length - passed - skipped : 0;
  return (
    <div className="min-w-0" aria-busy={busy}>
      <Button variant="outline" size="sm" disabled={busy || historyLoading} onClick={() => void run()}>
        {busy ? "Running local self-check…" : "Run local self-check"}
      </Button>
      {error && (
        <p className="mt-2 text-destructive text-sm" role="alert">
          {error}
        </p>
      )}
      <div className="mt-2 max-w-sm space-y-1 text-muted-foreground text-xs" aria-live="polite">
        {lastPass ? (
          <>
            <p>
              Last successful self-check{" "}
              <time dateTime={lastPass.completed_at}>{new Date(lastPass.completed_at).toLocaleString()}</time>
            </p>
            <p>
              ARTEX version <span className="font-mono">{lastPass.artex_version}</span>
            </p>
            <p>
              Worker image ID <code className="break-all">{lastPass.worker_image_id}</code>
            </p>
          </>
        ) : !historyLoading && !historyError ? (
          <p>No successful self-check recorded yet.</p>
        ) : null}
        {changed && (
          <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-foreground" role="status">
            <p className="font-medium">Run the self-check again</p>
            {appChanged && (
              <p>
                ARTEX version changed from {lastPass?.artex_version} to {versions?.artex_version}.
              </p>
            )}
            {workerChanged && <p>The pinned worker image changed since the last successful check.</p>}
          </div>
        )}
        {lastPass && versions && !versions.worker_image_id && <p>Current worker image could not be verified.</p>}
        {historyError && <p role="alert">{historyError}</p>}
      </div>
      {result && (
        <div className="mt-2 max-w-xl space-y-2 rounded-lg border bg-background p-3 text-sm" role="status">
          <p className="font-medium">
            {passed} of {result.checks.length} checks passed
            {failed > 0 && ` · ${failed} failed`}
            {skipped > 0 && ` · ${skipped} could not run`}
          </p>
          <p className="text-muted-foreground">
            Disposable local fixtures. Connection probes stay on an internal Docker network.
          </p>
          <ul className="grid gap-2">
            {result.checks.map((check) => (
              <li key={check.name}>
                <p className="font-medium">
                  {check.skipped ? "Could not run" : check.passed ? "Pass" : "Fail"} · {check.name}
                </p>
                <p className="text-muted-foreground">{check.detail}</p>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
