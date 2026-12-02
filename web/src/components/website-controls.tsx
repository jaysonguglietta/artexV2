"use client";

import * as React from "react";

import { CheckCircle2Icon, LockKeyholeIcon, ShieldCheckIcon, UsersIcon } from "lucide-react";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import type { ManagedWebsiteStatus, WebsiteControlInput } from "@/lib/types";

export function WebsiteControls({
  taskId,
  target,
  website,
  editable,
  onChanged,
}: {
  taskId: string;
  target: string;
  website?: ManagedWebsiteStatus | null;
  editable: boolean;
  onChanged: () => Promise<void>;
}) {
  const [url, setURL] = React.useState(website?.target || target);
  const [review, setReview] = React.useState<{ target: string; ips: string[] } | null>(null);
  const [approved, setApproved] = React.useState(false);
  const [budget, setBudget] = React.useState(String(website?.max_requests || 100));
  const [interval, setInterval] = React.useState(String((website?.interval_ms || 1000) / 1000));
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");
  const [notice, setNotice] = React.useState("");
  const [accountName, setAccountName] = React.useState("");
  const [accountKind, setAccountKind] = React.useState<"basic" | "bearer" | "cookie">("basic");
  const [username, setUsername] = React.useState("");
  const [secret, setSecret] = React.useState("");
  const [removeID, setRemoveID] = React.useState<string | null>(null);
  const remaining = website ? Math.max(0, website.max_requests - website.used) : 0;
  React.useEffect(() => {
    if (!url && target) setURL(target);
  }, [url, target]);
  const loadedPolicy = React.useRef<string | null>(website?.target || null);
  React.useEffect(() => {
    if (website && loadedPolicy.current !== website.target) {
      setURL(website.target);
      setBudget(String(website.max_requests));
      setInterval(String(website.interval_ms / 1000));
      loadedPolicy.current = website.target;
    }
  }, [website]);
  async function mutate(input: WebsiteControlInput) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const result = await api.websiteControl(taskId, input);
      setSecret("");
      setUsername("");
      setAccountName("");
      setReview(null);
      setApproved(false);
      setNotice(
        result.warning ||
          (input.action === "approve"
            ? "Target approved. The enforced budget is shared by every worker and survives restarts."
            : input.action === "revoke"
              ? "Target access revoked. Managed tools are blocked."
              : input.action === "account_add"
                ? "Test account saved. Its secret will never be returned to this form or the model."
                : "Test account removed."),
      );
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save website settings.");
    } finally {
      setBusy(false);
    }
  }
  async function resolve() {
    setBusy(true);
    setError("");
    setNotice("");
    setApproved(false);
    try {
      setReview(await api.resolveWebsite(taskId, url));
    } catch (err) {
      setReview(null);
      setError(err instanceof Error ? err.message : "Could not resolve the website.");
    } finally {
      setBusy(false);
    }
  }
  async function approve() {
    const max = Number(budget);
    const seconds = Number(interval);
    if (!review || !approved) return;
    if (!Number.isInteger(max) || max < 1 || max > 200 || !Number.isInteger(seconds) || seconds < 1 || seconds > 60) {
      setError("Use a budget of 1–200 attempts and a whole-number interval of 1–60 seconds.");
      return;
    }
    await mutate({
      action: "approve",
      target: review.target,
      ips: review.ips,
      max_requests: max,
      interval_ms: seconds * 1000,
      authorized: true,
    });
  }
  return (
    <section
      className="grid gap-4 rounded-xl border p-4"
      aria-labelledby={`website-controls-${taskId}`}
      aria-busy={busy}
    >
      <div className="flex items-center gap-2">
        <ShieldCheckIcon className="size-5 text-primary" />
        <h3 id={`website-controls-${taskId}`} className="font-medium">
          Website access & request limits
        </h3>
      </div>
      <p className="text-muted-foreground text-sm">
        Approve the exact website here. Managed tests use a constrained HTTP tool; raw shell, browser, custom and MCP
        network tools are blocked so they cannot bypass these limits.
      </p>
      {website && (
        <div className="grid gap-3 rounded-lg bg-muted/40 p-4 sm:grid-cols-3">
          <div>
            <p className="text-muted-foreground text-sm">Target</p>
            <p className="break-all font-medium text-sm">{website.target}</p>
            <p className="mt-1 text-muted-foreground text-xs">{website.ips.join(", ")}</p>
          </div>
          <div>
            <p className="text-muted-foreground text-sm">Used attempts</p>
            <p className="font-semibold text-xl tabular-nums">
              {website.used} / {website.max_requests}
            </p>
            <p className="text-muted-foreground text-xs">{remaining} remaining · failures also count</p>
          </div>
          <div>
            <p className="text-muted-foreground text-sm">Minimum spacing</p>
            <p className="font-semibold text-xl">{website.interval_ms / 1000}s</p>
            <p className="text-muted-foreground text-xs">One request at a time across workers</p>
          </div>
        </div>
      )}
      {!editable && (
        <p role="status" className="rounded-lg border bg-muted/30 p-3 text-sm">
          Pause the assessment to approve or revoke access, change limits, or manage test accounts.
        </p>
      )}
      {website?.approved && remaining === 0 && (
        <p role="status" className="text-amber-700 text-sm dark:text-amber-400">
          The enforced budget is exhausted. Increase it up to 200 while paused, or create a new assessment. Restarting
          does not reset usage.
        </p>
      )}
      <details open={!website?.approved} className="rounded-lg border p-4">
        <summary className="cursor-pointer font-medium text-sm">
          {website?.approved ? "Review approval and limits" : "Approve this website"}
        </summary>
        <div className="mt-4 grid gap-4">
          <div className="grid gap-2">
            <Label htmlFor={`target-${taskId}`}>HTTPS website</Label>
            <Input
              id={`target-${taskId}`}
              placeholder="https://example.com:5001/"
              value={url}
              onChange={(e) => {
                setURL(e.target.value);
                setReview(null);
                setApproved(false);
              }}
              disabled={busy || !editable || !!website}
            />
            <p className="text-muted-foreground text-xs">
              {website
                ? "Use a new assessment for a different target. Existing credentials cannot be rebound."
                : "Public IPv4 websites only. Resolving does not connect to the website."}
            </p>
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="grid gap-2">
              <Label htmlFor={`budget-${taskId}`}>Total request budget</Label>
              <Input
                id={`budget-${taskId}`}
                type="number"
                min={1}
                max={200}
                value={budget}
                onChange={(e) => setBudget(e.target.value)}
                disabled={busy || !editable}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor={`interval-${taskId}`}>Seconds between requests</Label>
              <Input
                id={`interval-${taskId}`}
                type="number"
                min={1}
                max={60}
                value={interval}
                onChange={(e) => setInterval(e.target.value)}
                disabled={busy || !editable}
              />
            </div>
          </div>
          <p className="text-muted-foreground text-xs">
            The broker counts attempts before dispatch, persists them, and serializes requests. Reapproval preserves
            prior usage. Redirects and automatic retries are disabled.
          </p>
          <Button
            type="button"
            variant="outline"
            onClick={() => void resolve()}
            disabled={busy || !editable || !url.trim()}
          >
            Resolve and review server addresses
          </Button>
          {review && (
            <div className="grid gap-3 rounded-lg border border-primary/30 bg-primary/5 p-4">
              <p className="break-all font-medium text-sm">{review.target}</p>
              <ul className="list-disc pl-5 text-sm">
                {review.ips.map((ip) => (
                  <li key={ip}>{ip}</li>
                ))}
              </ul>
              <p className="text-muted-foreground text-sm">
                Requests will be pinned to these reviewed addresses and the approved HTTPS port/path. Shared hosting and
                CDN IPs need separate authorization. DNS changes require review again.
              </p>
              <label className="flex items-start gap-3 text-sm">
                <Checkbox
                  checked={approved}
                  onCheckedChange={(value) => setApproved(value === true)}
                  disabled={busy || !editable}
                />
                <span>
                  I own this target or have permission to test it, and I approve these server addresses and limits.
                </span>
              </label>
              <Button type="button" onClick={() => void approve()} disabled={busy || !editable || !approved}>
                <CheckCircle2Icon />
                Approve target and limits
              </Button>
            </div>
          )}
          {website?.approved && (
            <Button
              type="button"
              variant="outline"
              onClick={() => void mutate({ action: "revoke" })}
              disabled={busy || !editable}
            >
              Revoke target access
            </Button>
          )}
        </div>
      </details>
      {website && (
        <details
          className="rounded-lg border p-4"
          onToggle={(event) => {
            if (!event.currentTarget.open) {
              setSecret("");
              setUsername("");
            }
          }}
        >
          <summary className="cursor-pointer font-medium text-sm">
            Dedicated test accounts ({website.accounts.length}/2)
          </summary>
          <div className="mt-4 grid gap-4">
            <div className="flex items-start gap-2 text-muted-foreground text-sm">
              <LockKeyholeIcon className="mt-0.5 size-4 shrink-0" />
              <p>
                Use dedicated accounts containing test data only. Secrets are encrypted in broker storage, never read
                back, and attached only to this exact origin. Up to two accounts support role comparisons. Form-login
                automation is not included.
              </p>
            </div>
            {website.accounts.map((account) => (
              <div key={account.id} className="flex items-center justify-between gap-3 rounded-lg border p-3">
                <div>
                  <p className="font-medium text-sm">{account.name}</p>
                  <p className="text-muted-foreground text-xs">
                    {account.kind === "basic"
                      ? "HTTP Basic"
                      : account.kind === "bearer"
                        ? "Bearer token"
                        : "Session cookie"}{" "}
                    · secret stored
                  </p>
                </div>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  aria-label={`Remove test account ${account.name}`}
                  disabled={busy || !editable}
                  onClick={() => setRemoveID(account.id)}
                >
                  Remove
                </Button>
              </div>
            ))}
            {website.accounts.length < 2 && (
              <div className="grid gap-3 border-t pt-4">
                <div className="grid gap-2">
                  <Label htmlFor={`account-name-${taskId}`}>Account label</Label>
                  <Input
                    id={`account-name-${taskId}`}
                    value={accountName}
                    onChange={(e) => setAccountName(e.target.value)}
                    placeholder="Read-only tester"
                    maxLength={64}
                    disabled={busy || !editable}
                  />
                </div>
                <div className="grid gap-2">
                  <Label htmlFor={`account-kind-${taskId}`}>Authentication type</Label>
                  <select
                    id={`account-kind-${taskId}`}
                    className="h-10 rounded-md border bg-background px-3 text-sm"
                    value={accountKind}
                    onChange={(e) => {
                      setAccountKind(e.target.value as typeof accountKind);
                      setSecret("");
                      setUsername("");
                    }}
                    disabled={busy || !editable}
                  >
                    <option value="basic">HTTP Basic username & password</option>
                    <option value="bearer">Bearer access token</option>
                    <option value="cookie">Existing session cookie</option>
                  </select>
                </div>
                {accountKind === "basic" && (
                  <div className="grid gap-2">
                    <Label htmlFor={`account-user-${taskId}`}>Test username</Label>
                    <Input
                      id={`account-user-${taskId}`}
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      autoComplete="off"
                      disabled={busy || !editable}
                    />
                  </div>
                )}
                <div className="grid gap-2">
                  <Label htmlFor={`account-secret-${taskId}`}>
                    {accountKind === "basic"
                      ? "Test password"
                      : accountKind === "bearer"
                        ? "Access token"
                        : "Cookie header (name=value)"}
                  </Label>
                  <Input
                    id={`account-secret-${taskId}`}
                    type="password"
                    value={secret}
                    onChange={(e) => setSecret(e.target.value)}
                    autoComplete="new-password"
                    disabled={busy || !editable}
                  />
                </div>
                <Button
                  type="button"
                  variant="outline"
                  disabled={
                    busy ||
                    !editable ||
                    !website.approved ||
                    !accountName.trim() ||
                    !secret ||
                    (accountKind === "basic" && !username)
                  }
                  onClick={() =>
                    void mutate({
                      action: "account_add",
                      account: {
                        name: accountName.trim(),
                        kind: accountKind,
                        username: accountKind === "basic" ? username : undefined,
                        secret,
                      },
                    })
                  }
                >
                  <UsersIcon />
                  Save dedicated test account
                </Button>
              </div>
            )}
          </div>
        </details>
      )}
      {error && (
        <p role="alert" className="break-words text-destructive text-sm">
          {error}
        </p>
      )}
      {notice && (
        <p role="status" className="text-sm">
          {notice}
        </p>
      )}
      <AlertDialog
        open={removeID !== null}
        onOpenChange={(open) => {
          if (!open) setRemoveID(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Remove this test account?</AlertDialogTitle>
            <AlertDialogDescription>
              The saved secret will be removed. You will need to enter it again to use this account in a later test.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                if (removeID) void mutate({ action: "account_delete", account_id: removeID });
                setRemoveID(null);
              }}
            >
              Remove account
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </section>
  );
}
