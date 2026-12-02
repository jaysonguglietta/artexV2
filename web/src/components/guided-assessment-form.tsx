"use client";

import * as React from "react";

import Link from "next/link";

import { CheckIcon, GlobeIcon, ShieldCheckIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import { ASSESSMENT_PRESETS, assessmentPreset } from "@/lib/assessment-presets";
import type { LLMProfile } from "@/lib/types";
import { websiteAssessment } from "@/lib/website-assessment";

export function GuidedAssessmentForm({
  profiles,
  loading,
  onSave,
  busy,
}: {
  profiles: LLMProfile[];
  loading: boolean;
  busy: boolean;
  onSave: (assessment: ReturnType<typeof websiteAssessment>, profileID: number) => Promise<void>;
}) {
  const [presetID, setPresetID] = React.useState("complete");
  const preset = assessmentPreset(presetID);
  const [website, setWebsite] = React.useState("");
  const [profile, setProfile] = React.useState("");
  const [authorized, setAuthorized] = React.useState(false);
  const [checkingProvider, setCheckingProvider] = React.useState(false);
  const [providerResult, setProviderResult] = React.useState<{ id: string; ok: boolean; message: string } | null>(null);
  const [error, setError] = React.useState("");
  const selected = profile || profiles.find((p) => p.is_default)?.id || profiles[0]?.id || "";
  async function checkProvider() {
    const provider = profiles.find((entry) => entry.id === selected);
    if (!provider) return;
    setCheckingProvider(true);
    try {
      const result = await api.testLLM(
        provider.format,
        provider.model,
        provider.base_url ?? "",
        "",
        provider.proxy ?? "",
        provider.thinking_type ?? "",
        provider.reasoning_effort ?? "",
        Number(provider.id),
        provider.streaming ?? true,
      );
      setProviderResult({
        id: provider.id,
        ok: result.ok,
        message: result.ok
          ? "Provider responded. Full assessment usage can still be limited by credits or rate limits."
          : (result.error || "Provider check failed. Review your API key, credits and selected model.").slice(0, 400),
      });
    } catch {
      setProviderResult({
        id: provider.id,
        ok: false,
        message: "Could not reach the provider. Review credentials, API credits and connectivity in provider settings.",
      });
    } finally {
      setCheckingProvider(false);
    }
  }
  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setError("");
    try {
      const assessment = websiteAssessment(website, presetID);
      if (!authorized) throw new Error("Confirm that you own this website or have permission to assess it.");
      if (!selected) throw new Error("Add an AI provider before saving your assessment.");
      await onSave(assessment, Number(selected));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save. Please try again.");
    }
  }
  return (
    <form onSubmit={submit} className="grid gap-6" aria-busy={busy}>
      <div className="rounded-xl border bg-primary/5 p-5">
        <div className="mb-2 flex items-center gap-2 font-medium">
          <ShieldCheckIcon className="size-5 text-primary" /> Your website. A ready-made test. A useful report.
        </div>
        <p className="text-muted-foreground text-sm leading-relaxed">
          Enter the website below. The complete assessment runs nine test groups; focused tests are available when you
          want a closer look at one area.
        </p>
      </div>
      <div className="grid gap-2">
        <Label htmlFor="guided-website">Which website would you like to check?</Label>
        <div className="relative">
          <GlobeIcon className="absolute top-3 left-3 size-4 text-muted-foreground" aria-hidden="true" />
          <Input
            id="guided-website"
            autoComplete="url"
            placeholder="https://example.com"
            className="pl-9"
            value={website}
            onChange={(e) => {
              setWebsite(e.target.value);
              setError("");
            }}
            disabled={busy}
            required
            aria-describedby="website-help guided-error"
          />
        </div>
        <p id="website-help" className="text-muted-foreground text-sm">
          Domains and custom HTTPS ports work, including https://example.com:5001. Testing stays on the exact host and
          port.
        </p>
      </div>
      <fieldset className="grid gap-3" disabled={busy}>
        <legend className="mb-3 font-medium text-sm">Choose your test</legend>
        <label
          className={`flex cursor-pointer items-start gap-3 rounded-xl border p-4 ${presetID === "complete" ? "border-primary bg-primary/5" : ""}`}
        >
          <input
            type="radio"
            name="assessment-preset"
            value="complete"
            checked={presetID === "complete"}
            onChange={() => setPresetID("complete")}
            className="mt-1 size-4 accent-primary"
          />
          <span>
            <span className="font-medium">Complete website assessment</span>
            <span className="mt-1 block text-muted-foreground text-sm">
              All nine groups · 30-minute budget · detailed findings and fixes
            </span>
            <span className="mt-2 inline-block rounded-md bg-primary/10 px-2 py-1 text-primary text-xs">
              Recommended starting point
            </span>
          </span>
        </label>
        <details className="rounded-xl border p-4">
          <summary className="cursor-pointer font-medium text-sm">Or choose one focused test</summary>
          <div className="mt-4 grid gap-3 sm:grid-cols-2">
            {ASSESSMENT_PRESETS.filter((item) => item.id !== "complete").map((item) => (
              <label
                key={item.id}
                className={`flex cursor-pointer items-start gap-2 rounded-lg border p-3 ${presetID === item.id ? "border-primary bg-primary/5" : ""}`}
              >
                <input
                  type="radio"
                  name="assessment-preset"
                  value={item.id}
                  checked={presetID === item.id}
                  onChange={() => setPresetID(item.id)}
                  className="mt-1 size-4 shrink-0 accent-primary"
                />
                <span>
                  <span className="font-medium text-sm">{item.name}</span>
                  <span className="mt-1 block text-muted-foreground text-sm">{item.description}</span>
                </span>
              </label>
            ))}
          </div>
        </details>
      </fieldset>
      <div className="rounded-xl border bg-muted/20 p-4" aria-live="polite">
        <p className="font-medium text-sm">Selected: {preset.name}</p>
        <p className="mt-1 text-muted-foreground text-sm">
          Up to {preset.minutes} minutes · {preset.requests} target request budget · no destructive testing
        </p>
        <ul className="mt-3 grid gap-2 text-sm">
          {[
            "Evidence and affected URLs",
            "How an attacker could abuse confirmed weaknesses",
            "Safe reproduction, specific fixes, and retest steps",
            "Clear labels for recommendations and untested checks",
          ].map((text) => (
            <li key={text} className="flex items-start gap-2">
              <CheckIcon className="mt-0.5 size-4 shrink-0 text-primary" />
              {text}
            </li>
          ))}
        </ul>
        <details className="mt-3 border-t pt-3">
          <summary className="cursor-pointer text-muted-foreground text-sm">Preview the test checklist</summary>
          <ol className="mt-3 list-decimal space-y-3 pl-5 text-muted-foreground text-sm">
            {preset.checks.map((check) => (
              <li key={check}>{check}</li>
            ))}
          </ol>
        </details>
      </div>
      <div className="grid gap-2">
        <Label htmlFor="guided-model">AI provider</Label>
        {loading ? (
          <p role="status" className="text-muted-foreground text-sm">
            Loading your providers…
          </p>
        ) : profiles.length ? (
          <select
            id="guided-model"
            className="h-10 w-full rounded-md border bg-background px-3 text-sm"
            value={selected}
            onChange={(e) => setProfile(e.target.value)}
            disabled={busy}
          >
            {profiles.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} · {p.model}
              </option>
            ))}
          </select>
        ) : (
          <div className="rounded-md border border-amber-500/40 p-3 text-sm">
            Add a provider and API key first.{" "}
            <Link className="underline underline-offset-4" href="/system/llm">
              Open AI provider settings
            </Link>
            , then return and reopen this form.
          </div>
        )}
        {profiles.length > 0 && (
          <Button
            type="button"
            variant="outline"
            onClick={() => void checkProvider()}
            disabled={checkingProvider || busy}
          >
            {checkingProvider ? "Checking provider…" : "Check AI provider"}
          </Button>
        )}
        <p className="text-muted-foreground text-sm">
          Provider check sends one small API request and may incur a charge. Saving this setup does not start testing.
        </p>
        {providerResult?.id === selected && (
          <div
            role={providerResult.ok ? "status" : "alert"}
            className={`rounded-lg border p-3 text-sm ${providerResult.ok ? "border-emerald-500/40" : "border-amber-500/40"}`}
          >
            <p>{providerResult.message}</p>
            {!providerResult.ok && (
              <Link href="/system/llm" className="mt-2 inline-block underline">
                Open provider settings
              </Link>
            )}
          </div>
        )}
      </div>
      <label
        htmlFor="guided-authorization"
        className="flex items-start gap-3 rounded-lg border p-4 text-sm leading-relaxed"
      >
        <Checkbox
          id="guided-authorization"
          className="mt-1"
          checked={authorized}
          onCheckedChange={(value) => setAuthorized(value === true)}
          disabled={busy}
        />
        <span>I own this website or have permission to assess it.</span>
      </label>
      <div className="space-y-2 text-sm">
        <p className="font-medium">What happens next?</p>
        <p className="text-muted-foreground leading-relaxed">
          Your selected test is saved paused. Review its setup checklist, approve the target if needed, then start. No
          prompts or goals to write. Your AI provider and the scanning service must be available.
        </p>
      </div>
      <p id="guided-error" role={error ? "alert" : undefined} className="text-destructive text-sm">
        {error}
      </p>
      <Button
        type="submit"
        className="w-full"
        disabled={busy || loading || !profiles.length || !authorized || !website.trim()}
      >
        {busy ? "Saving assessment…" : "Save and review setup"}
      </Button>
    </form>
  );
}
