# Ready-made website tests

Managed website assessments use [graphical target approval and enforced request limits](MANAGED-WEBSITE-CONTROLS.md). Complete approval in Overview before starting.

Open **Tasks → New assessment → Website tests**, enter a website URL, and leave
**Public HTTPS check** selected for a short anonymous check. Expand **Other test options** for the complete assessment or a different focused test. You can enter a
custom HTTPS port such as `https://example.com:5001/`. The exact origin is the
scope; other hosts, subdomains and ports are excluded. A non-root starting path
also constrains the requested test to that path subtree.

## Available checks

| Test | Purpose |
| --- | --- |
| Complete website assessment | All nine groups with a shared 30-minute / 100-request budget |
| Public HTTPS check (default) | Anonymous certificate and homepage checks, response headers, cookie attributes, and a few public links. 10 minutes and at most 12 attempts. |
| SSL & certificates | Chain trust, expiry, hostname and negotiated TLS |
| Security headers | Browser protections and their applicability |
| Cookies & sessions | Anonymous cookie flags, scope, caching and token exposure |
| Cross-origin access | CORS behavior using inert Origin headers |
| Exposed information | Public debug output, listings, version disclosures and linked resources |
| Login & admin exposure | Public sign-in surfaces and anonymous access requirements |
| Input & browser safety | Inert markers and output encoding on observed GET inputs |
| Public API boundaries | Publicly discoverable API routes, documentation, errors and authentication requirements |

Focused tests have their own bounded time/request budgets. These are prewritten
assessment instructions executed by ARTEX's agents, not deterministic scanner
plugins or a guarantee of exhaustive coverage. The task engine enforces the time
limit, and the managed broker enforces the approved origin, path, request budget
and spacing. Public HTTPS always runs anonymously. Other plans can use optional
dedicated accounts with test data for authorized read-only comparisons. They do not perform password guessing, account takeover,
command execution, file uploads, state-changing submissions, directory brute
force, customer-data retrieval or denial of service.

## First-time setup and running

The selected AI provider is filled in by default. **Check AI provider** sends one
small API request using its saved credentials and can incur a provider charge. It
shows a useful error when access, credentials or API credits prevent execution.
A successful check does not guarantee sufficient credits for an entire assessment.
Daybreak enrollment and ARTEX API billing/configuration are separate checks.

Confirm ownership/authorization, then choose **Save and review setup**. The task
is saved paused; no model or scanner runs merely from saving. Its Overview checks
the scanning service and target policy. Target approval remains an operator action
outside model control. In **Website access & request limits**, select **Resolve
and review server addresses**, check the displayed IPv4 addresses, confirm scope,
and select **Approve target and limits**. Managed requests stay on the approved
HTTPS origin, port and path subtree. Shared hosting and CDN addresses require
separate authorization. Private addresses are outside the graphical workflow.
Use [Run local self-check](LOCAL-SELF-CHECK.md) to verify local controls without a target.

Choose **Check setup**, then **Start assessment**. View **Execution details** to
inspect actual work. The Overview calls out model errors and links to provider
settings. If TLS validation fails, the selected HTTP checks are blocked until the
certificate is corrected; certificate verification is not disabled automatically.

## Reports and evidence

Open the **Report** tab after execution. Use **Refresh report** if reporting is
still being written. The report includes:

- An actual task-scoped asset count and recorded/confirmed finding counts.
- A severity overview, triage disposition and evidence-staleness warning.
- A table of selected test groups. Outcomes come from agent-recorded facts;
  missing outcomes are explicitly unverified, never silently passed.
- Recorded observation details and evidence, including blockers.
- The detailed finding reports saved by the reporting agent, including attacker
  prerequisites, plausible abuse scenarios, safe reproduction, root cause,
  concrete fixes and retest instructions when those details were documented.
- Explicit missing-analysis and coverage limitations rather than invented claims.

**Download full report** saves the complete assessment as Markdown. **Download
finding evidence** uses the existing task-filtered ZIP export with detailed
finding reports and any bound evidence files. The ZIP covers findings; the full
assessment's checklist and observation narrative remain in the full report.

Attacker scenarios explain risk; they are not proof that an attack happened.
Hypothetical escalation must be distinguished from demonstrated effects. Pending,
false-positive, ignored and fixed findings retain their actual disposition and
are not counted as confirmed. A missing header, visible admin login, reflected
marker or version string alone does not establish an exploitable vulnerability.

## Compatibility and limitations

Existing advanced tasks, prompts and evidence remain available. The original
quick-check helper is retained for callers. Existing assessments without the new
plan marker still render normally; they do not gain fabricated checklist results.
Custom reporter prompts are preserved, so older/custom agents may omit sections;
the export says when detailed analysis has not been saved. At most 50 recorded
observations are included in the task report; inspect full execution details for
additional history. A completed task and zero findings never prove a secure site.
No scan is started as part of installing this feature.
