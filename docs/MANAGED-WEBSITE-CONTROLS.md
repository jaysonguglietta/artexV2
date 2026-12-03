# Managed website assessments

## Start from the graphical interface

1. Create a website assessment with its URL and a test pack. Save it paused.
2. Open the assessment's **Overview** setup checklist. Under **Website access & request limits**, select **Resolve and review server addresses**. This performs DNS resolution only, not a website request.
3. Review the exact HTTPS origin, optional port/path, and public IPv4 addresses. Confirm ownership or permission, then choose **Approve target and limits**. Public HTTPS defaults to 12 attempts and cannot exceed that ceiling. Other plans default to 100 and allow up to 200 attempts. Spacing defaults to one second and can be set to 1–60 seconds.
4. For plans other than Public HTTPS, optionally open **Optional · Dedicated test accounts**. Save up to two accounts with distinct labels. Supported methods are HTTP Basic, bearer access tokens, and an existing Cookie header (`session=value; other=value`). Use accounts containing test data only. Credential refresh is manual.
5. Start the assessment. The agent reads `WebsiteSetup` for safe account IDs and uses `WebsiteRequest` for anonymous or authenticated checks. Review execution evidence and download the detailed report.

Pause and wait for workers to close before changing access, accounts or limits. Revoke access to block further managed calls. An existing target cannot be changed: create a new assessment instead. DNS changes require another review. Budgets can be adjusted while paused within the applicable ceiling. Reapproval, pause/resume, follow-ups and restarts do not reset usage. Failed dispatches, TLS handshakes and failed HTTP requests consume attempts too. Invalid/refused tool arguments do not.

## Enforcement and trust boundaries

The authenticated operator UI sends settings to the API, which resolves public IPv4 addresses again immediately before approval. The broker stores the approval separately from model-editable task descriptions. A read-only `WebsiteSetup` tool returns target, limits and account IDs/labels only. There is no model approval or credential-readback tool.

In managed mode the broker admits only `WebsiteRequest` plus trusted lifecycle operations. Raw shell, browser/WebFetch, custom and MCP tools are refused. Workers independently refuse raw tools in managed mode. This restriction makes application-level request counting enforceable without a TLS interception proxy. Legacy tasks configured through the static worker policy retain their existing capabilities and do **not** acquire these rate guarantees.

Each call makes one GET, HEAD or OPTIONS request, or one certificate-validated TLS handshake. No redirects, retries, subresources, system proxy or background execution are used. Destinations are pinned to the first reviewed IPv4 address, exact HTTPS port and approved path subtree; no automatic failover occurs. Worker firewall rules additionally restrict target traffic to approved IPs and TCP port. Private/reserved destinations and configured management ranges are refused. IPv6 targets and HTTP-only sites are unsupported in the graphical workflow.

The broker serializes dispatches, applies a shared per-task minimum start interval and durably reserves an attempt before dispatch. The encrypted state survives container replacement in the worker-state volume. If persistence fails, the request is refused. Deliberate host clock rollback, privileged state restoration/deletion, or a compromised API/broker/host are outside this guarantee. The API and operator are trusted approval authorities; protect the login and management network. This is a single-operator application.

Public HTTPS is anonymous. Its approval persists the 12-attempt ceiling, and the
broker refuses account selection before charging an attempt. Saved credentials
are excluded from worker dispatch. Reapprove a Public HTTPS task approved before
this enforcement was introduced so the broker can apply the new policy.

## Credential handling

Credentials are encrypted with AES-GCM in `website-policies.enc` in the broker-state volume. The encryption key is derived from the private broker token; preserve the original token with protected backups. Token replacement without migration makes this state unreadable and fails closed. Account secrets are supplied only to the isolated request executor, not model arguments, tool history, process arguments or workspace files. Status responses contain account labels, types, IDs, and sign-in status, without credential values. Saved inputs are cleared after successful submission.

The executor adds credentials only to the approved origin. It redacts supplied credentials, Authorization headers and Set-Cookie values from returned output; redirect/query parameter values are redacted as well. This is not a general sensitive-data detector: authenticated pages can contain personal data or newly generated secrets in their bodies. Use synthetic test data and review reports before sharing. To replace an expired credential, pause the task and choose **Refresh credential** beside the account. Enter a fresh cookie, token or Basic credential from your test account. The account ID, label and authentication type are preserved. A 401 shows **Credential rejected** for the account that made the request. To detect a login redirect for a cookie account, enter an optional **Sign-in path** such as `/login` when adding or refreshing it. A redirect to that exact path on the approved origin shows **Sign in again**. Saving a replacement clears the notice. Deleting an assessment revokes managed access and removes all its saved credentials before the database delete. If the database delete later fails, reapprove the retained task and enter replacement credentials. Earlier backups may retain older ciphertext.

GET/HEAD/OPTIONS are a method restriction, not proof that an application has no side effects. Do not approve logout, action or destructive endpoints; the task's assessment restrictions still apply. A single HTTP 429 or 503 stops all further managed website requests for that assessment. The stop survives restarts and credential refresh. Once the site has recovered, pause the assessment and choose **Clear request stop**. Clearing the stop preserves the consumed budget. Other signs of disruption still require operator or agent review.

## Upgrade all three components

Rebuild the API, broker and worker from the same source version. Run `scripts/setup-workers.sh` again to pin the new worker image ID, then recreate the API and broker with the worker Compose overlay. Keep `.env`, `.env.workers`, `.secrets`, database and worker-state volumes. Never run `down -v` to upgrade. The old CLI allowlist workflow remains available for deliberately configured legacy assessments, but is not needed for managed public websites.

## Verification

See [Run local self-check](LOCAL-SELF-CHECK.md) for the 15 disposable checks, persisted last-pass record, and version notices.

Synthetic tests cover encrypted storage and secret-free status, private/management rejection, immutable target binding, preserved budgets, simultaneous reservations and timing, failed persistence, revocation, alternate-tool refusals, path/method/header validation, certificate validation, credential redaction and redirect refusal. Frontend tests cover approval confirmation, paused-state gating, account secret clearing and exhausted-budget messaging. Local fixtures do not scan public websites.

After building the worker, `DOCKER_CONTEXT=your-context python3 scripts/test-managed-worker.py` verifies its real firewall port rule and raw-tool refusals in a disposable container with `--network none`. It does not connect to any target. Use `ARTEX_TEST_WORKER_IMAGE` to select a candidate worker tag.
