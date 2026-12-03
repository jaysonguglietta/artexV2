# Guided website assessments

Choose **Tasks → New assessment → Website tests**. Enter the website address,
choose an AI provider, confirm that you own the target or have permission, and
choose **Save and review setup**. The assessment is saved **paused** with a
10-minute budget for the default Public HTTPS check. Saving does not call a model or run assessment tools.

Public HTTPS is selected by default and uses only anonymous requests. Expand **Other test options** to choose a focused test or the complete assessment. The packs cover TLS, headers, cookies, public information disclosure and related low-volume checks. They exclude destructive exploitation, credential attacks, state-changing forms, uploads and third-party hosts.

To check local readiness before creating a task, run the [local self-check](LOCAL-SELF-CHECK.md) from **Tasks**.

## Setup and start

The assessment **Overview** contains its setup checklist. **Check setup** checks broker connectivity and saved target approval; it does not connect to the website or validate provider billing.

Under **Website access & request limits**, choose **Resolve and review server addresses**, review the exact target and public IPv4 addresses, confirm authorization, and approve. DNS resolution does not connect to the target. Set a request budget and spacing of 1–60 seconds. Public HTTPS defaults to 12 attempts and has a hard ceiling of 12. Other plans default to 100 and allow up to 200. The default spacing is one second. Requests are pinned to the reviewed origin, port and path subtree.

Public HTTPS needs no credentials. Other plans can add up to two accounts under **Optional · Dedicated test accounts**, using HTTP Basic, a bearer token or an existing session cookie. The encrypted secrets are never returned to the form or model. Only test data is authorized. Automated form login is not included.

Choose **Start assessment** when ready. Provider usage may incur charges. Managed tests use only the constrained WebsiteRequest tool, with broker-enforced spacing and persistent shared budgets. Raw shell, browser, custom and MCP execution are blocked for managed tasks. Legacy policy-file tasks retain their previous capabilities and have no managed rate guarantee.

Pause before changing access, limits or accounts. Reapproval and restarts preserve consumed attempts. Revoke access to block future calls. Use a new assessment for a different target. Review shared hosting/CDN ownership and DNS changes separately. Configured management/firewall denies take precedence. Private/IPv6 targets need separate operator review.

See [Managed website controls](MANAGED-WEBSITE-CONTROLS.md) for trust boundaries, credential retention and upgrade instructions. The API, broker and worker must all be updated together. The old CLI policy helper remains available only for deliberately configured legacy tasks.

## Follow progress and recover

**View execution details** opens the task sessions, where you can review actual
tool calls, responses and failures. The Overview highlights a recent failed
operation when present in the loaded activity window; this is not a complete
execution audit and may refer to an older attempt. Use execution details for the
full history. Use **Check setup** to refresh the summary after a run ends.

A completed task with no findings is not proof that the website was tested. The
report now includes up to 50 agent-recorded observation summaries and an explicit
coverage limitation. Those summaries can describe blocked checks and are not
independent verification. Review underlying responses before relying on results.

For an ended website task, after setup checks pass, **Prepare a homepage recheck**
opens an editable follow-up. Nothing starts until **Add follow-up and restart** is
chosen. That action resumes planning and may incur provider charges. Existing
scope restrictions must be preserved. Other task configuration is under
**Advanced task controls and diagnostics** on the Overview.

For manual installation, worker deployment and recovery, see
[Installation](INSTALLATION.md) and [Worker isolation](WORKER-ISOLATION.md).
