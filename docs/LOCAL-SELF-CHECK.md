# Local self-check

Open **Tasks → Current tasks → Run local self-check** after signing in. You can
run it with an empty task list. For all checks, start ARTEX with the worker
Compose overlay and a pinned worker image. See [installation](INSTALLATION.md#5-enable-isolated-scanning).

The check uses temporary broker state and disposable Docker containers. It does
not require an AI provider, a website, an assessment, or test credentials. The
connection probes use synthetic listeners on a dedicated internal Docker bridge.
They make no public DNS requests or external connections.

| Results | What the check verifies |
| --- | --- |
| Target and tool restrictions | A permitted path is accepted. Out-of-scope paths, prohibited methods, and raw tools are refused. |
| Request spacing, persistent budget, and throttling stop | A second reservation waits, an exhausted budget survives reopening state, and a synthetic HTTP 429 blocks dispatch. |
| Credential notices | A synthetic 401 produces **Credential rejected**. A configured same-origin sign-in redirect produces **Sign in again**. |
| Public HTTPS 12-attempt cap | Attempt 12 is accepted, attempt 13 is blocked after reopening state, and reapproval cannot raise the limit. |
| Public HTTPS saved-account rejection | Selecting a synthetic saved account is rejected before an attempt is charged. Worker dispatch receives no saved credentials. |
| Worker firewall and network isolation | A network-disabled worker has only loopback and the expected IPv4 and IPv6 outbound firewall rules. |
| Approved TCP connection, blocked TCP port, and blocked unapproved IP | An approved IP on TCP 5001 responds. The unapproved IP on TCP 5001 and the approved IP on TCP 5002 are blocked. |
| Management deny overrides allow | A reachable fixture IP with both an allow and a management deny is blocked. The deny rule counts the attempt. |
| UDP and TCP DNS resolver restrictions | The approved synthetic resolver answers on port 53 on each transport. The healthy unapproved resolver is blocked on both. |

Each of the 15 results shows **Pass**, **Fail**, or **Could not run**. A failure
explains what the fixture observed and what to inspect. If a check could not
run, start with the message for the missing prerequisite. A busy broker needs
time to finish its current work. An unreachable broker or unavailable worker
image needs an installation check before you rerun the fixture.

## Last successful run and version changes

The page shows the timestamp, ARTEX build version, and immutable worker image
ID from the most recent fully passing run. ARTEX saves this record in PostgreSQL.
Failed or incomplete runs preserve the previous pass. The timestamp is displayed
in the browser's local timezone.

If the running ARTEX version or the broker's pinned worker image differs from
that record, **Run the self-check again** identifies what changed. An unreachable
broker leaves the current worker image unverified. A new fully passing run
updates the record and clears the notice.

The broker removes the fixture containers and network after the run. If cleanup
fails, review Docker and the broker logs. Broker startup also reclaims labelled
orphan fixtures that belong to the same deployment. This check validates the
local application and fixture rules. A pass does not establish target
reachability, provider access, production network policy, or exhaustive
security coverage.
