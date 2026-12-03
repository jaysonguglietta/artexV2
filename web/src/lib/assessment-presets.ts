export interface AssessmentPreset {
  id: string;
  name: string;
  description: string;
  minutes: number;
  requests: number;
  checks: string[];
}

export const FOCUSED_PRESETS: AssessmentPreset[] = [
  {
    id: "baseline",
    name: "Public HTTPS check",
    description: "Check the certificate, public homepage, headers, and cookie attributes without signing in.",
    minutes: 10,
    requests: 12,
    checks: [
      "Verify the TLS certificate chain, hostname and validity dates, record the homepage status and redirect destination without leaving the origin, inspect primary response headers and redacted cookie attributes, and inspect at most five ordinary public links.",
    ],
  },
  {
    id: "tls",
    name: "SSL & certificates",
    description: "Find expired certificates, hostname mismatches, chain errors, and outdated TLS.",
    minutes: 10,
    requests: 10,
    checks: [
      "Inspect the presented certificate chain, hostname/SAN match, issuer, validity dates, chain trust and negotiated TLS. Identify the certificate actually implicated by the verifier; distinguish leaf and intermediate expiry. Use bounded certificate-verifying handshakes to check supported protocol versions if tools support it. Do not change the clock, disable verification, or build offline test harnesses.",
    ],
  },
  {
    id: "headers",
    name: "Security headers",
    description: "Review browser protections against framing, unsafe content, and information leaks.",
    minutes: 10,
    requests: 12,
    checks: [
      "Review HSTS on HTTPS, CSP including frame-ancestors, X-Content-Type-Options, Referrer-Policy, Permissions-Policy and framing protections on observed HTML responses. Explain each control's applicability. Missing headers alone are hardening recommendations unless an actual vulnerability is demonstrated.",
    ],
  },
  {
    id: "cookies",
    name: "Cookies & sessions",
    description: "Inspect Secure, HttpOnly, SameSite, scope, caching, and public session behavior.",
    minutes: 10,
    requests: 12,
    checks: [
      "Inspect anonymously issued cookies: Secure, HttpOnly, SameSite, domain/path scope and expiry. Redact every cookie value. Review public login responses for cache controls and session-token exposure. Use only existing operator-approved test accounts via WebsiteRequest account_id; no password guessing, session theft, token replay, or account creation. Mark session rotation/logout/CSRF flows not tested because form-based login and state-changing requests are unavailable.",
    ],
  },
  {
    id: "cors",
    name: "Cross-origin access",
    description: "Check whether another website could read responses or abuse cross-origin trust.",
    minutes: 10,
    requests: 15,
    checks: [
      "Compare baseline GET responses with inert Origin headers, including https://assessment.invalid and null, and use a bounded OPTIONS preflight only on observed routes. Inspect Access-Control-Allow-Origin, credentials, allowed methods and Vary. Distinguish wildcard public-resource behavior from credentialed private-data exposure. Never send real credentials or contact the test origin. Explain browser enforcement and preconditions rather than claiming theft from headers alone.",
    ],
  },
  {
    id: "exposure",
    name: "Exposed information",
    description: "Look for public error details, directory listings, debug pages, and version leaks.",
    minutes: 15,
    requests: 25,
    checks: [
      "Inspect ordinary same-origin public links, robots.txt and security.txt for unintentionally exposed debug interfaces, directory listings, stack traces, source-map links and excessive version disclosure. Do not brute-force paths, request private files, retrieve backups/configuration secrets, or read customer records. robots.txt exclusions are not vulnerabilities by themselves. Version-to-CVE matches remain unverified unless the affected component and vulnerable behavior are established.",
    ],
  },
  {
    id: "login",
    name: "Login & admin exposure",
    description: "Review visible sign-in and admin surfaces without guessing passwords.",
    minutes: 15,
    requests: 20,
    checks: [
      "Inspect linked login/admin pages and their transport, framing, form destination, cache behavior and anonymous access requirements. Identify publicly reachable admin interfaces as exposure context, not automatically a vulnerability. Do not submit login/reset forms, enumerate users, test default passwords, or bypass authentication. Only preconfigured HTTP Basic, bearer or session-cookie test accounts may be used. MFA, lockout and authorization inside accounts must be marked not tested when unavailable.",
    ],
  },
  {
    id: "input",
    name: "Input & browser safety",
    description: "Check public input handling using harmless markers and read-only requests.",
    minutes: 15,
    requests: 25,
    checks: [
      "On observed GET-only public query inputs, compare a baseline with a unique inert alphanumeric marker and URL-encoded quote/angle-bracket characters to inspect reflection context, output encoding and error disclosure. Do not submit scripts, SQL operators, delay payloads, external URLs, execution payloads, authentication bypasses or state-changing inputs. Reflection alone is not confirmed XSS or injection. Report missing proof as a suspected issue and describe safe staging verification.",
    ],
  },
  {
    id: "api",
    name: "Public API boundaries",
    description: "Review discoverable API documentation, CORS, errors, and anonymous access boundaries.",
    minutes: 15,
    requests: 25,
    checks: [
      "Inspect public API documentation and API routes explicitly linked from public pages. Check transport, response types, CORS, verbose errors and whether authentication is required. Do not guess object IDs, access other users' records, mutate data, enumerate secrets or bypass authorization. Mark cross-account/role and tenant isolation checks not tested without separate approved accounts. Do not assert IDOR from endpoint visibility alone.",
    ],
  },
];

export const ASSESSMENT_PRESETS: AssessmentPreset[] = [
  {
    id: "complete",
    name: "Complete website assessment",
    description: "Run all nine test groups with a detailed evidence and remediation report.",
    minutes: 30,
    requests: 100,
    checks: FOCUSED_PRESETS.flatMap((preset) => preset.checks.map((check) => `${preset.name}: ${check}`)),
  },
  ...FOCUSED_PRESETS,
];

export function assessmentPreset(id: string): AssessmentPreset {
  const preset = ASSESSMENT_PRESETS.find((entry) => entry.id === id);
  if (!preset) throw new Error("Choose an available website test.");
  return preset;
}
