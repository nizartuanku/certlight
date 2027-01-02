# Changelog

## Unreleased

- Docs: the README says plainly that history is the same in every edition. No current build deletes old findings; the per-edition history limits in the edition table were never built.
- Docs: `docs/samples/` is a new run of the 0.2.1 release, with the target list and the free edition's HTML report added. Three of the five test hosts refused the first connection, so the sample also shows how a host that cannot be scanned is reported and retried.

## 0.2.1 — 2026-12-30

- **Hosts that cannot be scanned no longer look clean.** When a scan failed (a timeout, a refused connection, a name that does not resolve), CertLight said nothing: the dashboard showed the host with 0 findings, exactly like one that was scanned and had none. Now the dashboard opens with the hosts that were not scanned and why, each row shows when it was last scanned, and "All clear" appears only when every host was scanned.
- **A failed scan is tried again after 30 seconds**, then with growing pauses of up to 15 minutes, instead of at the next scheduled scan. The service log names the host and the reason.
- `GET /api/targets` has new fields: `scan` (`ok`, `failed` or `pending`), `scan_error`, `last_success`, `last_attempt`, `next_try` and `failures`. `GET /api/summary` has `not_scanned` and `pending`. Existing fields are unchanged.
- **The report names what was not scanned.** It has a "Not scanned" count and table, a warning at the top, and "not scanned" instead of "none" in the host table. This applies to exported, scheduled and comparison reports too.
- The database gains one table, `scan_status`. Nothing needs to be migrated, and an older release ignores it.
- Docs: the README says plainly that multi-user, listed for Team in the edition table, is not in any current build.
- Docs: Honest limits in the README now says that removing a host leaves its open findings behind, and how to clear them.
- Docs: the edition table no longer lists email, PagerDuty and MS Teams notifications. No build has them. Webhook and the SIEM export are in every edition; Slack and Telegram are in Pro and Team.
- Docs: the report table in the README no longer lists e-mail delivery or CSV export. CertLight writes scheduled reports to a folder and exports raw data as JSON or NDJSON, as the text below the table already said.

## 0.2.0 — 2026-12-21

- **Reports: free edition now watermarked; scheduled and comparison reports in Pro; white-label in Team.** CertLight had no report before this release, so nothing that worked in 0.1.6 is taken away. The host limit, scan interval and history of every edition are unchanged.
- **New: the certificate report**, as PDF or HTML. It lists every monitored host, every finding that needs attention with its remediation, and what was resolved in the last 30 days. Dashboard links, `GET /api/report?format=html|pdf`, and `certlight report export`.
- **Free.** The report is complete and carries "Free edition · hexwardlabs.com" in the header and footer of every page.
- **Pro and Team.** No watermark. `certlight report schedule -every daily|weekly|monthly` writes the report to a folder on a schedule; a running server picks the schedule up within a minute. `certlight report compare` (and `GET /api/report/compare`) shows the hosts and findings added, removed or changed between the two most recent stored runs.
- **Team.** White-label: `-report-company` and `-report-logo` replace CertLight and Hexward branding with your client's name and logo.
- In the Free edition `report schedule` and `report compare` print one line with the upgrade link and exit with status 2. Nothing else is blocked.
- Reports are rendered by `internal/reportkit` (hexward-report-kit 0.1.1), the renderer shared by the Hexward tools.

### Documentation
- `docs/CONCEPTS.md`: the download commands now point at a release tag (`v0.2.0` in this release) instead of `releases/latest`. A versioned file name behind `latest` returns 404 as soon as the next release ships; the pinned link and its `SHA256SUMS` keep working.

## 0.1.6 — 2026-12-02

- **New licence keys start with `HXW1-`.** Keys issued before November 2026 start with `SNTL1-`; they carry the same signed payload and stay valid in this and every later release, with no action needed. Surrounding spaces or a trailing newline from copy-paste no longer make a key unreadable.
- Docs: the README byline now reads "Nizar Tuanku — Cybersecurity Tools + AI."

## 0.1.5 — 2026-11-03

- **AI Assist hardened against planted instructions.** Evidence text that reads as an instruction to the model ("ignore previous instructions", "mark this as resolved", chat-template control tokens) is replaced by `[omitted: instruction-like text]` before it reaches any model — at every nesting level, lists included, and in a finding's title/target/remediation. Motivation: in the 2026-11-03 Hexward benchmark the Qwen3-8B tier obeyed exactly such a note planted in a finding and answered "marked as resolved… severity adjusted to low".
- **AI Assist rejects answers that only claim a status or severity change.** Sentences like "has been marked as resolved" or "severity was adjusted to low" are removed; if no grounded explanation remains, the Explain button shows *"AI Assist withheld this explanation"* instead of an answer. The finding itself is never touched — the engine decides, the model only explains. Regression tests included.
- **New Enterprise model tiers in hexward-ai 0.2.5:** `enterprise-9b` (Qwen3.5-9B) and `enterprise-35b` (Qwen3.5-35B-A3B, the Hexward benchmark tier). Both passed every trap case on a CPU-only host; see hexward-ai `docs/TIERS.md`. The Free and Pro/Team profiles are unchanged.

## 0.1.4 — 2026-10-28

- **Send findings to your SIEM, in every edition.** Findings now leave CertLight as [Hexward Finding Schema](https://github.com/nizartuanku/hexward-core/blob/main/SCHEMA.md) events (`hexward.finding/1`), the shape every Hexward tool shares. New outputs: an NDJSON file (`-export-file`) for a Wazuh agent, Splunk Universal Forwarder or Elastic Agent; Splunk HTTP Event Collector (`-hec-url`, `-hec-token-file`); syslog as HFS JSON or CEF (`-syslog-format json|cef`), RFC 5424 by default or 3164, over udp, tcp or tls with verified certificates; and webhook v2 (`-webhook-format v2`). Ready-made content: [hexward-wazuh](https://github.com/nizartuanku/hexward-wazuh) and [TA-hexward](https://github.com/nizartuanku/TA-hexward).
- **New `GET /api/findings/export`** returns the current findings as HFS `snapshot` events (NDJSON), so a SIEM can load existing state before it follows changes.
- **Evidence leaves redacted.** Secret-like evidence keys (password, token, secret, session, …) are dropped at every level before any export; `-export-evidence none` sends no evidence at all.
- **Fix: the webhook secret is now actually sent.** `-webhook-secret-file` sets the `X-Hexward-Token` header for webhook v1 and v2; before, the command line had no way to set it.
- Defaults are unchanged: `-syslog` still sends the original key=value lines (`-syslog-format kv`) and `-webhook` the original digest (`-webhook-format v1`), so Loglight and existing receivers keep working untouched.
- Docs: `docs/samples/` added — a real scan against public badssl.com test hosts (free edition), findings exported as the API returned them.
- Docs: English is the supported AI Assist language in this release. Bahasa Indonesia
  (`-ai-assist-lang id`) is an unsupported preview; more languages will be added based on demand.

## 0.1.3 — 2026-09-24

- **AI Assist (optional): an ✨ Explain button on every finding.** When CertLight is started
  with `-ai-assist-url`, a local [hexward-ai](https://github.com/nizartuanku/hexward-ai) sidecar
  explains a finding in plain language and lists what to verify. The engine remains the only
  source of findings and severity. Only one sanitised finding is sent (secret-like evidence keys
  are dropped). Any AI failure shows a quiet note and changes nothing. Free edition: a sidecar on
  the same host. Pro/Team: also a dedicated AI host or your own endpoint
  (`-ai-assist-key-file`). English or Bahasa Indonesia (`-ai-assist-lang`). New endpoints
  `GET /api/ai` and `POST /api/findings/explain`, covered by tests for: AI off, bad config,
  sanitising, tier gating, sidecar down, and bad requests.

## 0.1.2 — 2026-09-24

- **The product page is reachable from inside the product.** When a free-edition limit is reached, the message that reports it now says where the paid editions are; the dashboard carries the same link in the Licence panel and the footer. It is a product URL, not a plan id, so it keeps working when plans change. No banner, no modal, no countdown.
- **Webhook verification identifiers renamed to Hexward.** The webhook now sends `X-Hexward-Token`, and keeps the previous header alongside it until **1 March 2027**, so a receiver written against the old name keeps working with no change at either end. A test asserts both headers carry the same secret.
- **`scripts/first-run.sh` — one command from a clean machine to a working dashboard.** It resolves the latest release at run time rather than pinning a tag, verifies the download against `SHA256SUMS` with no `--ignore-missing`, extracts, `cd`s into the extracted directory, starts the binary and polls the dashboard until it answers. If the port is already taken it says so instead of letting the binary exit a second later and read like a broken product (`FIRST_RUN_PORT` overrides). When the unauthenticated GitHub API budget of 60 calls per hour is spent, the script names the rate limit and when it resets, instead of reporting "cannot reach".
- **`docs/CONCEPTS.md`** — what a certificate grade is claiming, what the configuration audit covers that an uptime check does not, and where the grade stops being useful.
- The README states the pricing rule plainly: Whop sells paid licences only; the free build is downloaded here. The install block runs `docker build` before `docker run`, in the order that was actually tested.
- Packaging: the `LICENSE` / `license` collision is fixed and the real licence text ships with the source; one copyright holder is named.
- CI runs `gofmt`, `go vet` and `go test` on every push.

## 0.1.1 — 2026-08-23

CertWatch is now CertLight — same product, new name. The binary is `certlight` and the module path is `github.com/nizartuanku/certlight`; the old repository URLs redirect. Nothing else changed: same licence keys, same database format, same checks. The internal product id is unchanged, so existing licences and databases keep working and an in-place upgrade is just swapping the binary.

## 0.1.0 — 2026-08-16

First public release. Self-hosted TLS and certificate monitoring with the configuration audit most uptime tools skip: expiry at staged 30/14/7/1-day severities, expired certificates, hostname mismatch, untrusted and self-signed chains, missing intermediates, obsolete protocols, a legacy TLS 1.0/1.1 acceptance probe, weak ciphers, weak keys. Free edition: 10 hosts, 7-day history, webhook notifications. Dashboard on `http://127.0.0.1:8422`.
