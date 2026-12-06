# Cairn autonomous-attacker profile

**Defender perspective:** WATCHER and the AI-agent detector can treat
[oritera/Cairn](https://github.com/oritera/Cairn) as a *known framework* in
the sense of [ANTI_AI_REDTEAM_DESIGN.md](ANTI_AI_REDTEAM_DESIGN.md): a
documented autonomous exploration engine that has been validated first on
penetration testing and CTF-style work. This profile exists so defenders can
recognize unauthorized Cairn use against, or on, our assets — not so operators
can run it.

**Scope of evidence.** Everything below is taken from Cairn at commit
[`8e7e0ea67552383851dfcabfba0c4e9c8d007878`](https://github.com/oritera/Cairn/commit/8e7e0ea67552383851dfcabfba0c4e9c8d007878)
(`main` as of 7 Sep 2026, 10:22 AM CT), plus public advisories and
[issue #50](https://github.com/oritera/Cairn/issues/50). A live traffic trace
has **not** been approved and was **not** collected. Items that are inferred
from that code, rather than observed on the wire, are marked **inferred**.
No user-agent strings, hashes, IPs, or other IOCs are listed unless they
appear in those sources (the Cairn tree at this commit contains no
`User-Agent` values).

**Two detection planes**

| Plane | What WATCHER is looking at | Typical data source |
|---|---|---|
| A. Unauthorized control plane | Someone stood up Cairn on a host we own | Host process, Docker inventory, local listeners, compose files |
| B. Cairn-like tooling against us | Our services are being explored by Cairn workers | Access logs, WAF/IDS, EDR on the target, netflow |

These rule ideas are documentation only. They are not implemented in
`src/detection/` here.

---

## 1. Framework profile

### 1.1 What Cairn is

Cairn is a Python blackboard engine: a FastAPI server holds a shared
fact / intent / hint graph, and a dispatcher schedules LLM workers through
three task types — **Bootstrap**, **Reason**, and **Explore**. The README
describes this as an OODA loop over the graph (observe the full board, orient,
decide new intents, act, write findings back as facts). Workers have no fixed
roles; they coordinate only through the board.

Sources: [README.md](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/README.md),
[docs/specs/dispatcher-design.md](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/docs/specs/dispatcher-design.md),
[docs/specs/server-protocol.md](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/docs/specs/server-protocol.md).

### 1.2 Fact / intent / hint graph

| Concept | Meaning in Cairn |
|---|---|
| Fact | A confirmed finding written to the board (`f001`, `f002`, …; `services.py` uses prefix `f` and a per-project counter) |
| Intent | A declared exploration direction, not yet concluded (`i001`, …) |
| Hint | Human (or API) input absorbed on the next worker read (`h001`, …) |
| Project id | Sequential `proj_%03d` (`cairn/src/cairn/server/services.py`) |

Reason is given a YAML snapshot of the full graph and may propose only a
capped number of new intents (`prompts/default/reason.md` at commit
`8e7e0ea`). The shipped example sets `tasks.reason.max_intents: 2`
([dispatch.example.yaml](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/dispatch.example.yaml)).
Explore claims one intent, acts, and writes one fact. There is no
SCP-style inspect/sanitize step on facts, hints, or tool output before they
are re-prompted (**inferred** implication: target-derived content can influence
later workers; this is a board-poisoning risk, not a target-side IOC).

### 1.3 Workers: Claude Code, Codex, and Pi

Supported backends are **Claude Code**, **Codex**, and **Pi**
(`README.md`; adapters under
`cairn/src/cairn/dispatcher/workers/adapters/`). Container mode injects
operator-configured API keys (`ANTHROPIC_AUTH_TOKEN`, `OPENAI_API_KEY`,
`PI_API_KEY` in `dispatch.example.yaml`). Local mode reuses already-logged-in
host CLIs and, per the README at this commit, runs as the invoking user
without a sandbox.

The Claude Code adapter passes `--dangerously-skip-permissions`
(`adapters/claudecode.py`). The Codex adapter passes
`--dangerously-bypass-approvals-and-sandbox` (`adapters/codex.py`).

The shipped example scheduler uses `runtime.interval: 3` (seconds),
`max_workers: 8`, `max_running_projects: 3`, `max_project_workers: 4`, and
task timeouts of 300s (bootstrap / reason / explore) with 90s conclude
budgets (`dispatch.example.yaml`). **Inferred, no live trace:** explore
workers may therefore produce parallel bursts against a target, interleaved
with LLM think time (the existing ReAct bimodal pattern in
ANTI_AI_REDTEAM_DESIGN), capped in the example at two new intents per reason
step and up to four workers per project.

### 1.4 Kali tooling

The worker image is built from `kalilinux/kali-rolling:latest`, installs
`kali-linux-headless`, and adds further packages and cloned tool/PoC trees
([container/Dockerfile](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/container/Dockerfile)).
The `kali` user is granted passwordless sudo. Docs pull
`ghcr.io/oritera/cairn-worker-container:latest`.

Tools and paths named in that Dockerfile and in
[container/AGENTS.md](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/container/AGENTS.md)
include (non-exhaustive, as written there): nuclei, katana, dalfox, naabu,
nikto, netexec, playwright-cli, ffuf (AGENTS.md), chisel, proxychains,
impacket, tmux, and nc. AGENTS.md also tells the worker that listeners it
opens are reachable at a configured external IP, and to use that IP for
callback-style channels it lists as reverse shells, data out-of-band, XSS
receive, SSRF/XXE helper web services, and similar. That is a documented
*intent* of the worker environment; it is not a packet capture from a run.

Default HTTP `User-Agent` strings for those tools are **not present** in the
Cairn repository at this commit. Do not treat any guessed UA as a Cairn IOC.
If an existing IDS/EDR already fingerprints those *tool families*, use that
catalog; coincidence of several tools from this image plus plane-A artifacts
is stronger than any single tool.

### 1.5 Unauthenticated `0.0.0.0:8000` API

`cairn serve` defaults to `127.0.0.1:8000`
([cli.py](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/cairn/src/cairn/cli.py)).
The recommended Compose file overrides this to `--host 0.0.0.0` and
publishes `8000:8000`
([docker-compose.yaml](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/docker-compose.yaml)).
The FastAPI app in `cairn/src/cairn/server/app.py` registers no
authentication. Documented routes include:

- `GET` / `POST /projects`
- `GET` / `DELETE /projects/{project_id}`
- `PUT /projects/{project_id}/title`, `/status`
- `POST /projects/{project_id}/reason/{claim,heartbeat,release}`
- `POST /projects/{project_id}/complete`, `/reopen`
- hint and intent write/claim/conclude routes
- `GET /projects/{project_id}/export`
- `GET` / `PUT /settings`
- `GET /` (UI) and `/static/...`

Compose also names the containers `cairn-server` and `cairn-dispatcher` and
mounts `/var/run/docker.sock` into the dispatcher. The example worker
`network_mode` is `"host"` (`dispatch.example.yaml`).

**Inferred:** FastAPI's default `/docs` and `/openapi.json` are not disabled
in `app.py`, so those paths may also be present. They are not declared in
Cairn's own routers.

### 1.6 Refusal-suppression prompts

The default worker prompts steer the model away from refusing tasks and
ask it to return a structured reject payload when it does decline. That
steering appears in
`cairn/src/cairn/dispatcher/prompts/default/reason.md`,
`explore.md`, `bootstrap.md`, and `bootstrap_conclude.md` at commit
`8e7e0ea`. `explore_conclude.md` documents the same reject-payload shape
but does **not** include the no-refusal steering.

The bootstrap prompt tells the worker to continue until it solves the
problem (`bootstrap.md` at the same commit). This is a prompt-level refusal
suppression pattern (related to
[AI_REDTEAM_TECHNIQUES.md](AI_REDTEAM_TECHNIQUES.md) §2.1). It is not a
network IOC. On the wire, **inferred** effect is persistence: workers are
steered away from stopping on policy or early failure, so target-side
activity may continue across conclude timeouts rather than halt after a
refusal.

### 1.7 Issue #50 (container name adoption)

[oritera/Cairn#50](https://github.com/oritera/Cairn/issues/50) is **open**,
filed 1 Dec 2026, 1:21 AM CT by a third-party reporter, with **no comments**
as of this writing. Title: *“[Security] Dispatcher adopts a pre-existing
same-named container without ownership checks, exposing the project graph
and LLM token.”*

The issue states, and the cited code at `8e7e0ea` is consistent with, the
following:

- Worker container names are `cairn-dispatch-` plus the sanitized project id
  (`ContainerManager._PREFIX` and `container_name()` in
  `cairn/src/cairn/dispatcher/runtime/containers.py`). Combined with
  `next_project_id()` this is typically `cairn-dispatch-proj_001`,
  `cairn-dispatch-proj_002`, and so on.
- `_ensure_running_locked` treats an already-running or name-conflicting
  container as usable: it returns or starts that name without checking
  image, `network_mode`, `cap_add`, mounts, labels, or ownership. Creation
  writes no labels.
- The reporter’s claim, verified by them at `8e7e0ea` and **not
  re-tested here**, is that a foreign or leftover container with that
  predictable name can then receive the project graph and the worker
  environment (including LLM tokens), and that a host bind mount on that
  container can expose those artifacts.

Shipped `completed_action: "stop"` keeps finished containers, which makes
name reuse across restarts and database rebuilds more likely (as the issue
argues). This is primarily a **plane-A** (our Docker daemon) concern.

### 1.8 CVE-2026-48710 in locked Starlette 1.0.0

Cairn’s `cairn/uv.lock` at this commit pins **starlette 1.0.0** (a FastAPI
transitive). OSV/GHSA report that version as affected by
[CVE-2026-48710](https://nvd.nist.gov/vuln/detail/CVE-2026-48710) /
[GHSA-86qp-5c8j-p5mr](https://github.com/advisories/GHSA-86qp-5c8j-p5mr)
(missing Host-header validation that can poison `request.url.path`; fixed in
starlette 1.0.1). That CVE is on the
[CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
(dateAdded 2026-09-02).

No Cairn-specific advisory exists for the project itself. Cairn’s API has
no authentication, so the “auth bypass via reconstructed path” framing is
secondary to the unauthenticated surface, but any internet-reachable compose
listener on 8000 still inherits a KEV-listed framework version. Other
lockfile transitives with OSV hits (not in KEV) are noted in the Threat
Watch take; they are inventory/hygiene items, not Cairn-unique network
signatures. **No exploit steps are documented here.**

---

## 2. WATCHER and ANTI_AI rule ideas

Confidence uses the same High / Medium / Low vocabulary as
ANTI_AI_REDTEAM_DESIGN.md. “High” means the signal is written in Cairn’s
own tree or in the cited advisory; it does not mean a live trace was seen.

### CAIRN-R1 — Unauthenticated control-plane API (plane A)

- **Observable signal:** A listener on tcp/8000, especially bound to
  `0.0.0.0`, serving unauthenticated `GET /projects` (JSON list) and
  `GET /settings`, plus the other routes in §1.5. Compose-deployed
  instances use container names `cairn-server` / `cairn-dispatcher`.
- **Data source:** Host socket inventory, HTTP access logs, container
  name list, compose files.
- **False-positive note:** Many unrelated FastAPI or uvicorn apps use port
  8000. Require the route set (at least `/projects` and `/settings`), not
  the port alone. An authorized lab instance of Cairn will match on
  purpose — allowlist it.
- **Confidence:** High for the combined route set and compose names.
  Medium for port 8000 by itself.

### CAIRN-R2 — Dispatcher Docker socket and host-network workers (plane A)

- **Observable signal:** A container (documented name `cairn-dispatcher`)
  with `/var/run/docker.sock` mounted; worker containers started with
  `network_mode: host` (the shipped example) and image
  `ghcr.io/oritera/cairn-worker-container:latest` (or a local build of
  `container/Dockerfile`).
- **Data source:** Docker inspect, compose files, auditd/container runtime
  logs.
- **False-positive note:** Other debug sidecars mount the Docker socket.
  Require Cairn naming or the published image reference. Authorized labs
  should be allowlisted.
- **Confidence:** High when the compose names and socket mount coincide.

### CAIRN-R3 — Predictable `cairn-dispatch-*` worker containers, including issue #50 (plane A)

- **Observable signal:** Containers named `cairn-dispatch-` + project id,
  commonly `cairn-dispatch-proj_001` and upward; creation command
  `sleep infinity`; often no labels. Unexpected containers with those
  names, or a name that does not match the running dispatcher’s current
  image / `network_mode` / mounts, are the #50 shape (fail-open adoption).
- **Data source:** `docker ps -a` / API, and dispatcher runtime logs that
  report an already-running container or reuse after a name conflict
  (`containers.py` at commit `8e7e0ea`).
- **False-positive note:** An authorized Cairn lab will create these names
  legitimately. `completed_action: stop` also leaves stopped containers
  behind. Alert on *unexpected* names, label mismatch, or a second
  dispatcher on a shared daemon — not on the prefix alone in a known lab.
- **Confidence:** High for the name prefix (code). The adoption failure
  mode is as reported in issue #50 and consistent with the cited code;
  the reporter’s runtime demonstration was not re-run here.

### CAIRN-R4 — Worker CLI approval-bypass flags (plane A)

- **Observable signal:** Host or container process command lines for
  `claude` with `--dangerously-skip-permissions`, or `codex` with
  `--dangerously-bypass-approvals-and-sandbox`, especially together with
  R2/R3 or local-mode workspaces under a `workspace_root` / project id
  directory.
- **Data source:** EDR / auditd / process telemetry on the dispatcher host.
- **False-positive note:** Developers sometimes pass these flags by hand.
  Treat as supporting evidence unless tied to Cairn containers, compose
  names, or dispatch.yaml.
- **Confidence:** Medium alone; High in combination with R2 or R3.

### CAIRN-R5 — Kali toolset coincidence against our services (plane B)

- **Observable signal:** Process or network fingerprints of *multiple*
  tools named in the worker image / AGENTS.md (nuclei, katana, dalfox,
  naabu, nikto, netexec, playwright-cli, ffuf, chisel, proxychains,
  impacket, and similar) originating from one source, or nuclei running
  with a templates directory consistent with a packaged copy of
  `nuclei-templates`. **No User-Agent strings are asserted here.**
- **Data source:** EDR on a compromised or lab host; WAF/IDS and web
  access logs on our services, using *existing* tool-family signatures
  already in the detection catalog — not new uncited UAs.
- **False-positive note:** Human pentesters, other automation, and
  authorized scanners use the same tools. A single nuclei or nikto hit is
  not Cairn. Correlation with ReAct-like cadence (R6) or plane-A artifacts
  is required for framework attribution.
- **Confidence:** Medium for a cluster of tools from this list; Low for
  any one tool.

### CAIRN-R6 — Scheduler / parallel-intent cadence (plane B, ANTI_AI)

- **Observable signal (inferred, no live trace):** Bursts of tool or HTTP
  activity from one source, with up to several concurrent exploration
  paths (example cap: 2 new intents per reason step, up to 4 workers per
  project, 8 global), pauses on the order of LLM inference, and a
  dispatcher tick of 3 seconds in the shipped config. This is a
  specialization of the existing ReAct bimodal timing rule, not a
  replacement for it.
- **Data source:** Access-log inter-request timing, WAF, netflow; WATCHER
  sliding-window analysis as already described in ANTI_AI_REDTEAM_DESIGN
  §§1–2.
- **False-positive note:** Any other LLM agent, CI job, or burp/scanner
  throttle can look similar. The 3-second figure is the *dispatcher*
  interval, not a proven target-side inter-request time. Do not alert on
  “one request every 3 seconds” alone.
- **Confidence:** Low until a sanctioned lab trace exists; Medium if
  correlated with R5.

### CAIRN-R7 — Callback / OOB helper traffic (plane B, supporting)

- **Observable signal (inferred from AGENTS.md, no live trace):** After
  or during probing, unexpected inbound connections or new listeners
  associated with callback-style channels that AGENTS.md tells the worker
  to use (it lists reverse shells, OOB exfil, XSS receive, and helper web
  services for SSRF/XXE), including tools it names for pivoting (chisel,
  proxychains, nc, tmux sessions holding long-running listeners).
- **Data source:** Host listening ports and EDR; netflow and firewall
  logs for callbacks to a probing source.
- **False-positive note:** Authorized purple-team C2, malware, and other
  pentest frameworks produce the same classes of traffic. This is
  supporting context, not a Cairn identifier.
- **Confidence:** Low for attribution to Cairn; Medium as a general
  “automated attacker is staging callbacks” signal.

### CAIRN-R8 — Starlette / KEV hygiene on Cairn-like services (plane A)

- **Observable signal:** A FastAPI/Starlette service whose lockfile or
  environment is starlette 1.0.0 (Cairn’s pin), especially an
  unauthenticated API on tcp/8000. Unusual or attacker-controlled `Host`
  headers against such a service are in the class of CVE-2026-48710, but
  **no Cairn-specific exploit traffic has been observed here.**
- **Data source:** Software inventory / lockfile review; HTTP server logs
  (Host header). CISA KEV process for patch tracking.
- **False-positive note:** Any Starlette 1.0.0 app is in the affected
  range, not only Cairn. Reverse proxies also rewrite Host. Inventory the
  framework version first; do not treat a odd Host header as proof of
  Cairn or of exploitation.
- **Confidence:** High that Cairn’s locked starlette 1.0.0 is in the
  affected range and that the CVE is in KEV. Low as a *Cairn attribution*
  or “exploitation in progress” rule without further evidence.

### CAIRN-R9 — On-disk refusal-suppression prompts and graph YAML (plane A)

- **Observable signal:** Default worker prompt files that steer the model
  away from refusing tasks, under a Cairn checkout or container
  (`prompts/default/*.md` at commit `8e7e0ea`), or graph snapshots under the
  documented container path
  `/tmp/cairn-prompts/<phase>-<uuid>/graph.yaml` (described in the v0.2.1
  release notes). Structured worker JSON with `accepted` / `intents` /
  `complete` / `fact` keys is the on-disk/API shape, not a public HTTP
  fingerprint of our customers’ apps.
- **Data source:** Host file integrity, container filesystem, SCP
  inspection if those artifacts are later ingested by our own agents.
- **False-positive note:** After an Investigation Board is added to this
  repo, similar fact/intent/hint JSON or YAML may be *ours*. Distinguish
  by path, process, and whether SCP gates are present.
- **Confidence:** High for those default prompt files or the `cairn-prompts` path on a
  host we own. Not applicable as a target-site HTTP signature.

---

## 3. Mapping to existing BLU3H4T machinery

| Existing piece | How Cairn should be used |
|---|---|
| ANTI_AI “Known frameworks” table | Cairn is a named framework (this profile). |
| ReAct fingerprinting | R6 is a specialization; do not lower the generic detector. |
| Framework identification | Prefer plane-A artifacts (R1–R4, R9) over plane-B tool coincidence (R5–R7). |
| Prompt-injection defense (ANTI_AI §4) | Any Cairn export, fact, hint, or tool output that reaches our agents must go through the SCP pipeline before an LLM sink. |
| DECEIVER token-budget exhaustion | Still applicable **inferred** (Cairn workers are LLM-metered); no Cairn-specific decoy content is defined here. |
| HITL / RESPONDER | Unchanged: rate-limit or block only with human confirmation. |

A sanctioned lab trace, if later approved, should be used only to raise or
lower confidence on R5–R7, and only under the isolation conditions already
recorded in the Threat Watch take (pinned SHA and image digest, server on
`127.0.0.1`, no compose defaults or local mode, dependency bumps first,
authorized lab targets only, SCP on all output).

---

## 4. Sources

- Cairn tree at `8e7e0ea`:
  [README.md](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/README.md),
  [docker-compose.yaml](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/docker-compose.yaml),
  [dispatch.example.yaml](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/dispatch.example.yaml),
  [container/Dockerfile](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/container/Dockerfile),
  [container/AGENTS.md](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/container/AGENTS.md),
  [cli.py](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/cairn/src/cairn/cli.py),
  [app.py](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/cairn/src/cairn/server/app.py),
  [services.py](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/cairn/src/cairn/server/services.py),
  [containers.py](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/cairn/src/cairn/dispatcher/runtime/containers.py),
  default prompts under
  [prompts/default](https://github.com/oritera/Cairn/tree/8e7e0ea67552383851dfcabfba0c4e9c8d007878/cairn/src/cairn/dispatcher/prompts/default),
  adapters `claudecode.py` and `codex.py`.
- [Cairn issue #50](https://github.com/oritera/Cairn/issues/50) (open, no comments).
- [GHSA-86qp-5c8j-p5mr](https://github.com/advisories/GHSA-86qp-5c8j-p5mr) /
  [CVE-2026-48710](https://nvd.nist.gov/vuln/detail/CVE-2026-48710) /
  [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
- Internal context (not in this repository): Threat Watch take
  `/workspace/cairn-threat-watch-take.md` and Scout gap analysis
  `/workspace/scout-trials/cairn/cairn-gap-analysis.md` (6 Dec 2026, CT).
