# Vulnerability scanning

Entrepot can scan components when they are uploaded, when a proxy first
caches them, on demand, and on a schedule. Each repository decides what to do
with the results: just record them (**warn**) or block downloads
(**quarantine**). Builds published from GitLab CI get the results back as a
commit status and an MR note.

```
 upload / proxy fetch ──► scan_jobs (Postgres queue) ──► worker ──► trivy | grype | webhook | metadefender | clamav
                                                             │
                     download ◄── quarantine gate ◄── verdict ◄── findings − waivers
                                                             └──► GitLab commit status + MR note
```

## Scanners

Scanners are configured in the UI (*Administration → Scanners*) or with the
API. A scanner is one of five types:

| Type | How it runs | Best for |
|---|---|---|
| `trivy` | runs the `trivy` CLI. With `serverUrl` set it uses client/server mode, so a central Trivy server keeps the vulnerability DB | most deployments |
| `grype` | runs the `grype` CLI | a second opinion, or when you already use Anchore |
| `webhook` | POSTs a signed job to your service, which calls back with results | in-house or commercial scanners (Snyk, Xray, Dependency-Track, …) |
| `metadefender` | uploads each file of a component to OPSWAT MetaDefender Core for multi-engine malware analysis | malware, archive and file-policy checks; see [MetaDefender Core](metadefender.md) |
| `clamav` | sends each file of a component, and each Docker layer on its own, to ClamAV through clamav-rest | malware and potentially unwanted files; see [ClamAV](clamav.md) |

```bash
curl -H "Authorization: Bearer $ADMIN" -X POST $E/api/v1/scanners -d '{
  "name": "trivy", "type": "trivy", "rescanIntervalHours": 24,
  "trivy": {"serverUrl": "http://entrepot-trivy:4954"}
}'
curl -H "Authorization: Bearer $ADMIN" -X POST $E/api/v1/scanners/trivy/test
```

Secret settings, the Trivy `serverToken`, the webhook `secret` and the
MetaDefender `apiKey`, are
encrypted at rest and never returned by the API. You can't delete a scanner
while a repository still uses it (`409`).

### Where scans run

Scan jobs run in **scan workers**: goroutines in the server process, or in
separate `entrepot scan-worker` processes that run only the scan pipeline.

* **In-process.** The default is `scan.workers: 2`. The default server image is
  distroless and has no scanner CLIs, so in-process workers only suit the
  `webhook`, `metadefender` and `clamav` types, which call a service, or
  `trivy` with the CLI added to the image.
* **Worker pools (recommended).** A pool is a set of `scan-worker` processes
  that take only some scanner types (`scan.scannerTypes`, empty for every
  type). Each scanner CLI has its own image, with only that tool:

  | Image | Has | Takes by default |
  |---|---|---|
  | `ghcr.io/entrepotproj/entrepot-scanner-grype` | `grype` | `grype` jobs |
  | `ghcr.io/entrepotproj/entrepot-scanner-trivy` | `trivy` | `trivy` jobs |
  | `ghcr.io/entrepotproj/entrepot-scanner` | both | every type |
  | `ghcr.io/entrepotproj/entrepot` (`scan-worker` command) | neither | every type: set `ENTREPOT_SCAN_SCANNERTYPES=clamav,metadefender,webhook` |

  So Grype and Trivy are scaled, given resources, upgraded and rolled back
  separately. In the Helm chart, enable `scanning.workerPools.grype`,
  `.trivy` and `.files` (the HTTP types); the server pods then take only the
  types no pool takes, and none when every type has a pool. See
  `deploy/helm/entrepot/examples/scanning-pools.yaml`.
* **One worker for every type.** `scanning.worker.enabled: true` deploys the
  combined `entrepot-scanner` image, as before 1.9.0. Enable it or the
  pools, not both.

A shared Trivy server (`scanning.trivyServer.enabled: true`) keeps Trivy's
vulnerability database in one place, for any of these.

Jobs live in a Postgres table. Workers claim them with
`FOR UPDATE SKIP LOCKED`, only for the scanner types they take, and hold a
lease, which they extend with a heartbeat. Expired leases are reclaimed, and
failures are retried with exponential backoff (up to three attempts by
default). Any number of workers can run on any number of replicas. A job
whose type no running worker takes stays queued: the Scanners page shows
**No worker** for that scanner, the server logs a warning (at most hourly)
once its jobs have waited 5 minutes, and `entrepot_scan_jobs_oldest_queued_seconds`
grows (see [Metrics](#metrics)).

**Scan workers table.** Every process with workers registers itself, and
*Administration → Scanners* (or `GET /api/v1/scan-workers`, admins only)
lists the live ones: host, concurrent scans, the scanner types it takes, the
Grype and Trivy versions (and vulnerability database) it runs, its Entrepot
version and when it was last seen. The versions are read at startup, every
15 minutes and when a scanner is saved. The **Workers** column shows, per
scanner, how many workers take its jobs and the versions they run.

**Test** (`POST /api/v1/scanners/{name}/test`) runs Grype or Trivy where its
scans run: in the server process when it takes the type, otherwise on every
live worker that does, waiting up to 20 seconds for their answers, e.g.
`grype 0.124.0 on 2 scan workers`. During a rollout each version is listed, and
workers that fail are named with their error. With no worker for the type,
the test fails: `No running scan worker takes grype jobs: its scans stay
queued.` Webhook, MetaDefender and ClamAV tests call the service from the
server.

### Upgrading one scanner

Each release publishes the scanner images with the Grype and Trivy versions
it was tested with, and Renovate proposes each scanner's update separately.
To run another version of one scanner without changing the rest:

* **Pin or roll back one pool** to an earlier Entrepot release's image:

  ```yaml
  scanning:
    workerPools:
      trivy:
        image: {repository: ghcr.io/entrepotproj/entrepot-scanner-trivy, tag: "1.9.0"}
  ```

  Use an image from 1.9.0 or later: earlier scan workers don't filter by
  type and would take every job. The Scan workers table shows each
  worker's Entrepot version.
* **Build your own** with another scanner version (checksums are verified
  against the scanner's release):

  ```bash
  docker build --target scanner-grype --build-arg GRYPE_VERSION=0.123.0 -t my/entrepot-scanner-grype .
  ```

  and set the pool's `image.repository` and `image.tag`. Check the result
  with the scanner's **Test** button, which reports the versions the pool
  runs.

## What gets scanned

| Format | Target |
|---|---|
| npm, PyPI | a one-component CycloneDX SBOM with the package's purl (`pkg:npm/lodash@4.17.20`) |
| Apt, Yum | a deb or rpm purl plus an operating-system component from the repository's `scan.distro`, e.g. `debian-12`, `ubuntu-24.04`, `rocky-9` |
| Docker | the image is exported from the blob store as an OCI layout, one per platform (up to 8), and the findings are merged. A proxy scans the platforms it has cached, or linux/amd64 |
| Helm, raw | reported as `unsupported` by Trivy, Grype and webhooks |

In raw repositories with scanning enabled, every file is a component named
after its path (with no version), so it is scanned and gated like a package:
on upload, when a proxy first caches it, and when it is replaced. Files
stored before scanning was switched on get their components in the
background when it is switched on (and at startup), or at the latest when
they are downloaded; like other components stored before scanning, they are
scanned on demand, by a rescan, or at download with `blockUntilScanned`.

Scanners that read content (`metadefender`, `clamav`) are sent the component's files
instead: every format's package files, Helm charts included, except files
derived from the package (PyPI `.metadata`, Helm `.prov`). Docker images are
sent layer by layer, for the same platforms as image scans; see
[MetaDefender Core](metadefender.md#docker-images) and [ClamAV](clamav.md#docker-images).

## Repository policy

```json
"scan": {
  "scanners": ["trivy"],
  "mode": "quarantine",
  "severityThreshold": "high",
  "onUpload": true,
  "onProxyFetch": true,
  "blockUntilScanned": false,
  "holdSeconds": 0,
  "blockOnError": false,
  "backgroundScanners": [],
  "distro": "debian-12"
}
```

* **Component state** is one of:
  * `unscanned`;
  * `pending` (queued, never scanned yet);
  * `clean` (no unwaived findings);
  * `vulnerable` (unwaived findings);
  * `error`;
  * `unsupported`.

  The state comes from the latest result of each scanner, minus active waivers.
* **Warn mode** records results and never blocks.
* **Quarantine mode** blocks downloads of components that have an unwaived
  finding at or above `severityThreshold`. Blocked downloads get `403` with a
  reason, for example `CVE-2021-23337 (high) in lodash@4.17.20 — waive or fix
  to download`, and the header `X-Entrepot-Quarantined: true`.
  * Metadata (packuments, indexes) is not blocked, so clients see a clear
    error on the file itself.
  * Docker tag manifests and digest manifests are blocked; layers never are.
* **Block until scanned** (quarantine mode only) also blocks components that
  have not been scanned yet. The download attempt queues the scan.
* **Hold until verdict** (`holdSeconds`, with `blockUntilScanned`): instead
  of refusing a download of content that is still being scanned, keep the
  request open for up to `holdSeconds` (1–600) and answer as soon as the
  verdict is in: the file, or `403` if it is quarantined. The component's
  queued scans move to the front of the queue. If the hold runs out the
  client gets `503` with `Retry-After: 10` and `X-Entrepot-Scan-Pending:
  true`. `0` (the default) keeps the immediate `403`.
  * Sidecar files (PyPI `.metadata`, Helm `.prov`) are never held: pip reads
    them while resolving, often for many versions. A quarantine still
    blocks them.
  * Held downloads are woken through Postgres notifications, so a verdict
    from a separate scan-worker deployment or another replica releases them
    at once; otherwise they poll (every second at most).
  * At most `scan.maxHolds` downloads are held per process; more get `503`
    at once. Draining pods answer held downloads with `503`.
  * Prometheus: `entrepot_scan_hold_duration_seconds{outcome}` (served,
    blocked, timeout, cancelled, refused) and `entrepot_scan_holds_active`
    (see [Metrics](#metrics)).
  * Choose the hold per format: clients and load balancers time out on a
    response that sends nothing.

    | Client or proxy | Gives up after | On `503` | Suggested `holdSeconds` |
    |---|---|---|---|
    | pip | 15s without data (`--timeout`) | retries 5 times | 10 |
    | apt | about 30s | per `Acquire::Retries` | 20 |
    | dnf / yum | 30s (low-speed timeout) | retries | 20 |
    | npm | 300s (`fetch-timeout`) | retries twice | 60 |
    | Docker, containerd | rarely | doesn't retry manifests | 300 |
    | AWS ALB | 60s idle timeout by default | — | stay below it |
    | nginx ingress (this chart) | 900s (`proxy-read-timeout`) | — | stay below it |

    `server.readTimeout` must be `0` (the default) or longer than the hold.
    Run enough scan workers (`scan.workers`) that scans of new content start
    promptly.
* **Block on scan errors** (`blockOnError`, quarantine mode only) fails
  closed: a component whose latest scan by a configured scanner failed is
  blocked with `… could not be scanned; downloads are blocked until a scan
  succeeds`. Failed scans are queued again every `scan.errorRetryInterval`
  (default 15 minutes), and a download attempt retries them once the failure
  is more than a minute old (with `holdSeconds`, the download waits for that
  retry). Use it with `blockUntilScanned`.
* **Strict verdicts.** Repositories with `blockOnError`, with a
  `metadefender` or `clamav` scanner selected, or with a background scanner,
  decide a component's state only once every configured scanner (except
  background scanners) has scanned its current content (so a fast Trivy
  result never releases a file MetaDefender hasn't analysed yet).
  * Until then the component is `pending`. Other repositories keep the
    original rule: the first completed scan decides, and later results update
    the state.
  * A new or changed file in a component (another wheel of a version, a
    re-upload, a Docker tag that moved) makes it `pending` again and queues a
    scan. A scan that was already running when the file arrived is repeated.
  * Sidecar files (PyPI `.metadata`, Helm `.prov`) are derived from the
    package and don't count as new content.
  * A Docker proxy scans the platforms of an index it has cached (or
    linux/amd64). Pulling a platform manifest that the last scan left out
    counts as new content: the image is scanned again with that platform, and
    the pull waits for it like any pending download.
* **Background scanners** (`backgroundScanners`, a subset of `scanners`)
  run without holding downloads. Use it for a slow scanner, such as
  MetaDefender on large Docker images, when you accept the risk of serving
  content the faster scanners passed while it is still being analysed:

  ```json
  "scan": {"scanners": ["clamav", "trivy", "metadefender"], "backgroundScanners": ["metadefender"],
           "mode": "quarantine", "blockUntilScanned": true, "holdSeconds": 60, "blockOnError": true}
  ```

  * `blockUntilScanned` and `holdSeconds` wait only for the other (blocking)
    scanners. Once they have scanned the current content, the state is
    decided from their results (and any background result already in), and
    the download is served while the background scanner is still working.
  * `blockOnError` ignores a background scanner's errors.
  * A background scanner's findings still count when they arrive: at or
    above the threshold they quarantine the component, so later downloads
    are blocked. Copies already downloaded are not recalled; the component
    page shows which background scanners are still running.
  * With only background scanners, nothing is held: content is scanned and
    quarantined if a finding turns up.
  * A repository with a background scanner has strict verdicts (below), so
    a background scanner that finishes first never releases content the
    blocking scanners haven't scanned yet.
* Switching a repository from warn to quarantine takes effect immediately,
  without rescanning.
* **Only the repository's scanners count.** When you change a repository's
  `scanners`, the components it already holds follow:
  * Results from a scanner the repository no longer uses, or from a scanner
    named in a manual scan, are still shown on the component page, marked
    *not counted* (`counted: false` in the API). Their findings don't count
    toward the verdict, so a quarantine they caused is lifted once the
    repository's own scanners pass the component.
  * A scanner added to the repository scans, in the background, every
    stored component that the other scanners have scanned. Until it
    reports, a component keeps its earlier verdict, except one that was
    quarantined, vulnerable or failed: that one waits for the new scanner,
    like any pending component.
  * Components no scanner has scanned yet keep the usual rules: they are
    scanned on demand, by a rescan, or at download.
  * A periodic pass makes up anything missed, such as a scanner that was
    disabled while components were uploaded.

## Waivers

A waiver accepts a vulnerability.

* `vulnId` is an exact ID, or `*`. `*` never covers threats reported by file
  scanners (IDs starting `MALWARE:`, `SUSPICIOUS:`, `PUA:` or `BLOCKED:`);
  those need a waiver for the exact ID.
* `repositoryPattern` and `componentPattern` are globs. The component
  pattern is matched against `name`, `name@version` or `name:version`.
* `expiresAt` is optional. When a waiver expires, the components it covered
  are re-evaluated.
* A waiver of `*` for everything at once is rejected.

Creating, changing or deleting a waiver re-evaluates the affected components
straight away.

```bash
curl -H "Authorization: Bearer $ADMIN" -X POST $E/api/v1/waivers -d '{
  "vulnId": "CVE-2021-23337", "repositoryPattern": "npm-*", "componentPattern": "lodash@4.17.*",
  "reason": "template() not used with untrusted input", "expiresAt": "2027-01-31T00:00:00Z"
}'
```

## Releasing a component

An administrator can release one component (a package version, a Docker
tag or a raw file) so that scanning doesn't block its downloads, whatever
its scan state: quarantined, failed (`blockOnError`), or not scanned yet
(`blockUntilScanned`). Use it for an exception that a waiver doesn't fit: a
scanner outage, an urgent hotfix that can't wait for a slow scan, or a
false positive you don't want to waive everywhere.

* A reason is required; an expiry is optional. Releasing again replaces the
  release.
* A release covers the content it was made for. If the content changes (a
  raw file is replaced, a tag is pushed again, a file is added to a version,
  or a Docker platform that wasn't scanned is pulled), it no longer applies
  and the component is gated as usual. So is an expired release.
* Scans still run and findings are still recorded: the component keeps its
  state (for example quarantined), and its page shows the release. GitLab
  commit statuses and notes still report the scan result.
* It takes effect at once. Downloads held for the component (`holdSeconds`)
  are answered straight away.
* A Docker manifest pulled by digest is allowed only when every tag
  pointing at it is released (or not blocked).
* Releases and revocations are audited (`component.release`,
  `component.release.revoke`).

In the UI, an administrator uses **Release…** in the component's scan panel;
**Admin → Waivers** lists every release, including those that no longer
apply, until they are revoked.

```bash
curl -H "Authorization: Bearer $ADMIN" -X PUT $E/api/v1/components/$ID/release -d '{
  "reason": "False positive confirmed by the vendor (SEC-123)", "expiresAt": "2027-01-31T00:00:00Z"
}'
curl -H "Authorization: Bearer $ADMIN" -X DELETE $E/api/v1/components/$ID/release   # revoke
curl -H "Authorization: Bearer $ADMIN" $E/api/v1/component-releases                  # list
```

## On-demand scans and results

```bash
curl -H "Authorization: Bearer $TOKEN" -X POST $E/api/v1/components/$ID/scan        # needs write
curl -H "Authorization: Bearer $TOKEN" $E/api/v1/components/$ID/scans                # findings, jobs, verdict
curl -H "Authorization: Bearer $ADMIN" "$E/api/v1/scan-jobs?status=failed"           # queue
```

Scanners with `rescanIntervalHours` periodically rescan components that
repositories still use, so new CVEs are picked up for old artifacts.

## Finding vulnerable and quarantined components

The dashboard's **Vulnerable** and **Quarantined** tiles link to the search
page filtered by that state, where a **Findings** column lists each
component's findings with links to the advisories. The search page also has a
security-state filter.

The same filters are on the search API:

```bash
curl -H "Authorization: Bearer $TOKEN" "$E/api/v1/search?scanState=vulnerable&withFindings=true"
curl -H "Authorization: Bearer $TOKEN" "$E/api/v1/search?quarantined=true&repository=npm-libs"
```

* `scanState` returns only components in that [state](#repository-policy).
  An unknown state is rejected with `400`.
* `quarantined` returns only quarantined (`true`) or only other (`false`)
  components.
* `withFindings=true` adds two fields to each component:
  * `findingCounts`: the number of findings by severity;
  * `findings`: the five most severe findings. `findingCounts` counts all of
    them.

  Both leave out findings covered by an active waiver, and count a
  vulnerability reported by several scanners once, as the component's state
  does.

They combine with the other search parameters (`q`, `format`, `repository`,
`version`, `limit`, `offset`), and search only returns components in
repositories the caller can read.

## Webhook protocol

Entrepot sends:

```http
POST <webhook url>
X-Entrepot-Signature: sha256=<hex HMAC-SHA256(secret, body)>
X-Entrepot-Event: scan

{"type":"scan","jobId":"…","scanner":"xray","repository":"npm-proxy","target":"package",
 "component":{"id":"…","name":"lodash","version":"4.17.20","format":"npm","purl":"pkg:npm/lodash@4.17.20"},
 "artifactUrl":"https://entrepot/api/v1/scan-jobs/<id>/artifact?token=esj_…",
 "callbackUrl":"https://entrepot/api/v1/scan-jobs/<id>/result",
 "token":"esj_…","expiresAt":"…"}
```

How the scanner responds:

1. Reply to the POST with any `2xx`.
2. Optionally download `artifactUrl`. Docker images come as an OCI layout tar.
3. POST the results to `callbackUrl`, sending the token in
   `Authorization: Bearer <token>` or `?token=`. The body is one of:
   * `{"format":"entrepot","findings":[{"vulnId","severity","package","installedVersion","fixedVersion","title","url"}]}`;
   * `{"format":"sarif","document":{…SARIF 2.1…}}`;
   * `{"format":"cyclonedx","document":{…with vulnerabilities[]…}}`;
   * `{"error":"…"}` (the job is retried);
   * `{"unsupported":true}`.

The token is single-use and expires after `timeoutSeconds` (default 900s);
the job is then retried. By default the scanner test sends a signed
`{"type":"ping"}`.

To show the scanner's version on the Test button, add a `test` block to the
webhook settings. The test then calls that endpoint, checks the status and reads
the version from the JSON reply:

```json
"webhook": {
  "url": "https://scanner.example.com/entrepot",
  "test": {"url": "https://scanner.example.com/status", "versionPath": "$.version"}
}
```

* `url`: the endpoint to call (default: the webhook `url`);
* `method`: `GET` (default) or `POST` (sends the signed ping);
* `expectedStatus`: the status that means success (default: any `2xx`);
* `versionPath`: the version in the reply, as `$.key.sub` or `$.items[0].v`.
  Without it the test only checks the status. The version comes from a remote
  reply, so it is limited to 64 characters (longer values are cut and end with
  `…`) and a value containing control characters fails the test.

Failures name the endpoint without its query string or credentials.
`server.baseURL` must be set for webhook scanners.

## GitLab feedback

Entrepot posts results back to GitLab when an artifact was published by a
GitLab CI job (authenticated with its `id_token`) and that GitLab instance
has an API token configured:

```yaml
auth:
  gitlab:
    - name: gitlab
      issuerURL: https://gitlab.example.com
      api:
        tokenEnv: ENTREPOT_GITLAB_TOKEN   # a token with the "api" scope (or token / tokenFile)
```

* **Commit status** `entrepot/scan/<repository>` on the pipeline's commit:
  * `running` while scans are outstanding;
  * then `failed` when the component is quarantined or has unwaived findings
    at or above the threshold;
  * otherwise `success`.

  It links to the component page in the UI.
* **MR note** on each open merge request for that commit. There is one note
  per repository and component, updated in place on rescans, with a findings
  table.

Feedback is best effort. Errors are logged and never fail a scan.

## Metrics

Each process exports these on `/metrics`: the server on its HTTP port, and
`entrepot scan-worker` on its health address (`-health-addr`, port 8081 in
the Helm chart, which creates a PodMonitor for the workers with
`metrics.serviceMonitor.enabled`). Scan counters come from the process that
ran the scan:

| Metric | Labels | |
|---|---|---|
| `entrepot_scan_jobs_total` | `scanner`, `type`, `result` | scans run, by result: `clean`, `findings`, `unsupported`, `error` (each failed attempt). Webhook scanners are not counted: their results arrive by callback |
| `entrepot_scan_duration_seconds` | `scanner`, `type` | time to scan one component, all its files or layers (histogram, scans that finished or failed) |
| `entrepot_scan_files_total` | `scanner`, `source` | files and Docker layers checked by MetaDefender and ClamAV: `scanned` (sent) or `cached` (an earlier verdict for the same content reused) |
| `entrepot_scan_signatures_timestamp_seconds` | `scanner` | when the signatures used for the scanner's last scan or test were published, as a Unix time (ClamAV) |
| `entrepot_scan_hold_duration_seconds` | `outcome` | how long downloads were held for a verdict: `served`, `blocked`, `timeout`, `cancelled`, `refused` |
| `entrepot_scan_holds_active` | | downloads held now |
| `entrepot_scan_jobs_queued` | `scanner` | jobs ready to run and not claimed (server processes; every replica reports the same value) |
| `entrepot_scan_jobs_oldest_queued_seconds` | `scanner` | how long the oldest of those has waited (server processes) |

For example, as Prometheus alerts:

```yaml
- alert: EntrepotScansFailing
  expr: sum by (scanner) (rate(entrepot_scan_jobs_total{result="error"}[15m])) > 0
  for: 30m
- alert: EntrepotClamAVSignaturesOld
  expr: time() - max by (scanner) (entrepot_scan_signatures_timestamp_seconds) > 48 * 3600
# No worker takes the scanner's jobs, or its workers can't keep up.
- alert: EntrepotScansWaiting
  expr: max by (scanner) (entrepot_scan_jobs_oldest_queued_seconds) > 600
  for: 5m
```

Use `max` (not `sum`) for the queue gauges, since every server replica
reports them.

The signatures timestamp is set when a scan or the scanner test runs, so it
can't show signatures that were updated since. Combine it with the
scanner's `maxSignatureAgeHours`, which checks on every scan.

## Limitations

* The vulnerability databases must be reachable from the scanners: through
  the Trivy server, or `mirror.gcr.io` / ghcr for Trivy and `grype.anchore.io`
  for Grype. For air-gapped setups, mirror the DBs and pass `extraArgs`
  (e.g. `--db-repository`).
* Group repositories apply each member's policy, not the group's.
* Download-gate decisions are cached per process for up to 30 seconds after a
  waiver change.
