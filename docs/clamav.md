# ClamAV

The `clamav` scanner sends the files of each component to
[ClamAV](https://www.clamav.net) through the
[clamav-rest](https://github.com/ajilach/clamav-rest) HTTP service
(image `ajilaag/clamav-rest`), which streams them to clamd. Like
[MetaDefender](metadefender.md) it reads the bytes, so it finds malware and
potentially unwanted files that name-and-version scanners (Trivy, Grype)
can't.

It runs like any other scanner: on upload, when a proxy first caches a file,
on demand and on the rescan schedule. Repositories opt in by selecting it.

## Set up

1. Run clamav-rest. The Helm chart can deploy it next to Entrepot
   (`scanning.clamav.enabled`, see [below](#helm-chart)); or run
   `ajilaag/clamav-rest` yourself with `MAX_FILE_SIZE` raised for your
   largest files and image layers.
2. Create the scanner:

   ```bash
   curl -H "Authorization: Bearer $ADMIN" -X POST $E/api/v1/scanners -d '{
     "name": "clamav", "type": "clamav", "rescanIntervalHours": 24,
     "clamav": {"url": "http://clamav:9000", "maxFileSizeMb": 2000, "maxSignatureAgeHours": 48}
   }'
   curl -H "Authorization: Bearer $ADMIN" -X POST $E/api/v1/scanners/clamav/test
   ```

   The test reads the engine and signature versions (`/version`) and the
   signatures' age, scans a harmless file (it must be clean) and the EICAR
   test file (it must be detected, which proves the signatures are loaded).
3. Select it in the repositories to protect, with quarantine mode:

   ```json
   {"scan": {"scanners": ["clamav"], "mode": "quarantine", "severityThreshold": "high",
             "blockUntilScanned": true, "holdSeconds": 60, "blockOnError": true}}
   ```

   It combines with other scanners: `"scanners": ["trivy", "clamav"]`.

| Setting | Default | |
|---|---|---|
| `url` | required | clamav-rest base URL (`http://…:9000`, or `https://…:9443` with its TLS certificate) |
| `timeoutSeconds` | 600 | time to scan all files of a component |
| `concurrency` | 2 | files of one component scanned at once (max 16) |
| `maxFileSizeMb` | no limit | files larger than this are not sent and the scan fails; set it to the service's `MAX_FILE_SIZE` |
| `maxSignatureAgeHours` | no limit | scans and the test fail while the signatures are older than this ([below](#signature-updates)); 48 is a good value |
| `caCertificate` | none | PEM certificates to trust for an `https` `url` (internal CAs) |

clamav-rest has no authentication: keep it reachable only from Entrepot. The
Helm chart's NetworkPolicy does that; otherwise use a NetworkPolicy or
firewall rules of your own.

## Signature updates

freshclam, in the clamav-rest container, updates the signatures
(`SIGNATURE_CHECKS` times a day). If it stops (no network access, a proxy or
private mirror that changed), clamd keeps scanning with the signatures it
has, and new threats pass. ClamAV publishes signatures at least daily, so
set `maxSignatureAgeHours` (e.g. 48) to catch that:

* While the signatures are older, scans fail without sending anything
  (`clamav: signatures out of date: 27510 (Wed Dec 2 08:21:04 2026) is 3
  days 0 hours old…`). They are retried, and with `blockOnError` the
  components stay blocked until the signatures are updated.
* The scanner test fails too, and otherwise reports the signatures' age.
* `entrepot_scan_signatures_timestamp_seconds{scanner}` records when the
  signatures were published, for an alert ([metrics](scanning.md#metrics)).

The age is read from the date clamd reports, in its time zone. The chart
runs it in UTC; the clamav-rest image defaults to `Europe/Zurich`, so
elsewhere set `TZ=UTC` on it, or the age reads one or two hours low.

## What is sent

Each file is posted on its own to `POST /v2/scan` as `multipart/form-data`
and streamed to clamd (`INSTREAM`), so nothing is buffered on disk on
either side. Entrepot checks that what it sent has the expected sha256.

Every package file of a component is sent, except files derived from the
package (PyPI `.metadata`, Helm `.prov`). Raw files are sent as stored.

### Docker images

A Docker tag is sent as its layer blobs, **each layer scanned and reported
on its own**: the unique layers of the platform images, chosen as for other
image scans (every platform in hosted repositories, up to 8; in proxies the
platforms already cached, or linux/amd64). Config blobs are not sent.

* Layers are sent as stored (gzip-compressed tars); clamd unpacks them and
  scans the files inside, within its archive limits.
* Findings name the layer and the platforms that use it:
  `layer sha256:3f1a2b4c5d6e (linux/amd64, linux/arm64)`.
* An infected layer quarantines the tag: its manifest is refused by tag and
  by digest.
* A layer shared by many images (a base image) is scanned once: verdicts are
  reused for the same content as long as the signature version is the same
  (in each Entrepot process, for up to 24 hours). A signature update scans
  it again on the next scan.

## Verdicts

| clamav-rest | Entrepot |
|---|---|
| `OK` | clean |
| `FOUND` `PUA.*` | `PUA:<signature>`, high |
| `FOUND` `Heuristics.Limits.*`, `Heuristics.Encrypted.*` (only with clamd's `AlertExceedsMax` / `AlertEncrypted`) | `BLOCKED:<signature>`, critical |
| `FOUND` other `Heuristics.*` | `SUSPICIOUS:<signature>`, critical |
| `FOUND` anything else | `MALWARE:<signature>`, critical |
| size limit (`413`), `ERROR`, clamd unreachable, unexpected answers | scan error (retried; blocked with `blockOnError`) |

* Downloads are refused with
  `MALWARE:Win.Test.EICAR_HDB-1 detected by clamav in layer sha256:… (team/app:v1) — downloads are blocked until an administrator waives this exact finding or releases the component`.
* The finding's installed version is the start of the file's sha256.
* Waivers for `*` never cover these findings; a waiver for the exact ID does.
* `/scans` lists each file scanned, its result (`OK` or the signature), and
  whether a cached verdict was used.

## Size limits

clamd refuses streams larger than `StreamMaxLength`, which clamav-rest sets
from `MAX_FILE_SIZE` (default 25M, too small for image layers). ClamAV can't
scan files over 2 GB, so `MAX_FILE_SIZE` can be at most `2000M`.

* A file over the limit fails its scan, with an error that names the file.
  With `blockOnError` the component stays blocked. Set `maxFileSizeMb` to
  the service's limit so such files fail without being sent.
* Inside an archive or layer, `MAX_SCAN_SIZE` bounds the data scanned,
  `MAX_FILES` the number of files and `MAX_RECURSION` the nesting, and
  clamd's `MaxScanTime` (2 minutes by default) the time spent on one file.
  Beyond them clamd stops scanning that file and reports it **clean**,
  unless `AlertExceedsMax` is on: then it is a
  `BLOCKED:Heuristics.Limits.Exceeded.<limit>` finding, which blocks the
  component like any finding (`clamav refused many.tar.gz:
  Heuristics.Limits.Exceeded.MaxFiles — downloads are blocked…`) and which
  a waiver for that exact finding releases.
* The Helm chart turns `AlertExceedsMax` on, raises the limits, and sets
  `MaxScanTime` to 5 minutes. Running clamav-rest yourself, add
  `AlertExceedsMax yes` to its `clamd.conf` (see [Helm chart](#helm-chart)
  for how the chart does it).

## Helm chart

```yaml
scanning:
  clamav:
    enabled: true
    maxFileSize: 2000M     # MAX_FILE_SIZE (StreamMaxLength, MaxFileSize)
    maxScanSize: 4000M     # MAX_SCAN_SIZE
    maxFiles: 50000        # MAX_FILES
    maxScanTime: 300000    # clamd MaxScanTime, in milliseconds (0: no limit)
    alertExceedsMax: true  # files over a limit are BLOCKED findings, not clean
    clamdConfig: []        # more clamd.conf lines, e.g. ["AlertEncrypted yes"]
    signatureChecks: 12    # freshclam checks per day
    persistence: {enabled: true, size: 2Gi}
    networkPolicy:
      enabled: true        # only Entrepot's pods may connect
      extraFrom: []        # more NetworkPolicyPeer entries allowed to connect
```

This runs `ajilaag/clamav-rest` as a StatefulSet with a Service on port 9000
(see the install notes for the scanner's URL).

* **clamd options.** clamav-rest builds `clamd.conf` from
  `/etc/clamav/clamd.conf` when it starts, and has no variables for
  `AlertExceedsMax` or `MaxScanTime`. An init container copies the image's
  `/etc/clamav` to a volume mounted over it and appends the chart's options
  (`maxScanTime`, `alertExceedsMax`, `clamdConfig`), so the image's own
  defaults are kept across image updates.
* **Network policy.** A NetworkPolicy lets only this release's server,
  scan-worker and worker pool pods (and `networkPolicy.extraFrom`) connect, since
  clamav-rest has no authentication. It needs a network plugin that enforces
  NetworkPolicy; others ignore it.
* **Pod security.** The pod runs as the image's `clamav` user (uid 101, gid
  102 since clamav-rest 0.7.1; uid 100, gid 101 before), without privilege
  escalation or capabilities, with the `RuntimeDefault` seccomp profile.
  Chart 1.5.0 omitted the numeric user, so Kubernetes refused to start the
  container (`runAsNonRoot` can't be verified for a named user). When the
  ids change, Kubernetes regroups the existing signature volume to the new
  `fsGroup` on the next start (`fsGroupChangePolicy: OnRootMismatch`). If
  you set your own `scanning.clamav.podSecurityContext` or `image`, keep the
  ids matching the image (`docker run --rm --entrypoint id <image>`).
* **Time zone.** `TZ` is `UTC` unless `env` sets it, so signature dates (and
  `maxSignatureAgeHours`) are exact.
* **Signatures.** Signatures are kept on a volume; an empty volume is seeded
  from the image, so an air-gapped cluster starts with the image's
  signatures (freshclam then can't update them; mount a `freshclam.conf`
  with a `PrivateMirror`, see clamav-rest's documentation, and set
  `maxSignatureAgeHours` to notice when updates stop).
* **Resources.** clamd needs about 1.5 GB of memory for the signatures, plus
  scratch space (`tmpSize`) to unpack large layers.

## Throughput

* ClamAV jobs mostly wait on clamd. With holds, run more workers than the
  default 2 (`scan.workers: 8`), and scale clamav-rest (`replicaCount`)
  rather than raising `concurrency` far, as each clamd scans with a bounded
  number of threads.
* Keep `timeoutSeconds` below the clients' patience (see the client timeout
  table in [scanning](scanning.md)), and above the chart's `maxScanTime`,
  which bounds one file: an image with several large layers needs more.
* `entrepot_scan_duration_seconds{type="clamav"}` and
  `entrepot_scan_files_total{source="cached"}` show how long scans take and
  how often shared layers are reused ([metrics](scanning.md#metrics)).
