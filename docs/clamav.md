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
     "clamav": {"url": "http://clamav:9000", "maxFileSizeMb": 2000}
   }'
   curl -H "Authorization: Bearer $ADMIN" -X POST $E/api/v1/scanners/clamav/test
   ```

   The test reads the engine and signature versions (`/version`), scans a
   harmless file (it must be clean) and the EICAR test file (it must be
   detected, which proves the signatures are loaded).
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
| `caCertificate` | none | PEM certificates to trust for an `https` `url` (internal CAs) |

clamav-rest has no authentication: keep it reachable only from Entrepot (a
NetworkPolicy, or a cluster-internal Service).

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
  `MALWARE:Win.Test.EICAR_HDB-1 detected by clamav in layer sha256:… (team/app:v1) — downloads are blocked; only a waiver for this exact finding releases it`.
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
* Inside an archive or layer, `MAX_SCAN_SIZE` bounds the data scanned and
  `MAX_FILES` the number of files. Beyond them clamd stops scanning that
  file and reports it clean, unless `AlertExceedsMax` is on (then it's a
  `BLOCKED:Heuristics.Limits.Exceeded…` finding). The chart raises both.

## Helm chart

```yaml
scanning:
  clamav:
    enabled: true
    maxFileSize: 2000M     # MAX_FILE_SIZE (StreamMaxLength, MaxFileSize)
    maxScanSize: 4000M     # MAX_SCAN_SIZE
    maxFiles: 50000        # MAX_FILES
    signatureChecks: 12    # freshclam checks per day
    persistence: {enabled: true, size: 2Gi}
```

This runs `ajilaag/clamav-rest` as a StatefulSet with a Service on port 9000
(see the install notes for the scanner's URL). Signatures are kept on a
volume; an empty volume is seeded from the image, so an air-gapped cluster
starts with the image's signatures (freshclam then can't update them; mount a
`freshclam.conf` with a `PrivateMirror`, see clamav-rest's documentation).
clamd needs about 1.5 GB of memory for the signatures, plus scratch space
(`tmpSize`) to unpack large layers.

## Throughput

* ClamAV jobs mostly wait on clamd. With holds, run more workers than the
  default 2 (`scan.workers: 8`), and scale clamav-rest (`replicaCount`)
  rather than raising `concurrency` far, as each clamd scans with a bounded
  number of threads.
* Keep `timeoutSeconds` below the clients' patience (see the client timeout
  table in [scanning](scanning.md)).
