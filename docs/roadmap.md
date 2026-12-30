# Roadmap

Entrepot is being built in phases. Phases 1 to 3 have shipped; see the
[release notes](https://github.com/entrepotproj/entrepot/releases) for each version.

## Phase 1 — core (done)

* Single Go binary: format endpoints, management API, embedded React UI,
  background maintenance.
* Postgres metadata. Content-addressed blob stores: `file` (PVC/EBS/EFS) and `s3`.
  Each repository picks its own store.
* Formats: **raw**, **PyPI**, **npm**, **Docker/OCI**, each hosted + proxy + group.
* Authentication: Keycloak/OIDC login and bearer tokens, **GitLab CI/CD
  id_tokens** with trust policies, API tokens, service accounts, bootstrap
  token. RBAC with roles and bindings. Audit log.
* OpenAPI 3 spec with Swagger UI (`/api/docs`) and a generated Go client (`pkg/client`).
* Helm chart (EBS / EFS / S3 examples, IRSA), Dockerfile, docker compose dev
  stack with Keycloak and MinIO, CI with a kind smoke test.

## Phase 2: more formats and the scanning pipeline (done)

* **Apt**: hosted, with generated `Packages`/`Release` and a signed
  `InRelease`/`Release.gpg`; proxy.
* **Yum/RPM**: hosted, with createrepo-compatible repodata and a signed
  `repomd.xml`; proxy.
* **Helm**: HTTP repositories (hosted with the ChartMuseum API, proxy, group).
* **Signing keys** per repository, managed by Entrepot, with rotation and
  import.
* **Scanning pipeline**: Trivy, Grype and webhook scanners; a Postgres job
  queue; warn or quarantine policies with waivers; scheduled rescans; a
  separate scan-worker image and Deployment; GitLab commit statuses and MR
  notes.
* **Cleanup policies** (age, downloads, regex, prerelease, keep-latest,
  untagged Docker manifests) with preview and a scheduled run.
* **Routing rules** for proxies, and **prefer-hosted** groups against
  dependency confusion.
* **Secrets at rest**: AES-GCM encryption of proxy passwords, S3 keys,
  scanner secrets and signing keys, with key rotation.

### Follow-ups

* Apt/Yum group repositories (these need re-signing of merged metadata).
* Signing individual RPM packages, not just repository metadata.
* Kubernetes Job scanner driver (one Job per scan).
* Filtering npm/PyPI search results by prefer-hosted.

## Phase 3: infrastructure as code (done)

* [`terraform-provider-entrepot`](https://github.com/entrepotproj/terraform-provider-entrepot),
  built on terraform-plugin-framework and the generated `pkg/client`, for
  Terraform and OpenTofu: resources for blob stores, repositories, roles and
  bindings, GitLab trust policies, service accounts and tokens, signing keys,
  scanners, waivers, cleanup policies and routing rules; data sources and
  import support; acceptance tests against a server started in CI; signed
  releases built by goreleaser.
* A [Crossplane provider](https://github.com/entrepotproj/Crossplane-provider),
  generated with Upjet from the Terraform provider, so repositories and
  access can be managed as Kubernetes resources.

The management API is designed for them: every object has a stable name or
ID, PUT replaces mutable fields, write-only secrets are never returned, and
the immutable fields (format, kind, blob store) map to `RequiresReplace`.

## Since then: malware scanning and safer verdicts

* **Malware scanning** of every file and Docker layer, with
  [MetaDefender Core](metadefender.md) (including per-repository rules) or
  [ClamAV](clamav.md) (with signature-age and clamd-limit checks, and a
  NetworkPolicy in the chart).
* **Fail-closed verdicts**: `blockOnError`, strict verdicts that wait for
  every scanner, and downloads held until the verdict arrives.
* **Background scanners** for slow scanners that shouldn't hold downloads.
* **Component releases**: administrators can release a quarantined
  component's current content, audited and with an expiry.
* **Scanner worker pools**: a scan-worker Deployment and image per scanner,
  so each can be upgraded or scaled on its own.
* **Docker hostnames**: a Docker repository can be served on its own
  hostname, for registry mirrors.
* Changing a repository's scanners applies to the components it already
  holds.

## Next

* The Phase 2 follow-ups above.
* Tell us what you'd like next in a
  [feature request](https://github.com/entrepotproj/entrepot/issues/new/choose).
