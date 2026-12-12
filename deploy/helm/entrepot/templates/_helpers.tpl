{{- define "entrepot.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "entrepot.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "entrepot.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{ include "entrepot.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "entrepot.selectorLabels" -}}
app.kubernetes.io/name: {{ include "entrepot.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Selector for the API server pods only. The release's other workloads
(postgresql, scan-worker, trivy) share entrepot.selectorLabels, so anything
that targets the server must also match on its component.
*/}}
{{- define "entrepot.serverSelectorLabels" -}}
{{ include "entrepot.selectorLabels" . }}
app.kubernetes.io/component: server
{{- end }}

{{- define "entrepot.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "entrepot.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "entrepot.secretName" -}}
{{- default (printf "%s-auth" (include "entrepot.fullname" .)) .Values.auth.existingSecret }}
{{- end }}

{{- define "entrepot.dbSecretName" -}}
{{- if .Values.database.existingSecret }}
{{- .Values.database.existingSecret }}
{{- else }}
{{- printf "%s-db" (include "entrepot.fullname" .) }}
{{- end }}
{{- end }}

{{/* Returns "true" when any file blob store uses a ReadWriteOnce volume. */}}
{{- define "entrepot.hasRWO" -}}
{{- $rwo := false }}
{{- range .Values.blobStores }}
{{- if and (eq .type "file") (eq (default "ReadWriteOnce" .volume.accessMode) "ReadWriteOnce") }}
{{- $rwo = true }}
{{- end }}
{{- end }}
{{- $rwo }}
{{- end }}

{{/* Reuse an existing generated secret value across upgrades. */}}
{{- define "entrepot.secretValue" -}}
{{- $existing := lookup "v1" "Secret" .ctx.Release.Namespace .name }}
{{- if and $existing (index $existing.data .key) }}
{{- index $existing.data .key | b64dec }}
{{- else if .value }}
{{- .value }}
{{- else }}
{{- randAlphaNum (int .len) }}
{{- end }}
{{- end }}

{{/* Scanner types (scan.scannerTypes accepts these; internal/config). */}}
{{- define "entrepot.scannerTypes" -}}
trivy,grype,webhook,metadefender,clamav
{{- end }}

{{/*
The default image of a scan worker that takes these types (root, types):
the Grype or Trivy image for that scanner alone, the combined scanner image
for both or for every type, otherwise the server image (for clamav,
metadefender and webhook). Named after image.repository, so a mirror of the
server image implies mirrors of the scanner images.
*/}}
{{- define "entrepot.scanWorkerImage" -}}
{{- $repo := .root.Values.image.repository }}
{{- $t := .types | default list }}
{{- if or (not $t) (and (has "grype" $t) (has "trivy" $t)) }}{{ $repo }}-scanner
{{- else if has "grype" $t }}{{ $repo }}-scanner-grype
{{- else if has "trivy" $t }}{{ $repo }}-scanner-trivy
{{- else }}{{ $repo }}
{{- end }}
{{- end }}

{{/*
The scanner types the enabled worker pools take, comma separated, after
checking the pools: scanning.worker and pools are exclusive, every pool
lists known types, and no type is in two pools.
*/}}
{{- define "entrepot.poolTypes" -}}
{{- $all := include "entrepot.scannerTypes" . | splitList "," }}
{{- $taken := list }}
{{- range $name, $p := .Values.scanning.workerPools }}
{{- if and $p $p.enabled }}
{{- if $.Values.scanning.worker.enabled }}
{{- fail "scanning.worker and scanning.workerPools: enable one or the other (worker pools replace the single scan-worker Deployment)" }}
{{- end }}
{{- if not (regexMatch "^[a-z0-9]([-a-z0-9]{0,30}[a-z0-9])?$" $name) }}
{{- fail (printf "scanning.workerPools.%s: a pool name is lower-case letters, digits and dashes (at most 32)" $name) }}
{{- end }}
{{- if not $p.types }}
{{- fail (printf "scanning.workerPools.%s.types: list the scanner types the pool takes (%s)" $name (join ", " $all)) }}
{{- end }}
{{- range $p.types }}
{{- if not (has . $all) }}
{{- fail (printf "scanning.workerPools.%s.types: unknown scanner type %q (one of %s)" $name . (join ", " $all)) }}
{{- end }}
{{- if has . $taken }}
{{- fail (printf "scanning.workerPools: scanner type %q is in more than one enabled pool" .) }}
{{- end }}
{{- $taken = append $taken . }}
{{- end }}
{{- end }}
{{- end }}
{{- join "," $taken }}
{{- end }}

{{/*
The scanner types the server pods' in-process workers take, comma
separated: with worker pools, the types no pool takes; empty means every
type (no pools) or, with pools, see entrepot.serverScanWorkers.
*/}}
{{- define "entrepot.serverScannerTypes" -}}
{{- $pool := include "entrepot.poolTypes" . | splitList "," | compact }}
{{- $types := list }}
{{- if $pool }}
{{- range (include "entrepot.scannerTypes" . | splitList ",") }}
{{- if not (has . $pool) }}
{{- $types = append $types . }}
{{- end }}
{{- end }}
{{- end }}
{{- join "," $types }}
{{- end }}

{{/* The number of in-process scan workers in the server pods. */}}
{{- define "entrepot.serverScanWorkers" -}}
{{- $workers := int .Values.scanning.workers }}
{{- if .Values.scanning.worker.enabled }}
{{- $workers = 0 }}
{{- else if and (include "entrepot.poolTypes" .) (not (include "entrepot.serverScannerTypes" .)) }}
{{- $workers = 0 }}
{{- end }}
{{- $workers }}
{{- end }}
