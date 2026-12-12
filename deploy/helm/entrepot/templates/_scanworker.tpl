{{/*
A scan-worker Deployment: the single worker (scanning.worker, every scanner
type) or a worker pool (scanning.workerPools.<pool>, its types only).
Arguments: root (the chart context), name, component, pool (optional),
types (optional; empty: every type) and w (replicaCount, workers, image,
resources, cache; each optional, so a pool of your own can set only enabled
and types).
*/}}
{{- define "entrepot.scanWorker" -}}
{{- $ := .root }}
{{- $w := .w }}
{{- $image := $w.image | default dict }}
{{- $cache := $w.cache | default dict }}
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .name }}
  labels:
    {{- include "entrepot.labels" $ | nindent 4 }}
    app.kubernetes.io/component: {{ .component }}
    {{- with .pool }}
    entrepot.io/scan-pool: {{ . }}
    {{- end }}
spec:
  replicas: {{ hasKey $w "replicaCount" | ternary $w.replicaCount 1 }}
  selector:
    matchLabels:
      {{- include "entrepot.selectorLabels" $ | nindent 6 }}
      app.kubernetes.io/component: {{ .component }}
      {{- with .pool }}
      entrepot.io/scan-pool: {{ . }}
      {{- end }}
  template:
    metadata:
      annotations:
        checksum/config: {{ include (print $.Template.BasePath "/configmap.yaml") $ | sha256sum }}
      labels:
        {{- include "entrepot.selectorLabels" $ | nindent 8 }}
        app.kubernetes.io/component: {{ .component }}
        {{- with .pool }}
        entrepot.io/scan-pool: {{ . }}
        {{- end }}
    spec:
      serviceAccountName: {{ include "entrepot.serviceAccountName" $ }}
      {{- with $.Values.imagePullSecrets }}
      imagePullSecrets:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      securityContext:
        {{- toYaml $.Values.podSecurityContext | nindent 8 }}
      containers:
        - name: scan-worker
          image: "{{ $image.repository | default (include "entrepot.scanWorkerImage" (dict "root" $ "types" .types)) }}:{{ $image.tag | default $.Chart.AppVersion }}"
          imagePullPolicy: {{ $.Values.image.pullPolicy }}
          args: ["scan-worker", "-config", "/etc/entrepot/config.yaml", "-health-addr", ":8081"]
          securityContext:
            {{- toYaml $.Values.securityContext | nindent 12 }}
          env:
            {{- include "entrepot.env" $ | nindent 12 }}
            - name: ENTREPOT_SCAN_WORKERS
              value: {{ $w.workers | default 2 | quote }}
            {{- with .types }}
            - name: ENTREPOT_SCAN_SCANNERTYPES
              value: {{ join "," . | quote }}
            {{- end }}
            - name: TRIVY_CACHE_DIR
              value: /cache/trivy
            - name: GRYPE_DB_CACHE_DIR
              value: /cache/grype
          ports:
            # /healthz, /readyz and the scan metrics of this worker.
            - name: metrics
              containerPort: 8081
          livenessProbe:
            httpGet: {path: /healthz, port: metrics}
            periodSeconds: 20
          readinessProbe:
            httpGet: {path: /readyz, port: metrics}
            periodSeconds: 10
          {{- with $w.resources }}
          resources:
            {{- toYaml . | nindent 12 }}
          {{- end }}
          volumeMounts:
            {{- include "entrepot.volumeMounts" $ | nindent 12 }}
            - name: scanner-cache
              mountPath: /cache
      volumes:
        {{- include "entrepot.volumes" $ | nindent 8 }}
        - name: scanner-cache
          {{- if $cache.size }}
          ephemeral:
            volumeClaimTemplate:
              spec:
                accessModes: [ReadWriteOnce]
                {{- with $cache.storageClass }}
                storageClassName: {{ . }}
                {{- end }}
                resources:
                  requests:
                    storage: {{ $cache.size }}
          {{- else }}
          emptyDir: {}
          {{- end }}
      {{- with $.Values.nodeSelector }}
      nodeSelector:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      {{- with $.Values.tolerations }}
      tolerations:
        {{- toYaml . | nindent 8 }}
      {{- end }}
{{- end }}
