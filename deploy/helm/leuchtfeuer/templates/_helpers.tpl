{{/*
Chart name, truncated to 63 characters.
*/}}
{{- define "leuchtfeuer.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Fully qualified app name.
*/}}
{{- define "leuchtfeuer.fullname" -}}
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

{{- define "leuchtfeuer.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "leuchtfeuer.labels" -}}
helm.sh/chart: {{ include "leuchtfeuer.chart" . }}
{{ include "leuchtfeuer.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: leuchtfeuer
{{- end }}

{{- define "leuchtfeuer.selectorLabels" -}}
app.kubernetes.io/name: {{ include "leuchtfeuer.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Selector labels for one component. Usage: include "leuchtfeuer.componentSelectorLabels" (dict "ctx" . "component" "web")
*/}}
{{- define "leuchtfeuer.componentSelectorLabels" -}}
{{ include "leuchtfeuer.selectorLabels" .ctx }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{- define "leuchtfeuer.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "leuchtfeuer.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Application image reference; the digest wins over the tag.
*/}}
{{- define "leuchtfeuer.image" -}}
{{- $tag := default .Chart.AppVersion .Values.image.tag }}
{{- if .Values.image.digest }}
{{- printf "%s:%s@%s" .Values.image.repository $tag .Values.image.digest }}
{{- else }}
{{- printf "%s:%s" .Values.image.repository $tag }}
{{- end }}
{{- end }}

{{- define "leuchtfeuer.postgresql.image" -}}
{{- if .Values.postgresql.image.digest }}
{{- printf "%s:%s@%s" .Values.postgresql.image.repository .Values.postgresql.image.tag .Values.postgresql.image.digest }}
{{- else }}
{{- printf "%s:%s" .Values.postgresql.image.repository .Values.postgresql.image.tag }}
{{- end }}
{{- end }}

{{- define "leuchtfeuer.isOpenShift" -}}
{{- if or .Values.openshift.enabled (.Capabilities.APIVersions.Has "route.openshift.io/v1") }}true{{- end }}
{{- end }}

{{- define "leuchtfeuer.postgresql.fullname" -}}
{{- printf "%s-postgresql" (include "leuchtfeuer.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "leuchtfeuer.postgresql.secretName" -}}
{{- default (include "leuchtfeuer.postgresql.fullname" .) .Values.postgresql.auth.existingSecret }}
{{- end }}

{{/*
Name of the Secret that holds DATABASE_URL, LEUCHTFEUER_SECRET_KEY, the optional LEUCHTFEUER_ADMIN_PASSWORD and
LEUCHTFEUER_ADMIN_TOKEN, and the SMTP password.
*/}}
{{- define "leuchtfeuer.secretName" -}}
{{- default (include "leuchtfeuer.fullname" .) .Values.existingSecret }}
{{- end }}

{{/*
Fail early on missing settings. Called from the Secret and the Deployments.
*/}}
{{- define "leuchtfeuer.validate" -}}
{{- if not .Values.existingSecret }}
{{- if and (not .Values.database.url) (not .Values.postgresql.enabled) }}
{{- fail "Set database.url, or existingSecret, or postgresql.enabled=true (evaluation only)." }}
{{- end }}
{{- if lt (len .Values.secretKey) 32 }}
{{- fail "Set secretKey to a random value of at least 32 characters (openssl rand -hex 32), or use existingSecret." }}
{{- end }}
{{- if and .Values.adminToken (lt (len .Values.adminToken) 32) }}
{{- fail "adminToken needs at least 32 random characters (openssl rand -hex 32); leave it empty for none." }}
{{- end }}
{{- if and .Values.adminPassword (lt (len .Values.adminPassword) 12) }}
{{- fail "adminPassword needs at least 12 characters; leave it empty to start with admin / admin." }}
{{- end }}
{{- end }}
{{- if and .Values.postgresql.enabled (not .Values.postgresql.auth.existingSecret) (not .Values.postgresql.auth.password) }}
{{- fail "postgresql.enabled=true needs postgresql.auth.password or postgresql.auth.existingSecret." }}
{{- end }}
{{- if gt (len (compact (list .Values.ingress.enabled .Values.route.enabled .Values.httpRoute.enabled))) 1 }}
{{- fail "Enable one of ingress, route and httpRoute, not several." }}
{{- end }}
{{- if and .Values.httpRoute.enabled (not .Values.httpRoute.parentRefs) }}
{{- fail "httpRoute.enabled needs httpRoute.parentRefs (the Gateway to attach to)." }}
{{- end }}
{{- end }}

{{/*
LEUCHTFEUER_PUBLIC_URL: publicUrl, else derived from the first ingress host, route host or httpRoute hostname.
*/}}
{{- define "leuchtfeuer.publicUrl" -}}
{{- if .Values.publicUrl }}
{{- .Values.publicUrl | trimSuffix "/" }}
{{- else if and .Values.ingress.enabled .Values.ingress.hosts }}
{{- printf "%s://%s" (ternary "https" "http" (not (empty .Values.ingress.tls))) (first .Values.ingress.hosts).host }}
{{- else if and .Values.route.enabled .Values.route.host }}
{{- printf "https://%s" .Values.route.host }}
{{- else if and .Values.httpRoute.enabled .Values.httpRoute.hostnames }}
{{- printf "https://%s" (first .Values.httpRoute.hostnames) }}
{{- end }}
{{- end }}

{{/*
True when DATABASE_URL is composed from the bundled PostgreSQL password at runtime (always with the bundled
PostgreSQL, so an existingSecret needs no database-url key then).
*/}}
{{- define "leuchtfeuer.composeDatabaseUrl" -}}
{{- if and .Values.postgresql.enabled (or .Values.existingSecret (not .Values.database.url)) }}true{{- end }}
{{- end }}

{{/*
Environment shared by web, worker and migrate.
*/}}
{{- define "leuchtfeuer.env" -}}
{{- if include "leuchtfeuer.composeDatabaseUrl" . }}
- name: LEUCHTFEUER_DB_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "leuchtfeuer.postgresql.secretName" . }}
      key: password
- name: DATABASE_URL
  value: {{ printf "postgresql+psycopg://%s:$(LEUCHTFEUER_DB_PASSWORD)@%s:5432/%s" .Values.postgresql.auth.username (include "leuchtfeuer.postgresql.fullname" .) .Values.postgresql.auth.database | quote }}
{{- else }}
- name: DATABASE_URL
  valueFrom:
    secretKeyRef:
      name: {{ include "leuchtfeuer.secretName" . }}
      key: {{ ternary .Values.existingSecretKeys.databaseUrl "database-url" (not (empty .Values.existingSecret)) }}
{{- end }}
- name: LEUCHTFEUER_SECRET_KEY
  valueFrom:
    secretKeyRef:
      name: {{ include "leuchtfeuer.secretName" . }}
      key: {{ ternary .Values.existingSecretKeys.secretKey "secret-key" (not (empty .Values.existingSecret)) }}
{{- with .Values.adminUsername }}
- name: LEUCHTFEUER_ADMIN_USERNAME
  value: {{ . | quote }}
{{- end }}
{{- if or .Values.existingSecret .Values.adminPassword }}
- name: LEUCHTFEUER_ADMIN_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "leuchtfeuer.secretName" . }}
      key: {{ ternary .Values.existingSecretKeys.adminPassword "admin-password" (not (empty .Values.existingSecret)) }}
      optional: true
{{- end }}
{{- if or .Values.existingSecret .Values.adminToken }}
- name: LEUCHTFEUER_ADMIN_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ include "leuchtfeuer.secretName" . }}
      key: {{ ternary .Values.existingSecretKeys.adminToken "admin-token" (not (empty .Values.existingSecret)) }}
      optional: true
{{- end }}
{{- /* Instance settings: set only when given, since a set variable makes the setting read-only in the UI. */}}
{{- with include "leuchtfeuer.publicUrl" . }}
- name: LEUCHTFEUER_PUBLIC_URL
  value: {{ . | quote }}
{{- end }}
{{- with .Values.mirrors }}
{{- with .image }}
- name: LEUCHTFEUER_IMAGE_MIRROR
  value: {{ . | quote }}
{{- end }}
{{- with .download }}
- name: LEUCHTFEUER_DOWNLOAD_MIRROR
  value: {{ . | quote }}
{{- end }}
{{- end }}
{{- with .Values.smtp }}
{{- with .host }}
- name: LEUCHTFEUER_SMTP_HOST
  value: {{ . | quote }}
{{- end }}
{{- if not (kindIs "invalid" .port) }}
- name: LEUCHTFEUER_SMTP_PORT
  value: {{ .port | quote }}
{{- end }}
{{- if not (kindIs "invalid" .starttls) }}
- name: LEUCHTFEUER_SMTP_STARTTLS
  value: {{ .starttls | quote }}
{{- end }}
{{- with .username }}
- name: LEUCHTFEUER_SMTP_USERNAME
  value: {{ . | quote }}
{{- end }}
{{- with .from }}
- name: LEUCHTFEUER_SMTP_FROM
  value: {{ . | quote }}
{{- end }}
{{- end }}
{{- if not (kindIs "invalid" .Values.notifications.cooldownHours) }}
- name: LEUCHTFEUER_NOTIFY_COOLDOWN_HOURS
  value: {{ .Values.notifications.cooldownHours | quote }}
{{- end }}
{{- if or .Values.existingSecret .Values.smtp.password }}
- name: LEUCHTFEUER_SMTP_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "leuchtfeuer.secretName" . }}
      key: {{ ternary .Values.existingSecretKeys.smtpPassword "smtp-password" (not (empty .Values.existingSecret)) }}
      optional: true
{{- end }}
- name: LEUCHTFEUER_FORWARDED_ALLOW_IPS
  value: {{ .Values.web.forwardedAllowIps | quote }}
- name: LEUCHTFEUER_LOG_LEVEL
  value: {{ .Values.logLevel | quote }}
{{- if .Values.caBundle.configMapName }}
- name: SSL_CERT_FILE
  value: /etc/leuchtfeuer/ca/{{ .Values.caBundle.key }}
{{- end }}
{{- with .Values.extraEnv }}
{{ toYaml . }}
{{- end }}
{{- end }}

{{- define "leuchtfeuer.envFrom" -}}
{{- with .Values.extraEnvFrom }}
envFrom:
{{- toYaml . | nindent 2 }}
{{- end }}
{{- end }}

{{/*
Volumes and mounts shared by all app containers (/tmp, CA bundle).
*/}}
{{- define "leuchtfeuer.commonVolumes" -}}
- name: tmp
  emptyDir:
    sizeLimit: {{ .Values.tmpSizeLimit }}
{{- if .Values.caBundle.configMapName }}
- name: ca-bundle
  configMap:
    name: {{ .Values.caBundle.configMapName }}
{{- end }}
{{- end }}

{{- define "leuchtfeuer.commonVolumeMounts" -}}
- name: tmp
  mountPath: /tmp
{{- if .Values.caBundle.configMapName }}
- name: ca-bundle
  mountPath: /etc/leuchtfeuer/ca
  readOnly: true
{{- end }}
{{- end }}

{{/*
Annotation that restarts pods when the chart-managed secret content changes.
*/}}
{{- define "leuchtfeuer.secretChecksum" -}}
{{- if not .Values.existingSecret }}
{{- $content := printf "%s|%s|%s|%s|%s" .Values.database.url .Values.secretKey .Values.adminPassword .Values.adminToken .Values.smtp.password }}
checksum/secret: {{ $content | sha256sum }}
{{- end }}
{{- end }}

{{/*
Init container that waits for the bundled PostgreSQL (TCP), using the app image's Python
(the image has no shell).
*/}}
{{- define "leuchtfeuer.waitForDb" -}}
{{- if .Values.postgresql.enabled }}
initContainers:
  - name: wait-for-db
    image: {{ include "leuchtfeuer.image" . | quote }}
    imagePullPolicy: {{ .Values.image.pullPolicy }}
    command:
      - /app/.venv/bin/python
      - -c
      - |
        import socket, sys, time
        host, port = {{ include "leuchtfeuer.postgresql.fullname" . | quote }}, 5432
        for attempt in range(180):
            try:
                socket.create_connection((host, port), timeout=2).close()
                sys.exit(0)
            except OSError:
                time.sleep(2)
        sys.exit("PostgreSQL not reachable")
    securityContext:
      {{- toYaml .Values.securityContext | nindent 6 }}
    resources:
      requests:
        cpu: 10m
        memory: 32Mi
      limits:
        memory: 64Mi
{{- end }}
{{- end }}
