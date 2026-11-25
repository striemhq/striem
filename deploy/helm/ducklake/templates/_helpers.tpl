{{/*
Chart name, optionally overridden.
*/}}
{{- define "ducklake.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Fully qualified app name. Truncated to 63 chars for DNS-safe names.
*/}}
{{- define "ducklake.fullname" -}}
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

{{- define "ducklake.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "ducklake.labels" -}}
helm.sh/chart: {{ include "ducklake.chart" . }}
{{ include "ducklake.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "ducklake.selectorLabels" -}}
app.kubernetes.io/name: {{ include "ducklake.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Per-component labels. Call with a dict: (dict "root" . "component" "server").
*/}}
{{- define "ducklake.componentSelectorLabels" -}}
{{ include "ducklake.selectorLabels" .root }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{- define "ducklake.componentLabels" -}}
{{ include "ducklake.labels" .root }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{/*
The server's Service, which is also its in-cluster DNS name.
*/}}
{{- define "ducklake.server.fullname" -}}
{{- printf "%s-server" (include "ducklake.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "ducklake.duckvector.fullname" -}}
{{- printf "%s-duckvector" (include "ducklake.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
The Secret and key that hold the Quack token.
*/}}
{{- define "ducklake.tokenSecret" -}}
{{- .Values.auth.existingSecret | default (printf "%s-token" (include "ducklake.fullname" .)) }}
{{- end }}

{{- define "ducklake.tokenKey" -}}
{{- if .Values.auth.existingSecret }}{{ .Values.auth.existingSecretKey | default "token" }}{{ else }}token{{ end }}
{{- end }}

{{- define "ducklake.image" -}}
{{- printf "%s:%s" .image.repository (.image.tag | default .root.Chart.AppVersion) }}
{{- end }}

{{/*
The kubernetes.io/tls Secret with the server's certificate.
*/}}
{{- define "ducklake.tlsSecret" -}}
{{- .Values.tls.existingSecret | default (printf "%s-tls" (include "ducklake.fullname" .)) }}
{{- end }}
