{{/*
Expand the name of the chart.
*/}}
{{- define "cyber-threat-detection.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "cyber-threat-detection.fullname" -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "cyber-threat-detection.labels" -}}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{ include "cyber-threat-detection.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "cyber-threat-detection.selectorLabels" -}}
app.kubernetes.io/name: {{ include "cyber-threat-detection.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}
