{{- define "vektor.labels" -}}
app.kubernetes.io/name: vektor
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "vektor.dbUrl" -}}
{{- if .Values.externalDatabaseUrl -}}
{{ .Values.externalDatabaseUrl }}
{{- else -}}
postgresql+asyncpg://vektor:vektor@{{ .Release.Name }}-postgresql:5432/vektor
{{- end -}}
{{- end -}}

{{- define "vektor.redisUrl" -}}
{{- if .Values.externalRedisUrl -}}
{{ .Values.externalRedisUrl }}
{{- else -}}
redis://{{ .Release.Name }}-redis:6379/0
{{- end -}}
{{- end -}}
