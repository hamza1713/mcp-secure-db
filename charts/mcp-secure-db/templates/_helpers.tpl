{{- define "mcp-secure-db.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "mcp-secure-db.fullname" -}}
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

{{- define "mcp-secure-db.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "mcp-secure-db.labels" -}}
helm.sh/chart: {{ include "mcp-secure-db.chart" . }}
{{ include "mcp-secure-db.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "mcp-secure-db.selectorLabels" -}}
app.kubernetes.io/name: {{ include "mcp-secure-db.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "mcp-secure-db.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "mcp-secure-db.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "mcp-secure-db.image" -}}
{{- if .Values.image.digest }}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest }}
{{- else }}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) }}
{{- end }}
{{- end }}

{{/* Name of the Secret the pods read, or "" when there is none. */}}
{{- define "mcp-secure-db.secretName" -}}
{{- if .Values.secrets.existingSecret }}
{{- .Values.secrets.existingSecret }}
{{- else if .Values.secrets.values }}
{{- include "mcp-secure-db.fullname" . }}
{{- end }}
{{- end }}

{{/* Name of the ConfigMap holding the policy, or "" when policy.path is used. */}}
{{- define "mcp-secure-db.policyConfigMap" -}}
{{- if .Values.policy.existingConfigMap }}
{{- .Values.policy.existingConfigMap }}
{{- else if .Values.policy.content }}
{{- printf "%s-policy" (include "mcp-secure-db.fullname" .) }}
{{- end }}
{{- end }}

{{- define "mcp-secure-db.policyPath" -}}
{{- if include "mcp-secure-db.policyConfigMap" . }}
{{- printf "/etc/mcp-secure-db/%s" (ternary .Values.policy.existingConfigMapKey "policy.yaml" (not (empty .Values.policy.existingConfigMap))) }}
{{- else }}
{{- required "policy.path, policy.content or policy.existingConfigMap must be set" .Values.policy.path }}
{{- end }}
{{- end }}

{{/* True when more than one gateway pod can run at once. */}}
{{- define "mcp-secure-db.multiReplica" -}}
{{- if or .Values.autoscaling.enabled (gt (int .Values.replicaCount) 1) }}true{{- end }}
{{- end }}

{{- define "mcp-secure-db.validate" -}}
{{- if and (include "mcp-secure-db.multiReplica" .) (ne .Values.rateLimit.store "redis") (not .Values.rateLimit.allowPerReplicaMemory) }}
{{- fail "More than one replica needs rateLimit.store=redis so rate limits hold across pods (or set rateLimit.allowPerReplicaMemory=true to accept per-pod limits)." }}
{{- end }}
{{- if and (not (has .Values.rateLimit.store (list "" "memory" "redis"))) }}
{{- fail "rateLimit.store must be \"\", \"memory\" or \"redis\"." }}
{{- end }}
{{- if not (has .Values.audit.sink.type (list "local" "postgres" "webhook")) }}
{{- fail "audit.sink.type must be \"local\", \"postgres\" or \"webhook\"." }}
{{- end }}
{{- if and .Values.audit.persistence.enabled (include "mcp-secure-db.multiReplica" .) }}
{{- fail "A shared audit path cannot have several writers, including ReadWriteOnce and ReadWriteMany claims. Use one replica or configure remote delivery." }}
{{- end }}
{{- if and (not .Values.audit.localEnabled) (eq .Values.audit.sink.type "local") }}
{{- fail "Disabling local audit requires a remote audit.sink.type and a matching fail-closed policy." }}
{{- end }}
{{- if and (ne .Values.audit.sink.type "local") .Values.policy.content (not .Values.policy.existingConfigMap) }}
{{- $policy := fromYaml .Values.policy.content }}
{{- $audit := default dict $policy.audit }}
{{- $matched := false }}
{{- range $sink := $audit.sinks }}
{{- if eq $sink.type $.Values.audit.sink.type }}{{- $matched = true }}{{- end }}
{{- end }}
{{- if not (and $matched $audit.fail_closed) }}
{{- fail "Inline policy must enable audit.fail_closed and include the declared audit sink." }}
{{- end }}
{{- end }}
{{- end }}
