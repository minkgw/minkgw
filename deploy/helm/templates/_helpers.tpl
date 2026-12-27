{{/*
Expand the name of the chart.
*/}}
{{- define "minkgw.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "minkgw.fullname" -}}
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

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "minkgw.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels.
*/}}
{{- define "minkgw.labels" -}}
helm.sh/chart: {{ include "minkgw.chart" . }}
{{ include "minkgw.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels.
*/}}
{{- define "minkgw.selectorLabels" -}}
app.kubernetes.io/name: {{ include "minkgw.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Create the name of the service account to use.
*/}}
{{- define "minkgw.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "minkgw.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Image references: the tag defaults to the chart's appVersion so a chart
version pins the images it was released with.
*/}}
{{- define "minkgw.controllerImage" -}}
{{- printf "%s:%s" .Values.controller.image.repository (default .Chart.AppVersion .Values.controller.image.tag) }}
{{- end }}

{{- define "minkgw.dataplaneImage" -}}
{{- printf "%s:%s" .Values.dataplane.image.repository (default .Chart.AppVersion .Values.dataplane.image.tag) }}
{{- end }}

{{/*
The controller's gRPC Service name and the TLS Secret for the config stream:
the user's Secret when grpcTls.secretName is set, otherwise the one the chart
generates (templates/grpc-tls-secret.yaml). Up to 0.7.1 that one was named
"-grpc-tls" and its private key was copied into every Gateway's namespace. The
other name makes an upgrade generate a new CA instead of reusing that key.
*/}}
{{- define "minkgw.controllerServiceName" -}}
{{- printf "%s-controller" (include "minkgw.fullname" .) }}
{{- end }}

{{/*
The ClusterRole and its binding. With the namespace in the name, uninstalling a
release does not delete those of a release in another namespace.
*/}}
{{- define "minkgw.clusterRoleName" -}}
{{- printf "%s-controller.%s" (include "minkgw.fullname" .) .Release.Namespace }}
{{- end }}

{{- define "minkgw.grpcTlsSecretName" -}}
{{- default (printf "%s-config-stream-tls" (include "minkgw.fullname" .)) .Values.grpcTls.secretName }}
{{- end }}

{{/*
Name of the optional starter ConfigMap holding tlsPolicy.yaml for GatewayClass
TLS policy (MIP-0002): tlsPolicy.configMapName when set, otherwise
<fullname>-tls-policy.
*/}}
{{- define "minkgw.tlsPolicyConfigMapName" -}}
{{- $tp := .Values.tlsPolicy | default dict -}}
{{- $raw := "" -}}
{{- if not (kindIs "invalid" $tp.configMapName) -}}
{{- if not (kindIs "string" $tp.configMapName) -}}
{{- fail (printf "tlsPolicy.configMapName must be a string, got %s (%v)" (kindOf $tp.configMapName) $tp.configMapName) -}}
{{- end -}}
{{- $raw = trim $tp.configMapName -}}
{{- end -}}
{{- default (printf "%s-tls-policy" (include "minkgw.fullname" .)) $raw -}}
{{- end }}

{{/*
Validate and render a whole integer >= min without coerced string or
fractional truncation (`int64 "25s"` or `int64 1.9`).
Accepts (list "<field>" <val> <min>).
*/}}
{{- define "minkgw.wholeNumber" -}}
{{- $name := index . 0 -}}
{{- $val := index . 1 -}}
{{- $min := int64 (index . 2) -}}
{{- if not (or (kindIs "int" $val) (kindIs "int64" $val) (kindIs "float64" $val)) -}}
{{- fail (printf "%s must be an integer >= %d, got %s (%v)" $name $min (kindOf $val) $val) -}}
{{- end -}}
{{- $i := int64 $val -}}
{{- if kindIs "float64" $val -}}
{{- if ne (float64 $i) $val -}}
{{- fail (printf "%s must be a whole integer >= %d, got %v" $name $min $val) -}}
{{- end -}}
{{- end -}}
{{- if lt $i $min -}}
{{- fail (printf "%s must be >= %d, got %d" $name $min $i) -}}
{{- end -}}
{{- printf "%d" $i -}}
{{- end }}

{{/*
Validate and render a boolean value without coercing non-bool strings.
Accepts (list "<field>" <val>).
*/}}
{{- define "minkgw.boolValue" -}}
{{- $name := index . 0 -}}
{{- $val := index . 1 -}}
{{- if not (kindIs "bool" $val) -}}
{{- fail (printf "%s must be a boolean, got %s (%v)" $name (kindOf $val) $val) -}}
{{- end -}}
{{- printf "%t" $val -}}
{{- end }}

{{/*
Resolve a boolean value with a fallback default when unset/null.
Accepts (list "<field>" <val> <defaultBool>).
*/}}
{{- define "minkgw.boolOrDefault" -}}
{{- $name := index . 0 -}}
{{- $val := index . 1 -}}
{{- $fallback := index . 2 -}}
{{- if kindIs "invalid" $val -}}
{{- printf "%t" $fallback -}}
{{- else -}}
{{- include "minkgw.boolValue" (list $name $val) -}}
{{- end -}}
{{- end }}

{{/*
Validate and render a PDB bound (positive whole integer >= 1 or 1%-100%)
as a raw value so manifests and env vars can apply appropriate quoting.
Accepts (list "<field>" <val>).
*/}}
{{- define "minkgw.pdbBound" -}}
{{- $name := index . 0 -}}
{{- $val := index . 1 -}}
{{- if kindIs "string" $val -}}
{{- if not (regexMatch "^([1-9][0-9]?|100)%$" $val) -}}
{{- fail (printf "invalid %s %q: string value must be a percentage between 1%% and 100%%" $name $val) -}}
{{- end -}}
{{- $val -}}
{{- else -}}
{{- include "minkgw.wholeNumber" (list $name $val 1) -}}
{{- end -}}
{{- end }}

{{/*
Validate and resolve controller.replicas (whole integer >= 0 or legacy quoted non-negative integer string).
*/}}
{{- define "minkgw.controllerReplicas" -}}
{{- $val := .Values.controller.replicas -}}
{{- if kindIs "invalid" $val -}}
{{- "1" -}}
{{- else if kindIs "string" $val -}}
{{- if not (regexMatch "^(0|[1-9][0-9]*)$" $val) -}}
{{- fail (printf "controller.replicas must be an integer >= 0, got %q" $val) -}}
{{- end -}}
{{- $val -}}
{{- else -}}
{{- include "minkgw.wholeNumber" (list "controller.replicas" $val 0) -}}
{{- end -}}
{{- end }}

{{/*
Resolve whether controller leader-only Service selection is enabled (defaults to true).
*/}}
{{- define "minkgw.controllerLeaderSelectorEnabled" -}}
{{- $ls := .Values.controller.leaderSelector | default dict -}}
{{- include "minkgw.boolOrDefault" (list "controller.leaderSelector.enabled" $ls.enabled true) -}}
{{- end }}

{{/*
Validate and resolve controller Deployment strategy:
- empty/null defaults to RollingUpdate when leaderSelector.enabled=true, else Recreate
- explicit RollingUpdate requires leaderSelector.enabled=true
*/}}
{{- define "minkgw.controllerUpdateStrategy" -}}
{{- $leaderSelector := eq (include "minkgw.controllerLeaderSelectorEnabled" .) "true" -}}
{{- $replicas := int64 (include "minkgw.controllerReplicas" .) -}}
{{- if and (not $leaderSelector) (gt $replicas (int64 1)) -}}
{{- fail "controller.replicas > 1 requires controller.leaderSelector.enabled=true so standby pods do not receive gRPC Service traffic" -}}
{{- end -}}
{{- $raw := .Values.controller.updateStrategy -}}
{{- $strategy := "" -}}
{{- if not (kindIs "invalid" $raw) -}}
{{- if not (kindIs "string" $raw) -}}
{{- fail (printf "controller.updateStrategy must be empty, RollingUpdate, or Recreate, got %s (%v)" (kindOf $raw) $raw) -}}
{{- end -}}
{{- $strategy = $raw -}}
{{- end -}}
{{- if eq $strategy "" -}}
{{- if $leaderSelector -}}
{{- "RollingUpdate" -}}
{{- else -}}
{{- "Recreate" -}}
{{- end -}}
{{- else if and (ne $strategy "RollingUpdate") (ne $strategy "Recreate") -}}
{{- fail (printf "controller.updateStrategy must be empty, RollingUpdate, or Recreate, got %q" $strategy) -}}
{{- else if and (eq $strategy "RollingUpdate") (not $leaderSelector) -}}
{{- fail "controller.updateStrategy=RollingUpdate requires controller.leaderSelector.enabled=true so standby pods do not receive gRPC Service traffic" -}}
{{- else -}}
{{- $strategy -}}
{{- end -}}
{{- end }}

