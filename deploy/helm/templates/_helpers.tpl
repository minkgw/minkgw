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
The controller's gRPC Service name and the mTLS Secret for the config stream:
the user's Secret when grpcTls.secretName is set, otherwise the one the chart
generates (templates/grpc-tls-secret.yaml).
*/}}
{{- define "minkgw.controllerServiceName" -}}
{{- printf "%s-controller" (include "minkgw.fullname" .) }}
{{- end }}

{{- define "minkgw.grpcTlsSecretName" -}}
{{- default (printf "%s-grpc-tls" (include "minkgw.fullname" .)) .Values.grpcTls.secretName }}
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

