{{- define "zta.labels" -}}
app.kubernetes.io/name: {{ . }}
app.kubernetes.io/part-of: zta
{{- end -}}

{{- define "zta.image" -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- end -}}

{{/* A name with a dot in it is asked as it is. By default a pod would try `<name>.<namespace>.svc.cluster.local` first,
which the name rules refuse (networkpolicies.yaml), and many programs stop at a refusal. */}}
{{- define "zta.dnsConfig" -}}
dnsConfig: {options: [{name: ndots, value: "1"}]}
{{- end -}}

{{/* Pod-level settings shared by every pod: hardening, and how it asks for names. */}}
{{- define "zta.podSecurity" -}}
automountServiceAccountToken: false
{{ include "zta.dnsConfig" . }}
securityContext:
  runAsNonRoot: true
  seccompProfile:
    type: RuntimeDefault
{{- end -}}

{{- define "zta.containerSecurity" -}}
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities:
    drop: ["ALL"]
{{- end -}}

{{/* How a pod logs in to Vault: with a token that Kubernetes makes for this pod, good for ten minutes, renewed in place and
taken by nobody but Vault (ADR 0045). The setting, the mount and the volume go together. */}}
{{- define "zta.vaultLoginEnv" -}}
- {name: VAULT_POD_TOKEN_FILE, value: /var/run/zta/vault/token}
{{- end -}}
{{- define "zta.vaultLoginMount" -}}
- {name: vault-login, mountPath: /var/run/zta/vault, readOnly: true}
{{- end -}}
{{- define "zta.vaultLoginVolume" -}}
- name: vault-login
  projected:
    sources:
      - serviceAccountToken: {audience: vault, expirationSeconds: 600, path: token}
{{- end -}}

{{/* Settings every app container shares (services/config.py). */}}
{{- define "zta.appEnv" -}}
- name: AWS_REGION
  value: {{ .Values.region | quote }}
- name: OPA_URL
  value: http://opa:8181
- name: VAULT_ADDR
  value: http://vault:8200
- name: DATABASE_URL
  value: postgresql://vault-login@postgres:5432/zta
- name: APP_DATABASE_URL
  value: postgresql://vault-login@postgres:5432/zta
- name: INGEST_DATABASE_URL
  value: postgresql://vault-login@postgres:5432/zta
- name: REDIS_URL
  value: redis://redis:6379/0
- name: KEYCLOAK_URL
  value: http://keycloak:8080/auth
- name: KEYCLOAK_PUBLIC_URL
  value: https://{{ .Values.publicHost }}/auth
- name: KEYCLOAK_REDIRECT_URI
  value: https://{{ .Values.publicHost }}/
- name: APPROVAL_PAGE_URL   # the page's own origin; the email server wants every signature made there (ADR 0038)
  value: https://{{ .Values.publicHost }}:8443
- name: AGENT_CLIENT_ID
  value: http://localhost:8500/.well-known/oauth-client/support-assistant.json
- name: AUDIT_KEY
  value: vault
- name: AUDIT_STDOUT   # for the log collector (deploy/log-shipper)
  value: "on"
# The same key in every pod, so a digest in one pod's log matches the same text in another's.
- name: LOG_KEY
  valueFrom:
    secretKeyRef: {name: zta-secrets, key: log-key}
- name: EMBEDDING_CACHE_DIR
  value: /app/.cache/fastembed
- name: INTEGRITY_MODE
  value: enforce
{{- with .Values.releaseKey }}
- name: RELEASE_TRUSTED_KEY   # the only key whose release these pods believe (ADR 0046)
  value: {{ . | quote }}
{{- end }}
- name: LOGFIRE_CONSOLE
  value: "true"
- name: LOGFIRE_ENVIRONMENT
  value: aws
{{- if .Values.logfire.enabled }}
- name: OTEL_EXPORTER_OTLP_TRACES_ENDPOINT   # the collector pod, which alone may reach Logfire (ADR 0049)
  value: http://trace-collector:4318/v1/traces
{{- end }}
{{- end -}}
