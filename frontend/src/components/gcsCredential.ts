// How a Google Cloud Storage blob store authenticates, and the config the
// create, test and edit forms send for it. The API never returns
// credentials_json, only a credentials_json_set marker (see
// domain.RedactedBlobStore), and an edit's config replaces every non-secret
// key the store has: bucket and endpoint are always sent, anonymous only when
// it is on.

export type GcsCredentialMode = 'adc' | 'json' | 'anonymous'

export const GCS_CREDENTIAL_OPTIONS: { value: GcsCredentialMode; label: string }[] = [
  { value: 'adc', label: 'Application Default Credentials' },
  { value: 'json', label: 'Service account key (JSON)' },
  { value: 'anonymous', label: 'Anonymous (emulator)' },
]

export const GCS_CREDENTIAL_HINTS: Record<GcsCredentialMode, string> = {
  adc:
    "Uses the server's Google identity (GKE Workload Identity, workload identity federation or gcloud). " +
    'The endpoint defaults to storage.googleapis.com. The server administrator turns it on with ' +
    "outbound.cloud_auth.gcp.enabled and must add that host (or your endpoint's host) to " +
    'outbound.cloud_auth.gcp.allowed_hosts: its default list does not include it.',
  json:
    'A service account key (type service_account). It is never shown again; its token only goes to ' +
    'storage.googleapis.com or another *.googleapis.com host.',
  anonymous: 'No credentials are sent. Only for an emulator such as fake-gcs-server, and requires an endpoint.',
}

/** What the create, test and edit forms hold for a gcs store. */
export interface GcsForm {
  bucket: string
  endpoint: string
  mode: GcsCredentialMode
  /** A newly pasted key; empty keeps a stored one. */
  credentialsJson: string
}

/**
 * The mode a stored config is in: anonymous wins, then a stored key; anything
 * else (including markers that are not booleans) is ADC.
 */
export function gcsCredentialMode(cfg: Record<string, unknown> | null | undefined): GcsCredentialMode {
  if (cfg?.['anonymous'] === true) return 'anonymous'
  if (cfg?.['credentials_json_set'] === true) return 'json'
  return 'adc'
}

export function gcsCredentialLabel(cfg: Record<string, unknown> | null | undefined): string {
  if (!cfg) return '—'
  const mode = gcsCredentialMode(cfg)
  return GCS_CREDENTIAL_OPTIONS.find(o => o.value === mode)?.label ?? mode
}

/** The config of a new store, for create and for the connection test. */
export function gcsConfigPayload(form: GcsForm): Record<string, unknown> {
  const config: Record<string, unknown> = { bucket: form.bucket, endpoint: form.endpoint }
  if (form.mode === 'json' && form.credentialsJson.trim() !== '') config.credentials_json = form.credentialsJson
  if (form.mode === 'anonymous') config.anonymous = true
  return config
}

/**
 * The config of an edit. A key left blank is omitted, so the server keeps the
 * stored one; leaving json mode clears it with credentials_json: "" (an
 * omitted one would be kept).
 */
export function gcsEditPayload(
  cfg: Record<string, unknown> | null | undefined,
  form: GcsForm,
): Record<string, unknown> {
  const config: Record<string, unknown> = { bucket: form.bucket, endpoint: form.endpoint }
  if (form.mode === 'json') {
    if (form.credentialsJson.trim() !== '') config.credentials_json = form.credentialsJson
  } else if (cfg?.['credentials_json_set'] === true) {
    config.credentials_json = ''
  }
  if (form.mode === 'anonymous') config.anonymous = true
  return config
}

/** A local error for an edit the server would only turn into ADC, or null. */
export function gcsEditValidation(cfg: Record<string, unknown> | null | undefined, form: GcsForm): string | null {
  if (form.mode === 'json' && form.credentialsJson.trim() === '' && gcsCredentialMode(cfg) !== 'json') {
    return 'Paste a service account key (JSON) or select Application Default Credentials.'
  }
  return null
}

/** A local error for a new store the server would only create as ADC, or null. */
export function gcsCreateValidation(form: GcsForm): string | null {
  return gcsEditValidation(null, form)
}
