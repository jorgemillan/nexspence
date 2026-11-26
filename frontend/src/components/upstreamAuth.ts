// How a proxy repository authenticates to its upstream: proxyConfig.remote_auth,
// with remote_username/remote_password for HTTP Basic. Shared by the create and
// edit forms (UpstreamAuthFields).

export type UpstreamAuthMode = 'none' | 'basic' | 'gcp'

export const UPSTREAM_AUTH_OPTIONS: { value: UpstreamAuthMode; label: string }[] = [
  { value: 'none', label: 'None' },
  { value: 'basic', label: 'Username and password' },
  { value: 'gcp', label: 'Google Cloud (ADC)' },
]

export const UPSTREAM_AUTH_HINTS: Record<UpstreamAuthMode, string> = {
  none: 'No credentials are sent to the remote registry.',
  basic:
    'HTTP Basic credentials sent to the remote registry itself, for private ' +
    'upstreams that require authentication to download.',
  gcp:
    "A Google access token from the server's Application Default Credentials " +
    '(GKE Workload Identity, workload identity federation or gcloud) is sent to ' +
    'the remote registry. Nothing is stored in the repository. The server ' +
    'administrator enables it and lists the allowed hosts in ' +
    'outbound.cloud_auth.gcp.',
}

/** Shown next to "Anonymous access" when a Google Cloud proxy allows it. */
export const GCP_ANONYMOUS_WARNING =
  "Anonymous users will be served the upstream's private content, fetched with " +
  "the server's Google identity."

/**
 * The mode a stored proxyConfig is in. Only remote_auth "gcp" is a cloud mode;
 * any other remote_auth (one this UI does not know, such as "aws") reads as
 * Basic or None from the stored credentials, and is dropped on save.
 */
export function readUpstreamAuthMode(cfg: Record<string, unknown> | null | undefined): UpstreamAuthMode {
  if (cfg?.['remote_auth'] === 'gcp') return 'gcp'
  const user = cfg?.['remote_username']
  if ((typeof user === 'string' && user.trim() !== '') || cfg?.['remote_password_set'] === true) return 'basic'
  return 'none'
}

/**
 * Returns a copy of proxyConfig with the upstream authentication of `mode`.
 * remote_auth is always set from the mode. Leaving Basic removes
 * remote_username and drops a typed password; a password already stored is
 * cleared with remote_password: "" (an omitted one would be kept). Basic
 * leaves the credential keys as the caller built them.
 */
export function applyUpstreamAuth(
  proxyConfig: Record<string, unknown>,
  mode: UpstreamAuthMode,
  hadStoredPassword: boolean,
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...proxyConfig }
  delete out.remote_auth
  if (mode === 'basic') return out
  delete out.remote_username
  delete out.remote_password
  if (hadStoredPassword) out.remote_password = ''
  if (mode === 'gcp') out.remote_auth = 'gcp'
  return out
}
