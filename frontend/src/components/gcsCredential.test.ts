import { describe, it, expect } from 'vitest'
import {
  GCS_CREDENTIAL_HINTS,
  GCS_CREDENTIAL_OPTIONS,
  gcsConfigPayload,
  gcsCredentialLabel,
  gcsCredentialMode,
  gcsEditPayload,
  gcsCreateValidation,
  gcsEditValidation,
  type GcsCredentialMode,
  type GcsForm,
} from './gcsCredential'

const KEY = '{"type":"service_account","client_email":"sa@p.iam.gserviceaccount.com"}\n'

function form(over: Partial<GcsForm> = {}): GcsForm {
  return { bucket: 'nx-blobs', endpoint: '', mode: 'adc', credentialsJson: '', ...over }
}

describe('gcsCredentialMode', () => {
  it.each([
    [{ bucket: 'b' }, 'adc'],
    [{ bucket: 'b', credentials_json_set: true }, 'json'],
    [{ bucket: 'b', credentials_json_set: false }, 'adc'],
    [{ bucket: 'b', credentials_json_set: 'true' }, 'adc'],
    [{ bucket: 'b', anonymous: true, endpoint: 'http://fake:4443' }, 'anonymous'],
    [{ bucket: 'b', anonymous: 'true' }, 'adc'],
    [{ bucket: 'b', anonymous: true, credentials_json_set: true }, 'anonymous'],
    [{ bucket: 'b', anonymous: false, credentials_json_set: true }, 'json'],
    [{}, 'adc'],
    [null, 'adc'],
    [undefined, 'adc'],
  ] as [Record<string, unknown> | null | undefined, GcsCredentialMode][])('%j reads as %s', (cfg, want) => {
    expect(gcsCredentialMode(cfg)).toBe(want)
  })
})

describe('gcsCredentialLabel', () => {
  it('names each mode and has a dash without a config', () => {
    expect(gcsCredentialLabel({ bucket: 'b' })).toBe('Application Default Credentials')
    expect(gcsCredentialLabel({ credentials_json_set: true })).toBe('Service account key (JSON)')
    expect(gcsCredentialLabel({ anonymous: true })).toBe('Anonymous (emulator)')
    expect(gcsCredentialLabel(undefined)).toBe('—')
  })

  it('every option has a label and a hint', () => {
    expect(GCS_CREDENTIAL_OPTIONS.map(o => o.value)).toEqual(['adc', 'json', 'anonymous'])
    for (const o of GCS_CREDENTIAL_OPTIONS) {
      expect(o.label).not.toBe('')
      expect(GCS_CREDENTIAL_HINTS[o.value]).not.toBe('')
    }
  })

  it('the ADC hint names the settings the operator has to change', () => {
    expect(GCS_CREDENTIAL_HINTS.adc).toContain('outbound.cloud_auth.gcp.enabled')
    expect(GCS_CREDENTIAL_HINTS.adc).toContain('outbound.cloud_auth.gcp.allowed_hosts')
    expect(GCS_CREDENTIAL_HINTS.anonymous).toContain('endpoint')
  })

  it('the ADC hint says the default endpoint host must be added to allowed_hosts', () => {
    // The default allowed_hosts of internal/config does not list
    // storage.googleapis.com: the hint must not read as if it did.
    expect(GCS_CREDENTIAL_HINTS.adc).toContain('The endpoint defaults to storage.googleapis.com')
    expect(GCS_CREDENTIAL_HINTS.adc).toMatch(/add that host \(or your endpoint's host\) to outbound\.cloud_auth\.gcp\.allowed_hosts/)
    expect(GCS_CREDENTIAL_HINTS.adc).toMatch(/default list does not include it/)
    expect(GCS_CREDENTIAL_HINTS.adc).not.toContain('(storage.googleapis.com by default)')
  })
})

describe('gcsConfigPayload', () => {
  it('adc sends only bucket and endpoint', () => {
    expect(gcsConfigPayload(form({ endpoint: 'https://storage.googleapis.com' }))).toEqual({
      bucket: 'nx-blobs',
      endpoint: 'https://storage.googleapis.com',
    })
  })

  it('a typed key is ignored outside json mode', () => {
    expect(gcsConfigPayload(form({ credentialsJson: KEY }))).toEqual({ bucket: 'nx-blobs', endpoint: '' })
  })

  it('json sends the key untrimmed once pasted, and nothing while empty', () => {
    expect(gcsConfigPayload(form({ mode: 'json', credentialsJson: KEY }))).toEqual({
      bucket: 'nx-blobs',
      endpoint: '',
      credentials_json: KEY,
    })
    expect(gcsConfigPayload(form({ mode: 'json', credentialsJson: '  \n' }))).toEqual({
      bucket: 'nx-blobs',
      endpoint: '',
    })
  })

  it('anonymous sends anonymous true', () => {
    expect(gcsConfigPayload(form({ mode: 'anonymous', endpoint: 'http://fake:4443', credentialsJson: KEY }))).toEqual({
      bucket: 'nx-blobs',
      endpoint: 'http://fake:4443',
      anonymous: true,
    })
  })

  it('never carries another backend setting', () => {
    for (const mode of ['adc', 'json', 'anonymous'] as GcsCredentialMode[]) {
      const keys = Object.keys(gcsConfigPayload(form({ mode, credentialsJson: KEY })))
      for (const k of keys) expect(['bucket', 'endpoint', 'credentials_json', 'anonymous']).toContain(k)
    }
  })
})

describe('gcsEditPayload', () => {
  const adc = { bucket: 'nx-blobs', endpoint: '' }
  const json = { bucket: 'nx-blobs', endpoint: '', credentials_json_set: true }
  const anon = { bucket: 'nx-blobs', endpoint: 'http://fake:4443', anonymous: true }

  it('always sends bucket and endpoint, even unchanged', () => {
    expect(gcsEditPayload(adc, form())).toEqual({ bucket: 'nx-blobs', endpoint: '' })
  })

  it('json kept without a new key does not resend it', () => {
    expect(gcsEditPayload(json, form({ mode: 'json' }))).toEqual({ bucket: 'nx-blobs', endpoint: '' })
  })

  it('json with a new key sends it untrimmed', () => {
    expect(gcsEditPayload(json, form({ mode: 'json', credentialsJson: KEY }))).toEqual({
      bucket: 'nx-blobs',
      endpoint: '',
      credentials_json: KEY,
    })
  })

  it('json to adc or anonymous clears the stored key', () => {
    expect(gcsEditPayload(json, form({ mode: 'adc' }))).toEqual({
      bucket: 'nx-blobs',
      endpoint: '',
      credentials_json: '',
    })
    expect(gcsEditPayload(json, form({ mode: 'anonymous', endpoint: 'http://fake:4443' }))).toEqual({
      bucket: 'nx-blobs',
      endpoint: 'http://fake:4443',
      credentials_json: '',
      anonymous: true,
    })
  })

  it('anonymous is resent as anonymous and dropped when leaving it', () => {
    expect(gcsEditPayload(anon, form({ mode: 'anonymous', endpoint: 'http://fake:4443' }))).toEqual({
      bucket: 'nx-blobs',
      endpoint: 'http://fake:4443',
      anonymous: true,
    })
    expect(gcsEditPayload(anon, form({ mode: 'adc' }))).toEqual({ bucket: 'nx-blobs', endpoint: '' })
    expect(gcsEditPayload(anon, form({ mode: 'json', credentialsJson: KEY }))).toEqual({
      bucket: 'nx-blobs',
      endpoint: '',
      credentials_json: KEY,
    })
  })

  it('adc to json sends the pasted key', () => {
    expect(gcsEditPayload(adc, form({ mode: 'json', credentialsJson: KEY }))).toEqual({
      bucket: 'nx-blobs',
      endpoint: '',
      credentials_json: KEY,
    })
  })
})

describe('gcsEditValidation', () => {
  it('asks for a key when switching to json without one', () => {
    for (const current of [{ bucket: 'b' }, { bucket: 'b', anonymous: true }]) {
      expect(gcsEditValidation(current, form({ mode: 'json', credentialsJson: ' ' }))).toBe(
        'Paste a service account key (JSON) or select Application Default Credentials.',
      )
    }
  })

  it('accepts the rest', () => {
    expect(gcsEditValidation({ credentials_json_set: true }, form({ mode: 'json' }))).toBeNull()
    expect(gcsEditValidation({ bucket: 'b' }, form({ mode: 'json', credentialsJson: KEY }))).toBeNull()
    expect(gcsEditValidation({ credentials_json_set: true }, form({ mode: 'adc' }))).toBeNull()
    expect(gcsEditValidation({ bucket: 'b' }, form({ mode: 'anonymous' }))).toBeNull()
  })
})

describe('gcsCreateValidation', () => {
  it('asks for a key in json mode without one', () => {
    expect(gcsCreateValidation(form({ mode: 'json', credentialsJson: ' ' }))).toBe(
      'Paste a service account key (JSON) or select Application Default Credentials.',
    )
  })
  it('accepts a key, adc and anonymous', () => {
    expect(gcsCreateValidation(form({ mode: 'json', credentialsJson: KEY }))).toBeNull()
    expect(gcsCreateValidation(form({ mode: 'adc' }))).toBeNull()
    expect(gcsCreateValidation(form({ mode: 'anonymous' }))).toBeNull()
  })
})
