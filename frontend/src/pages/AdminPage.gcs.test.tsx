import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { screen, waitFor, fireEvent } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from '@/test/msw/http'
import AdminPage from './AdminPage'
import { renderWithProviders, seedAuthAsAdmin } from '@/test/renderUtils'
import { server } from '@/test/msw/server'

// Google Cloud Storage blob stores in the Blob Stores tab: create, test,
// detail and edit. The API never returns credentials_json, only the
// credentials_json_set marker (domain.RedactedBlobStore).

function renderAdmin(tab?: string) {
  const initialEntries = tab ? [`/admin?tab=${tab}`] : ['/admin']
  return renderWithProviders(<AdminPage />, { routerProps: { initialEntries } })
}

type User = ReturnType<typeof userEvent.setup>
type Body = { name?: string; type?: string; config?: Record<string, unknown>; quotaBytes?: number | null }

const KEY = '{\n  "type": "service_account",\n  "client_email": "sa@p.iam.gserviceaccount.com"\n}\n'
const KEY_PLACEHOLDER = 'Paste the service account key (JSON)'
const ENDPOINT_PLACEHOLDER = 'http://localhost:4443 (emulator)'
const MARK = 'T50-SECRET-MARK'

const gcsStore = {
  id: 'bs-gcs',
  name: 'gcs-blobs',
  type: 'gcs',
  usedBytes: 2048,
  quotaBytes: null,
  config: { bucket: 'nx-blobs', credentials_json_set: true } as Record<string, unknown>,
}

beforeEach(() => {
  seedAuthAsAdmin()
})
afterEach(() => {
  vi.restoreAllMocks()
})

async function openCreate(user: User) {
  server.use(http.get('/service/rest/v1/blobstores', () => HttpResponse.json([])))
  renderAdmin('blobs')
  await screen.findByText('No blob stores configured')
  await user.click(screen.getAllByRole('button', { name: /New Blob Store/ })[0])
  await screen.findByRole('heading', { name: 'New Blob Store' })
  await user.type(screen.getByPlaceholderText('e.g. fast-ssd'), 'gcs-blobs')
  await user.click(screen.getByRole('button', { name: /Local filesystem/ }))
  await user.click(await screen.findByRole('option', { name: 'Google Cloud Storage' }))
  await screen.findByText('Bucket')
}

async function pickMode(user: User, from: string, to: string) {
  await user.click(screen.getByRole('button', { name: from }))
  await user.click(await screen.findByRole('option', { name: to }))
}

/** Opens the store's detail modal; with edit, switches it into edit mode. */
async function openDetail(store: typeof gcsStore, edit = false) {
  server.use(
    http.get('/service/rest/v1/blobstores', () => HttpResponse.json([store])),
    http.get('/api/v1/blob-stores/:name/usage', () =>
      HttpResponse.json({ store, linkedRepositories: [], totalAssetBytes: 0 }),
    ),
  )
  renderAdmin('blobs')
  fireEvent.click(await screen.findByText(store.name))
  await screen.findByText(`Blob Store: ${store.name}`)
  if (edit) {
    fireEvent.click(await screen.findByRole('button', { name: /Edit Config/i }))
    await screen.findByText('Edit Configuration')
  }
}

function capturePut() {
  const puts: Body[] = []
  server.use(
    http.put('/service/rest/v1/blobstores/:type/:name', async ({ request }) => {
      puts.push((await request.json()) as Body)
      return HttpResponse.json({})
    }),
  )
  return puts
}

describe('AdminPage — Google Cloud Storage blob stores', () => {
  it('create modal: gcs shows bucket, endpoint and the credential mode; the key box only in json mode', async () => {
    const user = userEvent.setup()
    await openCreate(user)
    expect(screen.getByText(/Endpoint \(leave empty for storage.googleapis.com\)/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Application Default Credentials' })).toBeInTheDocument()
    expect(screen.getByText(/outbound\.cloud_auth\.gcp\.allowed_hosts/)).toBeInTheDocument()
    expect(screen.queryByPlaceholderText(KEY_PLACEHOLDER)).not.toBeInTheDocument()
    // No field of another backend.
    expect(screen.queryByText('Region')).not.toBeInTheDocument()
    expect(screen.queryByText('Container')).not.toBeInTheDocument()

    await pickMode(user, 'Application Default Credentials', 'Service account key (JSON)')
    expect(screen.getByPlaceholderText(KEY_PLACEHOLDER).tagName).toBe('TEXTAREA')

    await pickMode(user, 'Service account key (JSON)', 'Anonymous (emulator)')
    expect(screen.queryByPlaceholderText(KEY_PLACEHOLDER)).not.toBeInTheDocument()
    expect(screen.getByText(/requires an endpoint/)).toBeInTheDocument()
  })

  it('create modal: gcs test button stays disabled without a bucket', async () => {
    const user = userEvent.setup()
    await openCreate(user)
    expect(screen.getByRole('button', { name: /Test Connection/ })).toBeDisabled()
    await user.type(screen.getByPlaceholderText('must already exist'), 'nx-blobs')
    expect(screen.getByRole('button', { name: /Test Connection/ })).toBeEnabled()
    await user.clear(screen.getByPlaceholderText('must already exist'))
    await user.type(screen.getByPlaceholderText('must already exist'), '   ')
    expect(screen.getByRole('button', { name: /Test Connection/ })).toBeDisabled()
  })

  it.each([
    ['Application Default Credentials', '', '', { bucket: 'nx-blobs', endpoint: '' }],
    ['Service account key (JSON)', '', KEY, { bucket: 'nx-blobs', endpoint: '', credentials_json: KEY }],
    [
      'Anonymous (emulator)',
      'http://fake-gcs:4443',
      '',
      { bucket: 'nx-blobs', endpoint: 'http://fake-gcs:4443', anonymous: true },
    ],
  ])('create modal: gcs %s (endpoint %j, key %j) posts only gcs settings', async (mode, endpoint, key, want) => {
    const user = userEvent.setup()
    let posted: Body | null = null
    let postedType = ''
    server.use(
      http.post('/service/rest/v1/blobstores/:type', async ({ request, params }) => {
        postedType = params.type as string
        posted = (await request.json()) as Body
        return HttpResponse.json({}, { status: 201 })
      }),
    )
    await openCreate(user)
    await user.type(screen.getByPlaceholderText('must already exist'), 'nx-blobs')
    if (endpoint) await user.type(screen.getByPlaceholderText('http://localhost:4443 (emulator)'), endpoint)
    if (mode !== 'Application Default Credentials') await pickMode(user, 'Application Default Credentials', mode)
    if (key) fireEvent.change(screen.getByPlaceholderText(KEY_PLACEHOLDER), { target: { value: key } })
    await user.click(screen.getByRole('button', { name: /^Create$/ }))
    await waitFor(() => expect(posted).toBeTruthy())
    expect(postedType).toBe('gcs')
    expect(posted!.name).toBe('gcs-blobs')
    expect(posted!.config).toEqual(want)
  })

  it('create modal: gcs test posts type gcs with only gcs settings', async () => {
    const user = userEvent.setup()
    let body: Body | null = null
    server.use(
      http.post('/api/v1/blobstores/test', async ({ request }) => {
        body = (await request.json()) as Body
        return HttpResponse.json({ ok: true })
      }),
    )
    await openCreate(user)
    await user.type(screen.getByPlaceholderText('must already exist'), 'nx-blobs')
    await pickMode(user, 'Application Default Credentials', 'Service account key (JSON)')
    fireEvent.change(screen.getByPlaceholderText(KEY_PLACEHOLDER), { target: { value: KEY } })
    await user.click(screen.getByRole('button', { name: /Test Connection/ }))
    expect(await screen.findByText('Connection successful')).toBeInTheDocument()
    expect(body!.type).toBe('gcs')
    expect(body!.config).toEqual({ bucket: 'nx-blobs', endpoint: '', credentials_json: KEY })
  })

  it('create modal: a failed gcs test reads Connection failed with the server message', async () => {
    const user = userEvent.setup()
    const msg = 'endpoint: host is not in outbound.cloud_auth.gcp.allowed_hosts'
    server.use(http.post('/api/v1/blobstores/test', () => HttpResponse.json({ ok: false, error: msg })))
    await openCreate(user)
    await user.type(screen.getByPlaceholderText('must already exist'), 'nx-blobs')
    await user.click(screen.getByRole('button', { name: /Test Connection/ }))
    expect(await screen.findByText(`Connection failed: ${msg}`)).toBeInTheDocument()
  })

  it.each(['bucket', 'endpoint', 'mode', 'key'])(
    'create modal: changing the gcs %s drops an in-flight test result',
    async field => {
      const user = userEvent.setup()
      let calls = 0
      let release: () => void = () => {}
      const gate = new Promise<void>(resolve => {
        release = resolve
      })
      server.use(
        http.post('/api/v1/blobstores/test', async () => {
          calls++
          await gate
          return HttpResponse.json({ ok: true })
        }),
      )
      await openCreate(user)
      await user.type(screen.getByPlaceholderText('must already exist'), 'nx-blobs')
      if (field === 'key') await pickMode(user, 'Application Default Credentials', 'Service account key (JSON)')
      await user.click(screen.getByRole('button', { name: /Test Connection/ }))
      await waitFor(() => expect(calls).toBe(1))
      expect(screen.getByRole('button', { name: /Testing/ })).toBeDisabled()

      if (field === 'bucket') await user.type(screen.getByPlaceholderText('must already exist'), '2')
      if (field === 'endpoint') await user.type(screen.getByPlaceholderText('http://localhost:4443 (emulator)'), 'h')
      if (field === 'mode') await pickMode(user, 'Application Default Credentials', 'Anonymous (emulator)')
      if (field === 'key') fireEvent.change(screen.getByPlaceholderText(KEY_PLACEHOLDER), { target: { value: KEY } })
      release()

      await screen.findByRole('button', { name: /Test Connection/ })
      expect(screen.queryByText('Connection successful')).not.toBeInTheDocument()
    },
  )

  it('create modal: a gcs 400 from the server shows as an alert', async () => {
    const user = userEvent.setup()
    const msg = 'outbound.cloud_auth.gcp.enabled must be true for a store that uses the server identity'
    server.use(http.post('/service/rest/v1/blobstores/:type', () => HttpResponse.json({ error: msg }, { status: 400 })))
    await openCreate(user)
    await user.type(screen.getByPlaceholderText('must already exist'), 'nx-blobs')
    await user.click(screen.getByRole('button', { name: /^Create$/ }))
    expect(await screen.findByRole('alert')).toHaveTextContent(msg)
  })

  it('create modal: json mode without a key shows a local error and sends nothing', async () => {
    const user = userEvent.setup()
    const posts: Body[] = []
    server.use(
      http.post('/service/rest/v1/blobstores/:type', async ({ request }) => {
        posts.push((await request.json()) as Body)
        return HttpResponse.json({})
      }),
    )
    await openCreate(user)
    await user.type(screen.getByPlaceholderText('must already exist'), 'nx-blobs')
    await pickMode(user, 'Application Default Credentials', 'Service account key (JSON)')
    await user.click(screen.getByRole('button', { name: /^Create$/ }))
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Paste a service account key (JSON) or select Application Default Credentials.',
    )
    expect(posts).toHaveLength(0)
  })

  it.each([
    [{ bucket: 'nx-blobs', credentials_json_set: true }, 'Service account key (JSON)'],
    [{ bucket: 'nx-blobs', credentials_json_set: false }, 'Application Default Credentials'],
    [{ bucket: 'nx-blobs' }, 'Application Default Credentials'],
    [{ bucket: 'nx-blobs', credentials_json_set: 'true' }, 'Application Default Credentials'],
    [{ bucket: 'nx-blobs', endpoint: 'http://fake-gcs:4443', anonymous: true }, 'Anonymous (emulator)'],
  ] as [Record<string, unknown>, string][])('detail modal: gcs config %j reads as %s', async (config, label) => {
    await openDetail({ ...gcsStore, config })
    expect(await screen.findByText('Credential')).toBeInTheDocument()
    expect(screen.getByText(label)).toBeInTheDocument()
    expect(screen.getByText('nx-blobs')).toBeInTheDocument()
    expect(screen.getByText((config.endpoint as string) || 'Google Cloud public endpoint')).toBeInTheDocument()
  })

  it('detail modal: a gcs key sent by mistake is never rendered nor preloaded', async () => {
    await openDetail({
      ...gcsStore,
      config: { bucket: 'nx-blobs', credentials_json: MARK, credentials_json_set: true },
    })
    await screen.findByText('Credential')
    expect(document.body.textContent).not.toContain(MARK)
    fireEvent.click(screen.getByRole('button', { name: /Edit Config/i }))
    await screen.findByText('Edit Configuration')
    expect((screen.getByPlaceholderText('unchanged') as HTMLTextAreaElement).value).toBe('')
    expect(screen.queryByDisplayValue(MARK)).not.toBeInTheDocument()
    expect(screen.getByText(/stored — leave blank to keep/)).toBeInTheDocument()
  })

  it('gcs edit: an untouched key is not resent and path is never sent', async () => {
    const puts = capturePut()
    await openDetail(gcsStore, true)
    fireEvent.click(screen.getByRole('button', { name: /^Save$/ }))
    await waitFor(() => expect(puts).toHaveLength(1))
    expect(puts[0].config).toEqual({ bucket: 'nx-blobs', endpoint: '' })
    expect(puts[0].quotaBytes).toBeNull()
  })

  it('gcs edit: a new key is sent', async () => {
    const puts = capturePut()
    await openDetail(gcsStore, true)
    fireEvent.change(screen.getByPlaceholderText('unchanged'), { target: { value: KEY } })
    fireEvent.click(screen.getByRole('button', { name: /^Save$/ }))
    await waitFor(() => expect(puts).toHaveLength(1))
    expect(puts[0].config).toEqual({ bucket: 'nx-blobs', endpoint: '', credentials_json: KEY })
  })

  it('gcs edit: switching json to adc clears the key and keeps bucket and endpoint', async () => {
    const user = userEvent.setup()
    const puts = capturePut()
    await openDetail(
      {
        ...gcsStore,
        config: { bucket: 'nx-blobs', endpoint: 'https://storage.googleapis.com', credentials_json_set: true },
      },
      true,
    )
    await pickMode(user, 'Service account key (JSON)', 'Application Default Credentials')
    expect(screen.queryByPlaceholderText('unchanged')).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /^Save$/ }))
    await waitFor(() => expect(puts).toHaveLength(1))
    expect(puts[0].config).toEqual({
      bucket: 'nx-blobs',
      endpoint: 'https://storage.googleapis.com',
      credentials_json: '',
    })
  })

  it('gcs edit: adc to json without a key is refused locally', async () => {
    const user = userEvent.setup()
    const puts = capturePut()
    await openDetail({ ...gcsStore, config: { bucket: 'nx-blobs' } }, true)
    await pickMode(user, 'Application Default Credentials', 'Service account key (JSON)')
    await user.click(screen.getByRole('button', { name: /^Save$/ }))
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Paste a service account key (JSON) or select Application Default Credentials.',
    )
    expect(puts).toHaveLength(0)

    fireEvent.change(screen.getByPlaceholderText(KEY_PLACEHOLDER), { target: { value: KEY } })
    await user.click(screen.getByRole('button', { name: /^Save$/ }))
    await waitFor(() => expect(puts).toHaveLength(1))
    expect(puts[0].config).toEqual({ bucket: 'nx-blobs', endpoint: '', credentials_json: KEY })
  })

  it('gcs edit: an anonymous store is resent with anonymous true', async () => {
    const puts = capturePut()
    const anon = { bucket: 'nx-blobs', endpoint: 'http://fake-gcs:4443', anonymous: true }
    await openDetail({ ...gcsStore, config: anon }, true)
    expect(screen.getByRole('button', { name: 'Anonymous (emulator)' })).toBeInTheDocument()
    fireEvent.change(screen.getByDisplayValue('nx-blobs'), { target: { value: 'nx-blobs-2' } })
    fireEvent.click(screen.getByRole('button', { name: /^Save$/ }))
    await waitFor(() => expect(puts).toHaveLength(1))
    expect(puts[0].config).toEqual({ ...anon, bucket: 'nx-blobs-2' })
  })

  it('gcs edit: leaving anonymous drops it', async () => {
    const user = userEvent.setup()
    const puts = capturePut()
    await openDetail(
      { ...gcsStore, config: { bucket: 'nx-blobs', endpoint: 'http://fake-gcs:4443', anonymous: true } },
      true,
    )
    await pickMode(user, 'Anonymous (emulator)', 'Application Default Credentials')
    fireEvent.change(screen.getByDisplayValue('http://fake-gcs:4443'), { target: { value: '' } })
    await user.click(screen.getByRole('button', { name: /^Save$/ }))
    await waitFor(() => expect(puts).toHaveLength(1))
    expect(puts[0].config).toEqual({ bucket: 'nx-blobs', endpoint: '' })
  })

  it('gcs edit: a server 400 shows as an alert in the edit form', async () => {
    const msg = 'endpoint: host is not in outbound.cloud_auth.gcp.allowed_hosts'
    server.use(
      http.put('/service/rest/v1/blobstores/:type/:name', () => HttpResponse.json({ error: msg }, { status: 400 })),
    )
    await openDetail(gcsStore, true)
    fireEvent.click(screen.getByRole('button', { name: /^Save$/ }))
    expect(await screen.findByRole('alert')).toHaveTextContent(msg)
    expect(screen.getByText('Edit Configuration')).toBeInTheDocument()
  })

  it('gcs quota: a quota-only change sends no config', async () => {
    const puts = capturePut()
    server.use(http.get('/service/rest/v1/blobstores', () => HttpResponse.json([gcsStore])))
    renderAdmin('blobs')
    await screen.findByText('gcs-blobs')
    fireEvent.click(screen.getByTitle('Edit quota'))
    fireEvent.change(screen.getByPlaceholderText('GB'), { target: { value: '5' } })
    fireEvent.click(screen.getByText('Save'))
    await waitFor(() => expect(puts).toHaveLength(1))
    expect(puts[0]).toEqual({ quotaBytes: 5 * 1024 * 1024 * 1024 })
  })

  it('gcs delete: a 409 from the server shows as an alert', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    const msg = 'blob store is in use by 1 repository'
    server.use(
      http.delete('/service/rest/v1/blobstores/:name', () => HttpResponse.json({ error: msg }, { status: 409 })),
    )
    await openDetail(gcsStore)
    fireEvent.click(await screen.findByRole('button', { name: /^Delete$/ }))
    expect(await screen.findByRole('alert')).toHaveTextContent(msg)
  })

  it('create modal: the gcs endpoint and key fields take the full form width', async () => {
    const user = userEvent.setup()
    await openCreate(user)
    await pickMode(user, 'Application Default Credentials', 'Service account key (JSON)')
    for (const el of [screen.getByPlaceholderText(ENDPOINT_PLACEHOLDER), screen.getByPlaceholderText(KEY_PLACEHOLDER)]) {
      expect(el.style.width).toBe('100%')
      expect(el.style.boxSizing).toBe('border-box')
    }
    // Only gcs: the azure endpoint keeps its layout.
    await user.click(screen.getByRole('button', { name: /Google Cloud Storage/ }))
    await user.click(await screen.findByRole('option', { name: 'Azure Blob Storage' }))
    expect(screen.getByPlaceholderText('https://127.0.0.1:10000/devstoreaccount1').style.width).toBe('')
  })

  it('gcs edit: the endpoint and key fields take the full form width', async () => {
    await openDetail(gcsStore, true)
    for (const el of [screen.getByPlaceholderText(ENDPOINT_PLACEHOLDER), screen.getByPlaceholderText('unchanged')]) {
      expect(el.style.width).toBe('100%')
      expect(el.style.boxSizing).toBe('border-box')
    }
  })

  it('create modal: the local key error clears when the mode or the key changes', async () => {
    const user = userEvent.setup()
    await openCreate(user)
    await user.type(screen.getByPlaceholderText('must already exist'), 'nx-blobs')
    await pickMode(user, 'Application Default Credentials', 'Service account key (JSON)')
    await user.click(screen.getByRole('button', { name: /^Create$/ }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Paste a service account key (JSON)')

    await pickMode(user, 'Service account key (JSON)', 'Application Default Credentials')
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()

    await pickMode(user, 'Application Default Credentials', 'Service account key (JSON)')
    await user.click(screen.getByRole('button', { name: /^Create$/ }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Paste a service account key (JSON)')
    fireEvent.change(screen.getByPlaceholderText(KEY_PLACEHOLDER), { target: { value: KEY } })
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })
})
