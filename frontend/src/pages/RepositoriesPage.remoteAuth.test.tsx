import { describe, it, expect, beforeEach } from 'vitest'
import { screen, waitFor, within, fireEvent } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from '@/test/msw/http'
import RepositoriesPage from './RepositoriesPage'
import { renderWithProviders, seedAuthAsAdmin } from '@/test/renderUtils'
import { server } from '@/test/msw/server'
import { fixtures } from '@/test/fixtures'
import { GCP_ANONYMOUS_WARNING } from '@/components/upstreamAuth'

// Upstream authentication mode of a proxy (proxyConfig.remote_auth): None,
// Username and password (remote_username/remote_password) or Google Cloud
// (ADC). The selector lives inside the "Upstream authentication (optional)"
// section of the create wizard and of the settings modal.

const SUMMARY = 'Upstream authentication (optional)'
const GCP = 'Google Cloud (ADC)'
const BASIC = 'Username and password'

const gcpProxy = fixtures.repository({
  id: 'g1', name: 'gar-proxy', format: 'maven2', type: 'proxy', online: true,
  proxyConfig: { remote_url: 'https://europe-west1-maven.pkg.dev/p/r', remote_auth: 'gcp' },
})
const awsProxy = fixtures.repository({
  id: 'a1', name: 'aws-proxy', format: 'raw', type: 'proxy', online: true,
  proxyConfig: { remote_url: 'https://example.com/', remote_auth: 'aws', keep_me: 'x' },
})
const basicProxy = fixtures.repository({
  id: 'b1', name: 'basic-proxy', format: 'npm', type: 'proxy', online: true,
  proxyConfig: {
    remote_url: 'https://npm.example.com/',
    remote_username: 'deploy',
    remote_password_set: true,
    proxy_username: 'svc',
    proxy_password_set: true,
  },
})
const plainProxy = fixtures.repository({
  id: 'p1', name: 'plain-proxy', format: 'raw', type: 'proxy', online: true,
  proxyConfig: { remote_url: 'https://example.com/' },
})

function seed(list = [gcpProxy, awsProxy, basicProxy, plainProxy]) {
  server.use(
    http.get('/service/rest/v1/repositories', () => HttpResponse.json(list)),
    http.get('/service/rest/v1/blobstores', () =>
      HttpResponse.json([{ id: 'bs-1', name: 'default', type: 'file', quotaBytes: null, usedBytes: 0 }])),
    http.get('/service/rest/v1/cleanup-policies', () => HttpResponse.json([])),
    http.get('/service/rest/v1/routing-rules', () => HttpResponse.json([])),
    http.get('/api/v1/repositories/:name/quota', () =>
      HttpResponse.json({ usedBytes: 1, quotaBytes: null, percentUsed: null })),
  )
}

async function openSettingsFor(name: string) {
  const label = await screen.findByText(name)
  const row = label.closest('div[tabindex]') as HTMLElement
  fireEvent.click(within(row).getByTitle('Settings'))
  await screen.findByText('Repository settings')
}

function capture(method: 'post' | 'put', status = 200, error = '') {
  const seen: { body: Record<string, unknown> | null } = { body: null }
  const path = method === 'post'
    ? '/service/rest/v1/repositories/:format/:type'
    : '/service/rest/v1/repositories/:format/:type/:name'
  server.use(
    http[method](path, async ({ request }) => {
      seen.body = (await request.json()) as Record<string, unknown>
      if (error) return HttpResponse.json({ error }, { status })
      return HttpResponse.json(fixtures.repository(), { status: method === 'post' ? 201 : status })
    }),
  )
  return seen
}

/** The upstream-authentication <details> section. */
function section(): HTMLDetailsElement {
  return screen.getByText(SUMMARY).closest('details') as HTMLDetailsElement
}

/** Opens the section if it is closed, then picks `to` in the mode selector. */
async function pickMode(user: ReturnType<typeof userEvent.setup>, from: string, to: string) {
  if (!section().open) await user.click(screen.getByText(SUMMARY))
  await user.click(await within(section()).findByRole('button', { name: from }))
  await user.click(await screen.findByRole('option', { name: to }))
}

function proxyConfigOf(seen: { body: Record<string, unknown> | null }) {
  return (seen.body! as { proxyConfig?: Record<string, unknown> }).proxyConfig ?? {}
}

function expectNoSetMarkers(pc: Record<string, unknown>) {
  expect(Object.keys(pc).filter(k => k.endsWith('_set'))).toEqual([])
}

async function saveSettings() {
  const form = document.querySelector('form') as HTMLFormElement
  fireEvent.click(within(form).getByRole('button', { name: /^Save$/ }))
}

/** Walks the wizard to step 2 for a maven2 proxy and names it. */
async function startProxyWizard(user: ReturnType<typeof userEvent.setup>) {
  renderWithProviders(<RepositoriesPage />)
  await screen.findByText('gar-proxy')
  await user.click(screen.getByRole('button', { name: /Create Repository/ }))
  await screen.findByText('Step 1 of 3')
  await user.click(screen.getByText(/^Hosted — /))
  await user.click(await screen.findByText(/^Proxy — /))
  await user.click(screen.getByRole('button', { name: /Next/ }))
  await screen.findByText('Step 2 of 3')
  await user.type(screen.getByPlaceholderText('my-repo'), 'gar-new')
}

describe('RepositoriesPage — upstream authentication mode', () => {
  beforeEach(() => {
    seedAuthAsAdmin()
    seed()
  })

  it('creates a Google Cloud proxy without Basic credentials', async () => {
    const user = userEvent.setup()
    const seen = capture('post')
    await startProxyWizard(user)

    expect(screen.getByText(SUMMARY).tagName).toBe('SUMMARY')
    expect(section().open).toBe(false)
    await user.click(screen.getByText(SUMMARY))
    await user.click(await within(section()).findByRole('button', { name: 'None' }))
    expect(screen.getAllByRole('option').map(o => o.textContent)).toEqual(['None', BASIC, GCP])
    await user.click(screen.getByRole('option', { name: GCP }))
    expect(within(section()).queryByPlaceholderText('Optional')).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /Next/ }))
    await screen.findByText('Step 3 of 3')
    expect(screen.queryByText(GCP_ANONYMOUS_WARNING)).not.toBeInTheDocument()
    await user.click(screen.getByRole('checkbox', { name: /Allow unauthenticated read access/ }))
    expect(screen.getByText(GCP_ANONYMOUS_WARNING)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /^Create$/ }))

    await waitFor(() => expect(seen.body).toBeTruthy())
    expect(proxyConfigOf(seen)).toEqual({ remote_url: 'https://repo1.maven.org/maven2/', remote_auth: 'gcp' })
    expect(seen.body!.allowAnonymous).toBe(true)
  })

  it('shows the Basic fields only in Username and password while creating', async () => {
    const user = userEvent.setup()
    const seen = capture('post')
    await startProxyWizard(user)

    await pickMode(user, 'None', BASIC)
    const [username, password] = within(section()).getAllByPlaceholderText('Optional')
    await user.type(username, 'deploy')
    await user.type(password, 'secret')
    await pickMode(user, BASIC, 'None')
    expect(within(section()).queryByPlaceholderText('Optional')).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /Next/ }))
    await screen.findByText('Step 3 of 3')
    await user.click(screen.getByRole('button', { name: /^Create$/ }))
    await waitFor(() => expect(seen.body).toBeTruthy())
    expect(proxyConfigOf(seen)).toEqual({ remote_url: 'https://repo1.maven.org/maven2/' })
  })

  it('creates a Basic proxy with the same body as before', async () => {
    const user = userEvent.setup()
    const seen = capture('post')
    await startProxyWizard(user)

    await pickMode(user, 'None', BASIC)
    const [username, password] = within(section()).getAllByPlaceholderText('Optional')
    await user.type(username, 'deploy')
    await user.type(password, 'secret')
    await user.click(screen.getByRole('button', { name: /Next/ }))
    await screen.findByText('Step 3 of 3')
    await user.click(screen.getByRole('checkbox', { name: /Allow unauthenticated read access/ }))
    expect(screen.queryByText(GCP_ANONYMOUS_WARNING)).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /^Create$/ }))
    await waitFor(() => expect(seen.body).toBeTruthy())
    expect(proxyConfigOf(seen)).toEqual({
      remote_url: 'https://repo1.maven.org/maven2/', remote_username: 'deploy', remote_password: 'secret',
    })
  })

  it('shows the server 400 in the create wizard', async () => {
    const user = userEvent.setup()
    const msg = 'invalid input: proxyConfig.remote_auth "gcp" requires outbound.cloud_auth.gcp.enabled=true in the server configuration'
    capture('post', 400, msg)
    await startProxyWizard(user)
    await pickMode(user, 'None', GCP)
    await user.click(screen.getByRole('button', { name: /Next/ }))
    await screen.findByText('Step 3 of 3')
    await user.click(screen.getByRole('button', { name: /^Create$/ }))
    expect(await screen.findByText(msg)).toBeInTheDocument()
  })

  it('opens a Google Cloud proxy in Google mode and keeps it on save', async () => {
    const seen = capture('put')
    renderWithProviders(<RepositoriesPage />)
    await openSettingsFor('gar-proxy')

    expect(section().open).toBe(true)
    expect(within(section()).getByRole('button', { name: GCP })).toBeInTheDocument()
    expect(within(section()).queryByPlaceholderText('Leave blank to keep current')).not.toBeInTheDocument()

    await saveSettings()
    await waitFor(() => expect(seen.body).toBeTruthy())
    const pc = proxyConfigOf(seen)
    expect(pc).toEqual({ remote_url: 'https://europe-west1-maven.pkg.dev/p/r', remote_auth: 'gcp' })
    expectNoSetMarkers(pc)
  })

  it('switches modes while editing', async () => {
    const user = userEvent.setup()
    const seen = capture('put')
    renderWithProviders(<RepositoriesPage />)
    await openSettingsFor('gar-proxy')

    await pickMode(user, GCP, BASIC)
    expect(within(section()).getByPlaceholderText('Leave blank to keep current')).toBeInTheDocument()
    await pickMode(user, BASIC, 'None')
    expect(within(section()).queryByPlaceholderText('Leave blank to keep current')).not.toBeInTheDocument()

    await saveSettings()
    await waitFor(() => expect(seen.body).toBeTruthy())
    expect(proxyConfigOf(seen)).toEqual({ remote_url: 'https://europe-west1-maven.pkg.dev/p/r' })
  })

  it('opens an unknown remote_auth as None and drops it on save', async () => {
    const user = userEvent.setup()
    const seen = capture('put')
    renderWithProviders(<RepositoriesPage />)
    await openSettingsFor('aws-proxy')

    expect(section().open).toBe(false)
    await user.click(screen.getByText(SUMMARY))
    expect(await within(section()).findByRole('button', { name: 'None' })).toBeInTheDocument()
    await saveSettings()
    await waitFor(() => expect(seen.body).toBeTruthy())
    const pc = proxyConfigOf(seen)
    expect(pc).not.toHaveProperty('remote_auth')
    expect(pc).toEqual({ remote_url: 'https://example.com/', keep_me: 'x' })
  })

  it('moving from Basic to Google clears the stored password and the username', async () => {
    const user = userEvent.setup()
    const seen = capture('put')
    renderWithProviders(<RepositoriesPage />)
    await openSettingsFor('basic-proxy')

    expect(section().open).toBe(true)
    expect(within(section()).getByDisplayValue('deploy')).toBeInTheDocument()
    await pickMode(user, BASIC, GCP)
    await saveSettings()
    await waitFor(() => expect(seen.body).toBeTruthy())
    const pc = proxyConfigOf(seen)
    expect(pc.remote_auth).toBe('gcp')
    expect(pc.remote_password).toBe('')
    expect(pc).not.toHaveProperty('remote_username')
    expect(pc.proxy_username).toBe('svc')
    expect(pc).not.toHaveProperty('proxy_password')
    expectNoSetMarkers(pc)
  })

  it('moving from Basic to None clears the stored password and the username', async () => {
    const user = userEvent.setup()
    const seen = capture('put')
    renderWithProviders(<RepositoriesPage />)
    await openSettingsFor('basic-proxy')

    await pickMode(user, BASIC, 'None')
    await saveSettings()
    await waitFor(() => expect(seen.body).toBeTruthy())
    const pc = proxyConfigOf(seen)
    expect(pc).not.toHaveProperty('remote_auth')
    expect(pc.remote_password).toBe('')
    expect(pc).not.toHaveProperty('remote_username')
    expectNoSetMarkers(pc)
  })

  it('keeps Basic as it was when the mode is not changed', async () => {
    const seen = capture('put')
    renderWithProviders(<RepositoriesPage />)
    await openSettingsFor('basic-proxy')
    await saveSettings()
    await waitFor(() => expect(seen.body).toBeTruthy())
    expect(proxyConfigOf(seen)).toEqual({
      remote_url: 'https://npm.example.com/', remote_username: 'deploy', proxy_username: 'svc',
    })
  })

  it('sends the same body as before for a proxy without credentials', async () => {
    const seen = capture('put')
    renderWithProviders(<RepositoriesPage />)
    await openSettingsFor('plain-proxy')
    expect(section().open).toBe(false)
    await saveSettings()
    await waitFor(() => expect(seen.body).toBeTruthy())
    expect(proxyConfigOf(seen)).toEqual({ remote_url: 'https://example.com/' })
  })

  it('shows the server 400 in the settings form', async () => {
    const user = userEvent.setup()
    const msg = 'invalid input: proxyConfig.remote_url is not allowed for remote_auth "gcp": host is not in outbound.cloud_auth.gcp.allowed_hosts'
    capture('put', 400, msg)
    renderWithProviders(<RepositoriesPage />)
    await openSettingsFor('plain-proxy')
    await pickMode(user, 'None', GCP)
    await saveSettings()
    expect(await screen.findByText(msg)).toBeInTheDocument()
  })

  it('warns when a Google Cloud proxy allows anonymous access', async () => {
    const user = userEvent.setup()
    renderWithProviders(<RepositoriesPage />)
    await openSettingsFor('gar-proxy')

    const anonymous = screen.getByRole('checkbox', { name: /Allow unauthenticated read access/ })
    expect(screen.queryByText(GCP_ANONYMOUS_WARNING)).not.toBeInTheDocument()
    await user.click(anonymous)
    expect(screen.getByText(GCP_ANONYMOUS_WARNING)).toBeInTheDocument()
    await pickMode(user, GCP, 'None')
    expect(screen.queryByText(GCP_ANONYMOUS_WARNING)).not.toBeInTheDocument()
  })
})
