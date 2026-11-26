import { describe, it, expect, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { useState } from 'react'
import { GcpAnonymousWarning, UpstreamAuthFields } from './UpstreamAuthFields'
import {
  applyUpstreamAuth,
  GCP_ANONYMOUS_WARNING,
  readUpstreamAuthMode,
  type UpstreamAuthMode,
} from './upstreamAuth'

describe('readUpstreamAuthMode', () => {
  it.each([
    [{ remote_auth: 'gcp' }, 'gcp'],
    [{ remote_auth: 'gcp', remote_username: 'u' }, 'gcp'],
    [{ remote_username: 'deploy' }, 'basic'],
    [{ remote_password_set: true }, 'basic'],
    [{ remote_username: '  ' }, 'none'],
    [{ remote_url: 'https://x' }, 'none'],
    [{ remote_auth: 'aws' }, 'none'],
    [{ remote_auth: 'aws', remote_username: 'u' }, 'basic'],
    [{ remote_auth: 'GCP' }, 'none'],
    [{ remote_password_set: false }, 'none'],
    [null, 'none'],
    [undefined, 'none'],
  ] as [Record<string, unknown> | null | undefined, UpstreamAuthMode][])('%j reads as %s', (cfg, want) => {
    expect(readUpstreamAuthMode(cfg)).toBe(want)
  })
})

describe('applyUpstreamAuth', () => {
  const basic = { remote_url: 'https://x.pkg.dev/p/r', remote_username: 'deploy', remote_password: 'typed', remote_auth: 'aws' }

  it('google sets remote_auth and drops the Basic credentials', () => {
    expect(applyUpstreamAuth(basic, 'gcp', false)).toEqual({ remote_url: 'https://x.pkg.dev/p/r', remote_auth: 'gcp' })
  })

  it('google clears a stored password with an empty string', () => {
    expect(applyUpstreamAuth(basic, 'gcp', true)).toEqual({
      remote_url: 'https://x.pkg.dev/p/r', remote_auth: 'gcp', remote_password: '',
    })
  })

  it('none drops remote_auth and the Basic credentials', () => {
    expect(applyUpstreamAuth(basic, 'none', false)).toEqual({ remote_url: 'https://x.pkg.dev/p/r' })
    expect(applyUpstreamAuth(basic, 'none', true)).toEqual({ remote_url: 'https://x.pkg.dev/p/r', remote_password: '' })
  })

  it('basic only drops remote_auth', () => {
    expect(applyUpstreamAuth(basic, 'basic', true)).toEqual({
      remote_url: 'https://x.pkg.dev/p/r', remote_username: 'deploy', remote_password: 'typed',
    })
  })

  it('leaves its input untouched', () => {
    const input = { ...basic }
    applyUpstreamAuth(input, 'gcp', true)
    expect(input).toEqual(basic)
  })
})

function Harness({ initial, onMode }: { initial: UpstreamAuthMode; onMode?: (m: UpstreamAuthMode) => void }) {
  const [mode, setMode] = useState<UpstreamAuthMode>(initial)
  return (
    <UpstreamAuthFields mode={mode} onModeChange={m => { setMode(m); onMode?.(m) }}>
      <input placeholder="basic-field" />
    </UpstreamAuthFields>
  )
}

describe('UpstreamAuthFields', () => {
  it('keeps the summary text and starts closed in None', async () => {
    const user = userEvent.setup()
    const { container } = render(<Harness initial="none" />)
    const details = container.querySelector('details') as HTMLDetailsElement
    expect(screen.getByText('Upstream authentication (optional)').tagName).toBe('SUMMARY')
    expect(details.open).toBe(false)
    expect(screen.queryByText('Upstream authentication')).not.toBeInTheDocument()

    await user.click(screen.getByText('Upstream authentication (optional)'))
    expect(details.open).toBe(true)
    expect(await screen.findByText('Upstream authentication')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'None' })).toBeInTheDocument()
    expect(screen.queryByPlaceholderText('basic-field')).not.toBeInTheDocument()

    await user.click(screen.getByText('Upstream authentication (optional)'))
    await waitFor(() => expect(screen.queryByText('Upstream authentication')).not.toBeInTheDocument())
  })

  it.each(['basic', 'gcp'] as UpstreamAuthMode[])('starts open in %s', mode => {
    const { container } = render(<Harness initial={mode} />)
    expect((container.querySelector('details') as HTMLDetailsElement).open).toBe(true)
    expect(screen.getByText('Upstream authentication')).toBeInTheDocument()
  })

  it('offers the three modes and shows the Basic fields only for Username and password', async () => {
    const user = userEvent.setup()
    const onMode = vi.fn()
    render(<Harness initial="none" onMode={onMode} />)

    await user.click(screen.getByText('Upstream authentication (optional)'))
    await user.click(await screen.findByRole('button', { name: 'None' }))
    expect(screen.getAllByRole('option').map(o => o.textContent)).toEqual([
      'None', 'Username and password', 'Google Cloud (ADC)',
    ])
    await user.click(screen.getByRole('option', { name: 'Username and password' }))
    expect(onMode).toHaveBeenLastCalledWith('basic')
    expect(screen.getByPlaceholderText('basic-field')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Username and password' }))
    await user.click(screen.getByRole('option', { name: 'Google Cloud (ADC)' }))
    expect(onMode).toHaveBeenLastCalledWith('gcp')
    expect(screen.queryByPlaceholderText('basic-field')).not.toBeInTheDocument()
    expect(screen.getByText(/Application Default Credentials/)).toBeInTheDocument()
  })

  it('does not collapse under the user when None is picked', async () => {
    const user = userEvent.setup()
    const { container } = render(<Harness initial="gcp" />)
    await user.click(screen.getByRole('button', { name: 'Google Cloud (ADC)' }))
    await user.click(screen.getByRole('option', { name: 'None' }))
    expect((container.querySelector('details') as HTMLDetailsElement).open).toBe(true)
    expect(screen.getByText('No credentials are sent to the remote registry.')).toBeInTheDocument()
  })
})

describe('GcpAnonymousWarning', () => {
  it('shows only for Google Cloud with anonymous access', () => {
    const { rerender } = render(<GcpAnonymousWarning mode="gcp" allowAnonymous />)
    expect(screen.getByRole('note')).toHaveTextContent(GCP_ANONYMOUS_WARNING)
    rerender(<GcpAnonymousWarning mode="gcp" allowAnonymous={false} />)
    expect(screen.queryByRole('note')).not.toBeInTheDocument()
    rerender(<GcpAnonymousWarning mode="basic" allowAnonymous />)
    expect(screen.queryByRole('note')).not.toBeInTheDocument()
  })
})
