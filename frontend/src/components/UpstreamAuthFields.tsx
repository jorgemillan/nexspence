import { useState, type CSSProperties, type ReactNode } from 'react'
import { Select } from './Select'
import {
  GCP_ANONYMOUS_WARNING,
  UPSTREAM_AUTH_HINTS,
  UPSTREAM_AUTH_OPTIONS,
  type UpstreamAuthMode,
} from './upstreamAuth'

/**
 * The "Upstream authentication (optional)" section of the proxy forms: a mode
 * selector, with the Basic fields (children) shown only for "Username and
 * password". It starts open when the repository already authenticates. Its
 * content is rendered only while open, so a closed section adds no second
 * "None" next to the routing rule selector of the same form.
 */
export function UpstreamAuthFields({
  mode,
  onModeChange,
  rowClassName,
  hintClassName,
  labelStyle,
  children,
}: {
  mode: UpstreamAuthMode
  onModeChange: (mode: UpstreamAuthMode) => void
  rowClassName?: string
  hintClassName?: string
  labelStyle?: CSSProperties
  children?: ReactNode
}) {
  const [open, setOpen] = useState(mode !== 'none')
  return (
    <details className={rowClassName} open={open} onToggle={e => setOpen(e.currentTarget.open)}>
      <summary style={{ cursor: 'pointer', ...labelStyle }}>Upstream authentication (optional)</summary>
      {open && (
        <>
          <div className={rowClassName}>
            <label style={labelStyle}>Upstream authentication</label>
            <Select
              options={UPSTREAM_AUTH_OPTIONS}
              value={mode}
              onChange={v => onModeChange(v as UpstreamAuthMode)}
            />
            <span className={hintClassName}>{UPSTREAM_AUTH_HINTS[mode]}</span>
          </div>
          {mode === 'basic' && children}
        </>
      )}
    </details>
  )
}

/**
 * Warns that a Google Cloud proxy open to anonymous readers serves them what
 * the server's identity can read upstream. Renders nothing otherwise.
 */
export function GcpAnonymousWarning({ mode, allowAnonymous, className }: {
  mode: UpstreamAuthMode
  allowAnonymous: boolean
  className?: string
}) {
  if (mode !== 'gcp' || !allowAnonymous) return null
  return (
    <span className={className} role="note" style={{ color: 'var(--holo-c-amber)' }}>
      {GCP_ANONYMOUS_WARNING}
    </span>
  )
}
