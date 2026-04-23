import { useMemo, useState } from 'react'
import type { Device } from '../lib/types'

export function DeviceTable({
  devices,
  onSelect,
}: {
  devices: Device[]
  onSelect: (id: string) => void
}) {
  const [q, setQ] = useState('')
  const [type, setType] = useState<'all' | string>('all')
  const [state, setState] = useState<'all' | Device['state']>('all')
  const [vuln, setVuln] = useState<'all' | Device['vulnerability_status']>('all')

  const filtered = useMemo(() => {
    const query = q.trim().toLowerCase()
    return devices.filter((d) => {
      if (type !== 'all' && (d.device_type || 'unknown') !== type) return false
      if (state !== 'all' && d.state !== state) return false
      if (vuln !== 'all' && d.vulnerability_status !== vuln) return false
      if (!query) return true
      return (
        d.ip.toLowerCase().includes(query) ||
        d.mac.toLowerCase().includes(query) ||
        (d.hostname || '').toLowerCase().includes(query) ||
        (d.vendor || '').toLowerCase().includes(query)
      )
    })
  }, [devices, q, type, state, vuln])

  const types = useMemo(() => {
    const s = new Set<string>()
    for (const d of devices) s.add(d.device_type || 'unknown')
    return ['all', ...Array.from(s).sort()]
  }, [devices])

  return (
    <div className="panel">
      <div className="panelHeader">
        <div className="panelTitle">DEVICES</div>
        <div className="panelHint">{filtered.length}/{devices.length}</div>
      </div>
      <div style={{ padding: '10px 14px', display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        <input
          className="input"
          style={{ flex: '1 1 220px', height: 36, padding: '8px 10px' }}
          placeholder="Search IP / MAC / vendor / hostname…"
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
        <select className="input" style={{ height: 36, padding: '8px 10px' }} value={type} onChange={(e) => setType(e.target.value)}>
          {types.map((t) => (
            <option key={t} value={t}>
              {t === 'all' ? 'TYPE: ALL' : `TYPE: ${t.toUpperCase()}`}
            </option>
          ))}
        </select>
        <select className="input" style={{ height: 36, padding: '8px 10px' }} value={state} onChange={(e) => setState(e.target.value as any)}>
          <option value="all">STATE: ALL</option>
          <option value="healthy">STATE: HEALTHY</option>
          <option value="unknown">STATE: UNKNOWN</option>
          <option value="danger">STATE: DANGER</option>
        </select>
        <select className="input" style={{ height: 36, padding: '8px 10px' }} value={vuln} onChange={(e) => setVuln(e.target.value as any)}>
          <option value="all">VULN: ALL</option>
          <option value="patched">VULN: PATCHED</option>
          <option value="unknown">VULN: UNKNOWN</option>
          <option value="vulnerable">VULN: VULNERABLE</option>
        </select>
      </div>
      <div className="tableWrap">
        <table className="table">
          <thead>
            <tr>
              <th>State</th>
              <th>IP</th>
              <th>MAC</th>
              <th>Type</th>
              <th>Vendor</th>
              <th>Vuln</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((d) => (
              <tr key={d.id} onClick={() => onSelect(d.id)} className="row">
                <td>
                  <span className={`pill pill-${d.state}`}>{d.state.toUpperCase()}</span>
                </td>
                <td className="mono">{d.ip}</td>
                <td className="mono">{d.mac}</td>
                <td className="mono">{(d.device_type || 'unknown').toUpperCase()}</td>
                <td>{d.vendor || '—'}</td>
                <td>
                  <span className={`pill pill-vuln-${d.vulnerability_status}`}>
                    {d.vulnerability_status.toUpperCase()}
                  </span>
                </td>
              </tr>
            ))}
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={6} className="muted" style={{ padding: 12 }}>
                  No devices match your filters.
                </td>
              </tr>
            ) : null}
          </tbody>
        </table>
      </div>
    </div>
  )
}

