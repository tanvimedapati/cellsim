import { useEffect, useMemo, useRef, useState } from 'react'

const KEY = 'cellsim.session'
export const session = () => JSON.parse(localStorage.getItem(KEY) || 'null')
export const signOut = () => { localStorage.removeItem(KEY); location.reload() }

export async function api(path, opts = {}) {
  const s = session()
  const r = await fetch('/api' + path, {
    ...opts,
    headers: { 'content-type': 'application/json', ...(s ? { authorization: 'Bearer ' + s.token } : {}) },
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  })
  if (r.status === 401 || r.status === 403) { if (s && path !== '/login') signOut(); throw new Error('Not allowed') }
  if (r.status === 404) throw new Error('Not found')
  if (!r.ok) throw new Error('Server error ' + r.status)
  return r.json()
}

export function useData(path, every = 5000) {
  const [state, set] = useState({ data: null, error: null, at: null })
  useEffect(() => {
    let live = true
    set(p => ({ ...p, data: null }))
    const load = () => api(path).then(
      d => live && set({ data: d, error: null, at: new Date() }),
      e => live && set(p => ({ ...p, error: e.message })))
    load()
    const t = every && setInterval(load, every)
    return () => { live = false; t && clearInterval(t) }
  }, [path, every])
  return state
}

export function usePaged(path, params = {}, every = 10000) {
  const [offset, setOffset] = useState(0)
  const key = JSON.stringify(params)
  useEffect(() => setOffset(0), [key])
  const qs = new URLSearchParams({ ...params, offset }).toString()
  const s = useData(path + '?' + qs, every)
  return { ...s, offset, setOffset }
}

export const n = v => (v == null ? '-' : Number(v).toLocaleString())
const compact = v => Math.abs(v) >= 1e6 ? +(v / 1e6).toFixed(2) + 'M' : Math.abs(v) >= 1e3 ? +(v / 1e3).toFixed(2) + 'k' : +v.toFixed(Math.abs(v) < 10 ? 2 : 0) + ''
export const ago = v => {
  if (!v) return 'never'
  const s = Math.max(0, (Date.now() - new Date(v).getTime()) / 1000)
  return s < 90 ? Math.round(s) + ' s ago' : s < 5400 ? Math.round(s / 60) + ' min ago' : s < 129600 ? Math.round(s / 3600) + ' h ago' : Math.round(s / 86400) + ' d ago'
}
const clock = (t, long) => {
  const d = new Date(t * 1000)
  const h = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
  return long ? d.toLocaleDateString([], { day: '2-digit', month: 'short' }) + ' ' + h : h
}

export function Login({ title, console: which, need, onDone }) {
  const [f, setF] = useState({ user: '', password: '' })
  const [err, setErr] = useState('')
  const go = async e => {
    e.preventDefault()
    try {
      const s = await api('/login', { method: 'POST', body: { ...f, console: which } })
      if (need && s.role !== need) return setErr('This account cannot open this console')
      localStorage.setItem(KEY, JSON.stringify(s))
      onDone(s)
    } catch { setErr('Wrong user or password') }
  }
  return (
    <div className="gate">
      <div className="gate-art"><b>1DOME</b><span>{title}</span></div>
      <form className="login" onSubmit={go}>
        <h1>Sign in</h1>
        <label>User<input value={f.user} onChange={e => setF({ ...f, user: e.target.value })} autoFocus /></label>
        <label>Password<input type="password" value={f.password} onChange={e => setF({ ...f, password: e.target.value })} /></label>
        <button>Continue</button>
        {err && <p className="err">{err}</p>}
      </form>
    </div>
  )
}

export function Shell({ product, tabs, who, tab, setTab, children, title }) {
  const [now, setNow] = useState(new Date())
  useEffect(() => { const t = setInterval(() => setNow(new Date()), 1000); return () => clearInterval(t) }, [])
  return (
    <div className="page">
      <header>
        <div className="brand"><b>1DOME</b><span>{product}</span></div>
        <nav>{tabs.map(t => <a key={t} className={t === tab ? 'on' : ''} onClick={() => setTab(t)}>{t}</a>)}</nav>
        <div className="user"><span>{who.name}</span><a onClick={signOut}>Sign out</a></div>
      </header>
      <div className="title"><h1>{title || tab}</h1><time>{now.toLocaleDateString([], { weekday: 'long', day: 'numeric', month: 'long' })} · {now.toLocaleTimeString()}</time></div>
      <main>{children}</main>
    </div>
  )
}

export const Strip = ({ items }) => <div className="strip">{items.map(([k, v, sub]) =>
  <div key={k}><small>{k}</small><b>{v}</b><span>{sub || ' '}</span></div>)}</div>

export const Badge = ({ ok, yes = 'Up', no = 'Down' }) => <span className={'badge ' + (ok ? 'on' : 'off')}>{ok ? yes : no}</span>
export const Section = ({ title, note, children, right }) => <section><h3><span>{title}</span>{right}</h3>{note && <p className="note">{note}</p>}{children}</section>
export const Grid = ({ children, cols = 2 }) => <div className={'grid g' + cols}>{children}</div>
export const Empty = ({ text = 'Loading' }) => <p className="muted">{text}</p>

export function Table({ cols, rows, empty = 'Nothing to show' }) {
  if (!rows || !rows.length) return <p className="muted">{empty}</p>
  return <table><thead><tr>{cols.map(c => <th key={c[0]}>{c[0]}</th>)}</tr></thead>
    <tbody>{rows.map((r, i) => <tr key={i}>{cols.map(c => <td key={c[0]}>{c[1](r)}</td>)}</tr>)}</tbody></table>
}

export function Pager({ page, offset, setOffset }) {
  if (!page) return null
  const { total, limit } = page
  const pages = Math.max(1, Math.ceil(total / limit)), cur = Math.floor(offset / limit) + 1
  const go = p => setOffset((Math.min(pages, Math.max(1, p)) - 1) * limit)
  return <div className="pager">
    <span>{total ? n(offset + 1) + ' to ' + n(Math.min(total, offset + limit)) : '0'} of {n(total)}</span>
    <button disabled={cur <= 1} onClick={() => go(1)}>First</button>
    <button disabled={cur <= 1} onClick={() => go(cur - 1)}>Previous</button>
    <span>Page <input type="number" min="1" max={pages} value={cur} onChange={e => go(+e.target.value || 1)} /> of {n(pages)}</span>
    <button disabled={cur >= pages} onClick={() => go(cur + 1)}>Next</button>
    <button disabled={cur >= pages} onClick={() => go(pages)}>Last</button>
  </div>
}

export function PagedTable({ path, params, cols, empty }) {
  const { data, error, offset, setOffset } = usePaged(path, params)
  if (!data) return <Empty text={error || 'Loading'} />
  return <><Table cols={cols} rows={data.rows} empty={empty} /><Pager page={data} offset={offset} setOffset={setOffset} /></>
}

const FILLS = ['#000', '#8a8a8a', '#cfcfcf', '#4a4a4a']
export function Bars({ items, names, unit = '', max }) {
  const parts = it => it.parts || [it.value]
  const top = max || Math.max(1, ...items.map(it => parts(it).reduce((a, b) => a + b, 0)))
  const step = niceStep(top / 4), ticks = []
  for (let v = 0; v <= top + 1e-9; v += step) ticks.push(v)
  const axis = ticks[ticks.length - 1] || top
  if (!items.length) return <Empty text="No data" />
  return <div className="bars">
    {items.map(it => <div className="barrow" key={it.label}>
      <span className="bl">{it.label}</span>
      <div className="bt">{parts(it).map((v, i) => <i key={i} style={{ width: (100 * v) / axis + '%', background: FILLS[i % FILLS.length] }} title={(names?.[i] || '') + ' ' + v} />)}</div>
      <span className="bv">{parts(it).length > 1 ? parts(it).map((v, i) => n(v) + (names?.[i] ? ' ' + names[i].toLowerCase() : '')).join(' · ') : n(parts(it)[0])}</span></div>)}
    <div className="barrow axis"><span className="bl" /><div className="bt ticks">{ticks.map(t => <em key={t} style={{ left: (100 * t) / axis + '%' }}>{compact(t)}</em>)}</div><span className="bv">{unit}</span></div>
    {names && <div className="legend">{names.map((m, i) => <span key={m}><i style={{ background: FILLS[i % FILLS.length] }} />{m}</span>)}</div>}
  </div>
}

function niceStep(raw) {
  if (!(raw > 0)) return 1
  const p = Math.pow(10, Math.floor(Math.log10(raw))), f = raw / p
  return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * p
}

const SPANS = [['5 min', 300], ['15 min', 900], ['1 hour', 3600], ['3 hours', 10800], ['6 hours', 21600], ['24 hours', 86400]]

export function useScope(loadSecs = 21600) {
  const [span, setSpan] = useState(3600)
  const [endT, setEndT] = useState(null)
  const [now, setNow] = useState(() => Math.floor(Date.now() / 1000))
  useEffect(() => { const t = setInterval(() => setNow(Math.floor(Date.now() / 1000)), 5000); return () => clearInterval(t) }, [])
  const lo = now - loadSecs
  const sp = Math.min(span, loadSecs)
  const to = endT == null ? now : Math.min(Math.max(endT, lo + sp), now)
  const setEnd = t => setEndT(t >= now - 5 ? null : Math.max(t, lo + sp))
  return { from: to - sp, to, span: sp, lo, now, live: endT == null, setSpan, setEnd, pan: dt => setEnd(to + dt), goLive: () => setEndT(null), loadSecs }
}

export function ScopeBar({ scope }) {
  const long = scope.span > 72000
  return <div className="scope">
    <div>{SPANS.filter(s => s[1] <= scope.loadSecs).map(([l, s]) => <button key={l} className={scope.span === s ? 'sel' : ''} onClick={() => scope.setSpan(s)}>{l}</button>)}</div>
    <div className="slide"><small>{clock(scope.lo, true)}</small>
      <input type="range" min={scope.lo + scope.span} max={scope.now} value={scope.to} onChange={e => scope.setEnd(+e.target.value)} />
      <small>now</small></div>
    <div><span className="range">{clock(scope.from, long)} to {clock(scope.to, long)}</span><button className={scope.live ? 'sel' : ''} onClick={scope.goLive}>{scope.live ? 'Live' : 'Go live'}</button></div>
  </div>
}

export function useSeries(base, ids, scope, extra = '', every = 10000) {
  const { data, error } = useData(`${base}/series?ids=${ids.join(',')}&secs=${scope.loadSecs}${extra}`, every)
  const by = useMemo(() => Object.fromEntries((data?.panels || []).map(p => [p.id, p])), [data])
  return { panels: by, error, ready: !!data }
}

export function useEvents(base, scope, extra = '', every = 15000) {
  const { data } = useData(`${base}/events?secs=${scope.loadSecs}${extra}`, every)
  return useMemo(() => {
    if (!data) return null
    const b = data.bucket, names = [...new Set(data.rows.map(r => r.event))].sort()
    const first = data.now - data.secs, last = data.now
    const at = {}
    data.rows.forEach(r => { (at[r.event] ||= {})[r.ts] = r.n })
    const mk = ev => { const pts = []; for (let t = Math.floor(first / b) * b; t <= last; t += b) pts.push([t, at[ev]?.[t] || 0]); return { name: ev, points: pts } }
    return { step: b, names, series: Object.fromEntries(names.map(e => [e, mk(e)])) }
  }, [data])
}

const DASH = ['', '7 4', '2 3', '10 3 2 3', '1 5']
const INK = ['#000', '#000', '#555', '#888', '#aaa']

export function TimeChart({ title, unit, series, scope, kind = 'line', height = 230, note }) {
  const box = useRef(null)
  const [w, setW] = useState(600)
  const [hover, setHover] = useState(null)
  const drag = useRef(null)
  useEffect(() => {
    if (!box.current) return
    const ro = new ResizeObserver(([e]) => setW(Math.max(280, e.contentRect.width)))
    ro.observe(box.current)
    return () => ro.disconnect()
  }, [])
  const L = 58, R = 14, T = 10, B = 40, pw = w - L - R, ph = height - T - B
  const { from, to } = scope
  const list = useMemo(() => (series || []).map(s => ({ ...s, vis: s.points.filter(p => p[0] >= from - 3600 && p[0] <= to + 3600) }))
    .sort((a, b) => Math.max(0, ...b.vis.map(p => p[1])) - Math.max(0, ...a.vis.map(p => p[1]))).slice(0, 5), [series, from, to])
  const inWin = s => s.vis.filter(p => p[0] >= from && p[0] <= to)
  const top = Math.max(0, ...list.flatMap(s => inWin(s).map(p => p[1])))
  const step = niceStep((top || 1) / 4), yMax = Math.max(step, Math.ceil(top / step) * step)
  const yt = []; for (let v = 0; v <= yMax + 1e-9; v += step) yt.push(v)
  const X = t => L + ((t - from) / (to - from)) * pw, Y = v => T + ph - (v / yMax) * ph
  const span = to - from
  const xs = [60, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200].find(s => span / s <= 7) || 43200
  const xt = []; for (let t = Math.ceil(from / xs) * xs; t <= to; t += xs) xt.push(t)
  const long = span > 72000
  const any = list.some(s => inWin(s).length)
  const onMove = e => {
    const r = box.current.getBoundingClientRect(), px = e.clientX - r.left
    if (drag.current) { scope.pan(-((e.clientX - drag.current) / pw) * span); drag.current = e.clientX; return }
    setHover(px >= L && px <= w - R ? from + ((px - L) / pw) * span : null)
  }
  const pick = (s, t) => { let best = null; for (const p of inWin(s)) if (!best || Math.abs(p[0] - t) < Math.abs(best[0] - t)) best = p; return best }
  const bw = Math.max(1, pw / Math.max(1, span / (list[0]?.vis[1] ? list[0].vis[1][0] - list[0].vis[0][0] : 30)) - 1)
  return <div className="chart">
    <div className="chead"><b>{title}</b>{note && <small>{note}</small>}</div>
    <div ref={box} className="cbox" onMouseMove={onMove} onMouseLeave={() => { setHover(null); drag.current = null }}
      onMouseDown={e => { drag.current = e.clientX; e.preventDefault() }} onMouseUp={() => { drag.current = null }}>
      <svg width={w} height={height}>
        {yt.map(v => <g key={v}><line x1={L} x2={w - R} y1={Y(v)} y2={Y(v)} className="grid" /><text x={L - 8} y={Y(v) + 4} textAnchor="end">{compact(v)}</text></g>)}
        {xt.map(t => <g key={t}><line x1={X(t)} x2={X(t)} y1={T} y2={T + ph} className="grid v" /><text x={X(t)} y={T + ph + 16} textAnchor="middle">{clock(t, long)}</text></g>)}
        <line x1={L} x2={L} y1={T} y2={T + ph} className="axis" /><line x1={L} x2={w - R} y1={T + ph} y2={T + ph} className="axis" />
        <text className="unit" transform={`translate(12 ${T + ph / 2}) rotate(-90)`} textAnchor="middle">{unit}</text>
        <text className="unit" x={L + pw / 2} y={height - 6} textAnchor="middle">Time (local)</text>
        <clipPath id={'c' + title.replace(/\W/g, '')}><rect x={L} y={T} width={pw} height={ph} /></clipPath>
        <g clipPath={`url(#c${title.replace(/\W/g, '')})`}>
          {list.map((s, i) => {
            const pts = s.vis
            if (kind === 'bars') return pts.map(p => <rect key={p[0]} x={X(p[0]) - bw / 2} width={bw} y={Y(p[1])} height={Math.max(0, T + ph - Y(p[1]))} fill={INK[i]} opacity={i ? 0.5 : 1} />)
            const d = pts.map(p => `${X(p[0])},${Y(p[1])}`).join(' ')
            return <g key={s.name}>
              {kind === 'area' && i === 0 && pts.length > 1 && <polygon points={`${X(pts[0][0])},${T + ph} ${d} ${X(pts[pts.length - 1][0])},${T + ph}`} fill="#000" opacity="0.08" />}
              <polyline points={d} fill="none" stroke={INK[i]} strokeWidth={i ? 1.6 : 2} strokeDasharray={DASH[i]} strokeLinejoin="round" />
            </g>
          })}
        </g>
        {hover != null && <line x1={X(hover)} x2={X(hover)} y1={T} y2={T + ph} className="cross" />}
      </svg>
      {!any && <div className="nodata">No data in this window</div>}
      {hover != null && any && <div className="tip" style={{ left: Math.min(X(hover) + 12, w - 190), top: T + 6 }}>
        <b>{clock(hover, true)}</b>
        {list.map((s, i) => { const p = pick(s, hover); return p && <div key={s.name}><i style={{ borderTop: `2px ${DASH[i] ? 'dashed' : 'solid'} ${INK[i]}` }} />{s.name}<span>{compact(p[1])} {unit}</span></div> })}
      </div>}
    </div>
    {list.length > 0 && <div className="legend">{list.map((s, i) => <span key={s.name}><i style={{ borderTop: `${kind === 'bars' ? 6 : 2}px ${DASH[i] && kind !== 'bars' ? 'dashed' : 'solid'} ${INK[i]}`, opacity: kind === 'bars' && i ? .5 : 1 }} />{s.name}</span>)}</div>}
  </div>
}

export function PanelChart({ panels, id, scope, kind, height, title }) {
  const p = panels[id]
  if (!p) return <div className="chart"><div className="chead"><b>{title || id}</b></div><Empty text="Loading" /></div>
  return <TimeChart title={title || p.title} unit={p.unit} series={p.series} scope={scope} kind={kind} height={height} />
}

export function EventChart({ events, names, scope, title, unit = 'events per interval', kind = 'bars' }) {
  if (!events) return <div className="chart"><div className="chead"><b>{title}</b></div><Empty /></div>
  const list = (names || events.names).filter(k => events.series[k]).map(k => events.series[k])
  return <TimeChart title={title} unit={unit} series={list} scope={scope} kind={kind} note={'bucket ' + events.step + ' s'} />
}

export const post = (path, body) => api(path, { method: 'POST', body })
export const del = path => api(path, { method: 'DELETE' })

export function Notice({ note }) {
  if (!note) return null
  return <p className={'notice' + (note.bad ? ' bad' : '')}>{note.text}</p>
}

export function CellPick({ cells, value, onChange, all = true }) {
  return <label className="pick">Cell <select value={value} onChange={e => onChange(e.target.value)}>
    {all && <option value="all">All cells</option>}{(cells || []).map(c => <option key={c} value={c}>{c}</option>)}</select></label>
}

export function useCells(path = '/admin/cells') {
  const { data } = useData(path, 15000)
  return data?.cells || []
}

export const missing = e => (e === 'Not found' ? 'Nothing here yet. This tenant has no cell or endpoints. An administrator can create and provision it.' : e)
export const isViewer = who => who?.role === 'viewer'
