import { useEffect, useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import '../../shared/kit.css'
import { missing, Login, Shell, session, useData, usePaged, Strip, Badge, Section, Grid, Empty, Table, PagedTable, Pager, Bars, ScopeBar, useScope, useSeries, useEvents, PanelChart, EventChart, CellPick, useCells, Notice, post, del, n, ago } from '../../shared/kit.jsx'

const parts = [['Service', p => p.name], ['Status', p => <Badge ok={p.up} />], ['Open connections', p => n(p.connections)], ['Requests served', p => n(p.requests)]]
const SEEN = d => d.map(r => ({ label: r.label, value: r.n }))
const VERS = d => d.map(r => ({ label: 'Version ' + r.ver, value: r.n }))
const ACTIONS = [['suspend', 'Suspend'], ['resume', 'Resume'], ['revoke_keys', 'Revoke keys'], ['issue_keys', 'Issue new keys'], ['rotate_keys', 'Rotate keys']]

function CellCards({ cells, onPick }) {
  return <div className="cellcards">{cells.map(c => {
    const e = c.endpoints, pct = Math.min(100, (100 * (e.total || 0)) / c.capacity)
    return <div className="cellcard" key={c.name}>
      <h4><span className={onPick ? 'link' : ''} onClick={() => onPick && onPick(c.name)}>{c.name}</span><span className="tag">up to {n(c.capacity)}</span>{c.region && <span className="tag">{c.region}</span>}<Badge ok={c.up} yes="Healthy" no="Degraded" /></h4>
      <small>{c.instances} epm instance{c.instances > 1 ? 's' : ''} · {c.addr}</small>
      <div className="meterbar"><i style={{ width: pct + '%' }} /></div>
      <small>{n(e.total)} of {n(c.capacity)} endpoints ({n(c.free)} free) · {n(e.active)} active · {n(e.suspended)} suspended</small><br />
      <small>Tenants: {c.tenants.length ? c.tenants.join(', ') : 'none yet'}</small>
    </div>
  })}</div>
}

function Regions() {
  const { data: d, error } = useData('/admin/regions', 5000)
  if (!d) return <Empty text={missing(error) || 'Loading'} />
  if (!d.global) return <Empty text="Global control plane is not configured" />
  return <>
    {d.error && <p className="notice bad">{d.error}</p>}
    <Table rows={d.regions} empty="No regions" cols={[['Region', r => r.id], ['RCP', r => <Badge ok={r.rcp_up} />], ['EKI', r => <Badge ok={r.eki_up} />], ['Cells', r => r.cells.join(', ') || 'none'], ['Tenants', r => r.tenants.join(', ') || 'none'], ['RCP address', r => r.rcp]]} />
  </>
}

function Overview({ setTab, pickTenant }) {
  const scope = useScope()
  const { data: d, error } = useData('/admin/overview')
  const [cell, setCell] = useState('all')
  const extra = cell === 'all' ? '' : '&cell=' + cell
  const { panels } = useSeries('/admin', ['connections', 'logins_result', 'latency', 'keys', 'errors'], scope, extra)
  const ev = useEvents('/admin', scope, extra)
  if (!d) return <Empty text={missing(error) || 'Loading'} />
  const e = d.endpoints, k = d.keys, up = d.cells.filter(c => c.up).length
  return <>
    <Strip items={[['Cells up', up + ' / ' + d.cells.length], ['Tenants', n(e.tenants)], ['Endpoints', n(e.total), n(e.active) + ' active'], ['Suspended', n(e.suspended)],
      ['Seen in last hour', n(e.seen_recently)], ['Key sets active', n(k.sets_active), n(k.sets_revoked) + ' revoked'], ['Keys used', n(k.keys_used), n(k.keys_unused) + ' unused']]} />
    <Section title="Regions" note="Each region runs its own RCP and EKI. The Global control plane decides which region a tenant lives in."><Regions /></Section>
    <Section title="Cells"><CellCards cells={d.cells} onPick={name => { setCell(name) }} /></Section>
    <Section title="Load by cell"><Bars names={['Active', 'Suspended']} unit="endpoints" items={d.cells.map(c => ({ label: c.name, parts: [c.endpoints.active || 0, c.endpoints.suspended || 0] }))} /></Section>
    <ScopeBar scope={scope} />
    <p><CellPick cells={d.cells.map(c => c.name)} value={cell} onChange={setCell} /></p>
    <Grid><PanelChart panels={panels} id="connections" scope={scope} kind="area" /><PanelChart panels={panels} id="logins_result" scope={scope} /></Grid>
    <Grid><PanelChart panels={panels} id="latency" scope={scope} /><PanelChart panels={panels} id="keys" scope={scope} kind="area" /></Grid>
    <Grid><PanelChart panels={panels} id="errors" scope={scope} /><EventChart events={ev} scope={scope} title="Audit events over time" /></Grid>
    <Grid>
      <Section title="Endpoints by last seen"><Bars items={SEEN(d.seen)} unit="endpoints" /></Section>
      <Section title="Endpoints by policy version"><Bars items={VERS(d.versions)} unit="endpoints" /></Section>
    </Grid>
  </>
}

function Tenants({ pickTenant, canWrite }) {
  const { data, error } = useData('/admin/tenants', 5000)
  const [note, setNote] = useState(null)
  const remove = async t => {
    if (!window.confirm('Delete tenant ' + t + '? Its endpoints are stopped and all its data is removed.')) return
    try { await del('/admin/tenants/' + t); setNote({ text: 'Deleted tenant ' + t }) } catch (e) { setNote({ bad: true, text: e.message }) }
  }
  if (!data) return <Empty text={missing(error) || 'Loading'} />
  const tot = data.reduce((s, r) => s + r.endpoints, 0)
  return <>
    <Strip items={[['Tenants', n(data.length)], ['Endpoints', n(tot)], ['Active', n(data.reduce((s, r) => s + r.active, 0))], ['Suspended', n(data.reduce((s, r) => s + r.suspended, 0))],
      ['On latest policy', n(data.reduce((s, r) => s + r.on_latest, 0)), 'of ' + n(tot)]]} />
    <Grid>
      <Section title="Endpoints per tenant"><Bars names={['Active', 'Suspended']} unit="endpoints" items={data.map(r => ({ label: r.tenant, parts: [r.active, r.suspended] }))} /></Section>
      <Section title="Policy coverage"><Bars names={['On latest', 'Behind']} unit="endpoints" items={data.map(r => ({ label: r.tenant + ' v' + r.policy_ver, parts: [r.on_latest, r.endpoints - r.on_latest] }))} /></Section>
    </Grid>
    <Section title="All tenants" note="Select a tenant to see its data and manage its endpoints and keys.">
      <Table rows={data} empty="No tenants yet. Create one under Operations." cols={[['Tenant (cell)', r => <span className="link" onClick={() => pickTenant(r.tenant)}>{r.tenant} ({r.cell})</span>], ['Region', r => r.region || '-'],
        ['Endpoints', r => n(r.endpoints)], ['Active', r => n(r.active)], ['Suspended', r => n(r.suspended)], ['Policy', r => 'v' + r.policy_ver], ['On latest', r => n(r.on_latest)], ['Last seen', r => ago(r.last_seen)],
        ['', r => canWrite && <button onClick={() => remove(r.tenant)}>Delete</button>]]} />
      <Notice note={note} />
    </Section>
  </>
}

function CellSize({ canWrite }) {
  const { data: d, error } = useData('/tenant/cell', 2000)
  const [note, setNote] = useState(null)
  const [to, setTo] = useState('')
  if (!d) return <Empty text={missing(error) || 'Loading'} />
  const job = d.job, running = job && job.state === 'running'
  const fits = s => d.committed <= s.capacity
  const apply = async () => {
    if (!window.confirm(`Resize ${d.cell} from ${d.size} to ${to}? The cell restarts and its endpoints are refused for about 15 seconds. Their data is kept.`)) return
    try { await post('/tenant/resize', { size: to }); setNote({ text: `Resizing to ${to}` }) } catch (e) { setNote({ bad: true, text: e.message }) }
  }
  return <>
    <Strip items={[['Cell', d.cell], ['Size', d.size], ['Capacity', n(d.capacity), 'endpoints'], ['In use', n(d.committed), 'endpoints']]} />
    <Section title="Change the cell size" note="A bigger cell holds more endpoints. A smaller one is allowed only when your endpoints fit in it. The cell restarts and keeps its data. A cell can be resized once every few minutes.">
      <div className="row-actions">
        <label>New size<select value={to} onChange={e => setTo(e.target.value)}><option value="">Choose</option>{d.sizes.filter(s => s.name !== d.size).map(s => <option key={s.name} value={s.name} disabled={!fits(s)}>{s.name}, {n(s.capacity)} endpoints{fits(s) ? '' : ', too small for ' + n(d.committed)}</option>)}</select></label>
        <button disabled={!canWrite || !to || running} onClick={apply}>Resize</button>
      </div>
      {job && <Notice note={{ bad: job.state === 'failed', text: `${job.from} to ${job.to}: ${job.state}. ${job.note}` }} />}
      <Notice note={note} />
    </Section>
  </>
}

function TSummary({ base, q }) {
  const scope = useScope()
  const { data: d, error } = useData(`${base}/summary?${q}`)
  const ev = useEvents(base, scope, q ? '&' + q : '')
  if (!d) return <Empty text={missing(error) || 'Loading'} />
  const c = d.counts, v = d.policy[0]
  return <>
    <Strip items={[['Endpoints', n(c.total)], ['Active', n(c.active)], ['Suspended', n(c.suspended)], ['Online now', n(c.online), 'seen in last 15 min'],
      ['Policy version', v ? 'v' + v.ver : '-', v ? 'issued ' + ago(v.stored_at) : ''], ['Not on latest policy', n(c.behind)], ['Active key sets', n(d.keys.active_sets), n(d.keys.revoked_sets) + ' revoked']]} />
    <p className="muted">Cell {d.cell}</p>
    <ScopeBar scope={scope} />
    <Grid>
      <EventChart events={ev} names={['auth.ok']} scope={scope} title="Successful sign-ins" unit="sign-ins per interval" />
      <EventChart events={ev} names={['keyset.issued']} scope={scope} title="Key sets issued" unit="key sets per interval" />
    </Grid>
    <EventChart events={ev} scope={scope} title="All activity" kind="line" />
    <Grid>
      <Section title="Endpoints by last seen"><Bars items={SEEN(d.seen)} unit="endpoints" /></Section>
      <Section title="Endpoints by policy version"><Bars items={VERS(d.versions)} unit="endpoints" /></Section>
    </Grid>
    <Grid>
      <Section title="Endpoint status"><Bars names={['Active', 'Suspended']} unit="endpoints" items={[{ label: d.tenant, parts: [c.active, c.suspended] }]} /></Section>
      <Section title="Activity, last 24 hours"><Table rows={d.events} cols={[['Event', r => r.event], ['Count', r => n(r.n)]]} empty="No activity" /></Section>
    </Grid>
    <Section title="Policy versions"><Table rows={d.policy} cols={[['Version', r => 'v' + r.ver], ['Issued', r => ago(r.stored_at)]]} empty="No policy yet" /></Section>
  </>
}

function TEndpoints({ base, tenant, canWrite }) {
  const [status, setStatus] = useState('')
  const [picked, setPicked] = useState({})
  const [note, setNote] = useState(null)
  const [count, setCount] = useState(5)
  const [busy, setBusy] = useState(false)
  const pull = useData(`${base}/policy?${tenant ? 'tenant=' + tenant : ''}`, 0).data?.mode === 'pull'
  const params = tenant ? { status, tenant } : { status }
  const { data, error, offset, setOffset } = usePaged(base + '/endpoints', params, 8000)
  const ids = Object.keys(picked).filter(k => picked[k])
  const run = async (action, body) => {
    setBusy(true)
    try {
      const r = await post('/admin/act', { tenant, action, ...body })
      setNote({ text: `${action.replace('_', ' ')}: ${r.endpoints} endpoint(s)` }); setPicked({}); setOffset(0)
    } catch (e) { setNote({ bad: true, text: e.message }) }
    setBusy(false)
  }
  return <>
    <div className="row-actions">{['', 'active', 'suspended'].map(s => <button key={s} className={s === status ? 'sel' : ''} onClick={() => setStatus(s)}>{s || 'all'}</button>)}</div>
    {canWrite && <div className="row-actions">
      <span className="muted"><b>Ticked</b> : {ids.length} selected on this page</span>
      {ACTIONS.map(([k, l]) => <button key={k} disabled={busy || !ids.length} onClick={() => run(k, { ep_ids: ids })}>{l}</button>)}
      <span className="muted"><b>First N</b> : the first</span><input type="number" min="1" value={count} onChange={e => setCount(+e.target.value)} style={{ width: 70 }} />
      {ACTIONS.map(([k, l]) => <button key={k} disabled={busy} onClick={() => run(k, { count })}>{l}</button>)}
    </div>}
    {canWrite && <div className="row-actions"><span className="muted"><b>Whole tenant</b> : every endpoint</span>
      {ACTIONS.map(([k, l]) => <button key={k} disabled={busy} onClick={() => window.confirm(l + ' for EVERY endpoint of ' + tenant + '? This is not limited to the ticked ones.') && run(k, { all: true })}>{l}</button>)}</div>}
    <Notice note={note} />
    {pull && canWrite && <p className="muted">Endpoints do not hold a connection, so suspend, key and policy changes reach them at their next sign-in.</p>}
    {!data ? <Empty text={missing(error) || 'Loading'} /> : <>
      <Table rows={data.rows} cols={[
        ...(canWrite ? [['', r => <input type="checkbox" checked={!!picked[r.ep_id]} onChange={e => setPicked({ ...picked, [r.ep_id]: e.target.checked })} />]] : []),
        ['Endpoint', r => r.ep_id], ['Status', r => <Badge ok={r.status === 'active'} yes="Active" no="Suspended" />],
        ['Policy', r => 'v' + r.policy_ver_acked], ['Key sets', r => r.active_sets + (r.revoked_sets ? ' (+' + r.revoked_sets + ' revoked)' : '')],
        ['Certificate', r => r.cert_serial ? r.cert_serial.slice(0, 12) : '-'], ['Last seen', r => ago(r.last_seen)]]} />
      <Pager page={data} offset={offset} setOffset={setOffset} /></>}
  </>
}

function TActivity({ base, tenant }) {
  const [event, setEvent] = useState('')
  const { data } = useData(`${base}/summary?${tenant ? 'tenant=' + tenant : ''}`, 0)
  const names = data ? data.events.map(e => e.event) : []
  return <>
    <p>Event <select value={event} onChange={e => setEvent(e.target.value)}><option value="">All events</option>{names.map(x => <option key={x}>{x}</option>)}</select></p>
    <PagedTable path={base + '/audit'} params={tenant ? { event, tenant } : { event }} cols={[['When', r => ago(r.ts)], ['Endpoint', r => r.ep_id], ['Event', r => r.event], ['Detail', r => r.detail]]} />
  </>
}

const FIELD = { keepalive_s: 'Keepalive (s)', offline_max_s: 'Offline limit (s)', 'auth.max_failures': 'Max sign-in failures', 'auth.interval_s': 'Sign-in interval (s)', 'auth.lockout_s': 'Lockout (s)', 'keys.ttl_s': 'Key set lifetime (s)', 'keys.set_size': 'Keys per set', 'keys.threshold': 'Key threshold', 'cert.life_s': 'Certificate life (s)', 'cert.renew_fraction': 'Certificate renew point', peers: 'Peer rules', cross_tenant: 'Cross-tenant grants' }
const field = f => FIELD[f] || f

function Change({ c }) {
  const sign = c.kind === 'added' ? '+' : c.kind === 'removed' ? '−' : '~'
  return <div className="chg"><b>{sign}</b> <span>{field(c.field)}</span> {c.kind === 'changed' ? <span>{c.before} → <b>{c.after}</b></span> : <span>{c.kind === 'added' ? c.after : c.before}</span>}</div>
}

const flat = c => ({ keepalive_s: c.keepalive_s, offline_max_s: c.offline_max_s, max_failures: c.auth?.max_failures, key_ttl_s: c.keys?.ttl_s, peers: (c.peers || []).map(p => ({ from: p.from, to: p.to, allow: p.allow })) })
const rule = p => `${p.from} to ${p.to}, ${p.allow ? 'allowed' : 'denied'}`
const SCALARS = [['keepalive_s', 'Keepalive (s)'], ['offline_max_s', 'Offline limit (s)'], ['max_failures', 'Max sign-in failures'], ['key_ttl_s', 'Key set lifetime (s)']]

function usePolicyDraft(base) {
  const orig = base ? flat(base) : null
  const key = JSON.stringify(orig)
  const [d, setD] = useState(orig)
  useEffect(() => { setD(orig) }, [key])
  const changes = []
  if (d && orig) {
    for (const [k, label] of SCALARS) if (+d[k] !== +orig[k]) changes.push({ field: label, kind: 'changed', before: orig[k], after: d[k] })
    const had = orig.peers.map(rule), has = d.peers.map(rule)
    has.filter(x => !had.includes(x)).forEach(x => changes.push({ field: 'Peer rules', kind: 'added', after: x }))
    had.filter(x => !has.includes(x)).forEach(x => changes.push({ field: 'Peer rules', kind: 'removed', before: x }))
  }
  const body = () => ({ keepalive_s: +d.keepalive_s, offline_max_s: +d.offline_max_s, max_failures: +d.max_failures, key_ttl_s: +d.key_ttl_s, peers: d.peers })
  return { d, setD, changes, body }
}

function PolicyEditor({ draft, pull }) {
  const { d, setD, changes } = draft
  const [r, setR] = useState({ from: '', to: '', allow: 'true' })
  if (!d) return <Empty text="Loading" />
  const set = (k, v) => setD({ ...d, [k]: v })
  return <>
    <div className="form">{SCALARS.map(([k, label]) => <label key={k}>{pull && k === 'keepalive_s' ? 'Keepalive (s), not used in pull mode' : label}<input type="number" value={d[k]} onChange={e => set(k, e.target.value)} /></label>)}</div>
    <Table rows={d.peers} empty="No peer rules yet" cols={[['From group', x => x.from], ['To group', x => x.to], ['Rule', x => <Badge ok={x.allow} yes="Allow" no="Deny" />],
      ['', x => <button onClick={() => set('peers', d.peers.filter(y => y !== x))}>Remove</button>]]} />
    <div className="form" style={{ marginTop: 10 }}>
      <label>Peer rule from<input value={r.from} onChange={e => setR({ ...r, from: e.target.value })} placeholder="group" /></label>
      <label>to<input value={r.to} onChange={e => setR({ ...r, to: e.target.value })} placeholder="group" /></label>
      <label>Rule<select value={r.allow} onChange={e => setR({ ...r, allow: e.target.value })}><option value="true">Allow</option><option value="false">Deny</option></select></label>
      <button disabled={!r.from || !r.to} onClick={() => { set('peers', [...d.peers.filter(y => !(y.from === r.from && y.to === r.to)), { from: r.from, to: r.to, allow: r.allow === 'true' }]); setR({ from: '', to: '', allow: 'true' }) }}>Add rule</button>
    </div>
    {changes.length > 0 && <div className="notice"><b>Pending changes</b>{changes.map((c, i) => <Change key={i} c={c} />)}</div>}
  </>
}

function TPolicy({ base, tenant, canWrite }) {
  const { data: d, error } = useData(`${base}/policy?${tenant ? 'tenant=' + tenant : ''}`, 6000)
  const draft = usePolicyDraft(d?.current)
  const [note, setNote] = useState(null)
  if (!d) return <Empty text={missing(error) || 'Loading'} />
  const c = d.current
  const pull = d.mode === 'pull'
  const wait = pull ? 'Endpoints pick it up at their next sign-in, within ' + (c.auth?.interval_s ?? 'the sign-in interval') + ' s.' : 'Endpoints pick it up on their own.'
  const apply = async () => { try { const r = await post(tenant ? '/admin/policy' : '/tenant/policy', { tenant, ...draft.body() }); setNote({ text: 'Published policy v' + r.ver + '. ' + wait }) } catch (e) { setNote({ bad: true, text: e.message }) } }
  return <>
    <Strip items={[['Version', 'v' + (d.history[0]?.ver ?? '-')], ['Keepalive', pull ? 'not used' : c.keepalive_s + ' s'], ['Max sign-in failures', c.auth?.max_failures], ['Key set lifetime', c.keys?.ttl_s + ' s'], ['Peer rules', (c.peers || []).length], ['Offline limit', c.offline_max_s + ' s']]} />
    {canWrite ? <Section title="Edit and push policy" note={'Change anything, review the pending changes, then push. ' + (pull ? 'Endpoints receive the new version at their next sign-in, within ' + (c.auth?.interval_s ?? 'the sign-in interval') + ' s, because they do not hold a connection.' : 'Endpoints receive the new version straight away.')}>
      <PolicyEditor draft={draft} pull={pull} />
      <div className="row-actions"><button disabled={!draft.changes.length} onClick={apply}>Push policy</button>{draft.changes.length > 0 && <button onClick={() => draft.setD(flat(c))}>Discard</button>}</div>
      <Notice note={note} />
    </Section> : <Section title="Current peer rules"><Table rows={c.peers || []} empty="No rules" cols={[['From group', r => r.from], ['To group', r => r.to], ['Rule', r => <Badge ok={r.allow} yes="Allow" no="Deny" />]]} /></Section>}
    <Section title="Version history" note="What each version changed compared with the one before it.">
      {d.history.map(h => <div className="ver" key={h.ver}>
        <h4>v{h.ver} <small>issued {ago(h.stored_at)} · {n(h.acked)} endpoints on it</small></h4>
        {h.first ? <p className="muted">First policy for this tenant.</p> : h.changes.length ? h.changes.map((c, i) => <Change key={i} c={c} />) : <p className="muted">No visible change.</p>}
      </div>)}
    </Section>
  </>
}

function TenantDetail({ tenant, back, canWrite }) {
  const [sub, setSub] = useState('summary')
  return <>
    <p><span className="link" onClick={back}>All tenants</span> / <b>{tenant}</b></p>
    <div className="sub">{['summary', 'endpoints', 'policy', 'activity'].map(t => <a key={t} className={t === sub ? 'on' : ''} onClick={() => setSub(t)}>{t}</a>)}</div>
    {sub === 'summary' && <TSummary base="/admin/t" q={'tenant=' + tenant} />}
    {sub === 'endpoints' && <TEndpoints base="/admin/t" tenant={tenant} canWrite={canWrite} />}
    {sub === 'policy' && <TPolicy base="/admin/t" tenant={tenant} canWrite={canWrite} />}
    {sub === 'activity' && <TActivity base="/admin/t" tenant={tenant} />}
  </>
}

function Cells() {
  const scope = useScope()
  const cells = useCells()
  const [cell, setCell] = useState('')
  const sel = cell || cells[0]?.name
  const { data: d } = useData('/admin/cells')
  const extra = sel ? '&cell=' + sel : ''
  const { panels } = useSeries('/admin', ['connections', 'requests', 'latency', 'gateway', 'logins', 'errors'], scope, extra)
  if (!d) return <Empty />
  const c = d.cells.find(x => x.name === sel)
  return <>
    <CellCards cells={d.cells} onPick={setCell} />
    {c && <>
      <Section title={'Cell ' + c.name} note={`up to ${n(c.capacity)} endpoints · ${n(c.free)} free · ${c.instances} epm instance(s) · endpoints connect at ${c.addr}`}>
        <Table cols={parts} rows={c.parts} /></Section>
      <ScopeBar scope={scope} />
      <Grid><PanelChart panels={panels} id="connections" scope={scope} kind="area" /><PanelChart panels={panels} id="requests" scope={scope} /></Grid>
      <Grid><PanelChart panels={panels} id="latency" scope={scope} /><PanelChart panels={panels} id="gateway" scope={scope} /></Grid>
      <Grid><PanelChart panels={panels} id="logins" scope={scope} kind="area" /><PanelChart panels={panels} id="errors" scope={scope} /></Grid>
    </>}
  </>
}

function StepList({ steps }) {
  return <ol className="steps">{steps.map(x => <li key={x.n} style={{ opacity: x.done ? 1 : 0.45 }}><b>{x.done ? '\u2713' : '\u2022'} {x.n}.</b> {x.text} <small className="muted">({x.from}{x.from === x.to ? '' : ' \u2192 ' + x.to})</small></li>)}</ol>
}

const DEFAULT_GROUP = 'staff'

function GroupPick({ tenant, value, onChange, own = false }) {
  const { data } = useData(own ? '/tenant/groups' : tenant ? '/admin/t/policy?tenant=' + tenant : '/admin/tenants', 0)
  const names = own ? data?.groups || [] : tenant && data?.current ? [...new Set([DEFAULT_GROUP, ...Object.keys(data.current.groups || {}), ...(data.current.peers || []).flatMap(x => [x.from, x.to])])].sort() : []
  const shown = value || names[0] || ''
  useEffect(() => { if (shown && shown !== value) onChange(shown) }, [shown, value])
  return <select value={shown} disabled={!tenant} onChange={e => onChange(e.target.value)}>{names.length ? names.map(g => <option key={g} value={g}>{g}</option>) : <option value="">Choose a tenant first</option>}</select>
}

function Enrolment({ canWrite, tenantMode = false }) {
  const root = tenantMode ? '/tenant' : '/admin'
  const { data: tenants } = useData(tenantMode ? '/tenant/groups' : '/admin/tenants', tenantMode ? 0 : 10000)
  const { data: list, error } = useData(root + '/enrolments', 3000)
  const [f, setF] = useState({ tenant: '', label: '', group: '' })
  const [fresh, setFresh] = useState(null)
  const [open, setOpen] = useState('')
  const [note, setNote] = useState(null)
  const go = async (fn, ok) => { try { const r = await fn(); setNote({ text: ok(r) }); return r } catch (e) { setNote({ bad: true, text: e.message }) } }
  const rows = list?.enrolments || []
  const cur = rows.find(r => r.pre_id === open) || (fresh && rows.find(r => r.pre_id === fresh.pre_id))
  const preBase = tenantMode ? '/tenant/preregister' : '/admin/preregister'
  const credPath = id => tenantMode ? `/tenant/enrolments/${id}/credential` : `/admin/preregister/${id}/credential`
  const startPath = id => tenantMode ? `/tenant/enrolments/${id}/start` : `/admin/preregister/${id}/start`
  const reveal = async id => { const r = await go(() => post(credPath(id), {}), () => 'Credential shown below. It is shown once.'); if (r) setFresh({ ...(rows.find(x => x.pre_id === id) || {}), pre_id: id, token: r.token }) }
  const register = async () => {
    const r = await go(() => post(preBase, tenantMode ? { label: f.label, group: f.group } : f), r => r.state === 'queued' ? `${r.pre_id} is queued. Its region is not reachable, so the credential will be issued as soon as it is back.` : `Registered ${r.pre_id} in ${r.region}, cell ${r.cell_name || r.cell}`)
    if (r) { setFresh(r.token ? r : null); setOpen(r.pre_id) }
  }
  return <>
    {!canWrite && <p className="notice">This account is read-only. Sign in as an administrator to make changes.</p>}
    <Notice note={note} />
    <Section title="Add an endpoint" note={tenantMode ? 'You get an enrolment credential. Give it to the endpoint, which uses it once to enrol with your cell.' : 'The Global control plane picks the cell and asks the tenant\'s region for an enrolment credential. If the region is down, the request is queued and issued when it returns.'}>
      <div className="form">
        {!tenantMode && <label>Tenant<select value={f.tenant} onChange={e => setF({ ...f, tenant: e.target.value, group: '' })}><option value="">Choose</option>{(tenants || []).map(x => <option key={x.tenant} value={x.tenant}>{x.tenant} ({x.cell}{x.region ? ', ' + x.region : ''})</option>)}</select></label>}
        <label>Name<input value={f.label} onChange={e => setF({ ...f, label: e.target.value })} placeholder="laptop-001" /></label>
        <label>Group<GroupPick tenant={tenantMode ? 'self' : f.tenant} own={tenantMode} value={f.group} onChange={g => setF({ ...f, group: g })} /></label>
        <button disabled={!canWrite || (!tenantMode && !f.tenant)} onClick={register}>Add endpoint</button>
      </div>
      {fresh && fresh.token && <div className="cellcard" style={{ marginTop: 12 }}>
        <h4>{fresh.pre_id}{fresh.region && <span className="tag">{fresh.region}</span>}{(fresh.cell_name || fresh.cell) && <span className="tag">{fresh.cell_name || fresh.cell}</span>}</h4>
        <small>Enrolment credential (shown once, give it to the endpoint):</small>
        <pre style={{ userSelect: 'all', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>{fresh.token}</pre>
        <div className="row-actions"><button disabled={!canWrite} onClick={() => go(() => post(startPath(fresh.pre_id), {}), () => 'Started this endpoint on the endpoint VM')}>Start this endpoint now</button></div>
      </div>}
    </Section>
    <Section title="Endpoints being enrolled" note="Select a row to follow its enrolment steps. Steps 6 to 12 happen together here, because the cell asks for the key set when the endpoint fetches it.">
      {error && !list ? <p className="notice bad">{missing(error)}</p> : <Table rows={rows} empty="Nothing added yet" cols={[
        ['Id', r => <span className="link" onClick={() => setOpen(r.pre_id)}>{r.pre_id}</span>], ['Name', r => r.label || '-'],
        ...(tenantMode ? [] : [['Tenant (cell)', r => `${r.tenant} (${r.cell_name || r.cell || '-'})`]]), ['Region', r => r.region],
        ['State', r => r.queued ? <Badge ok={false} no="Queued" /> : <Badge ok={r.state === 'enrolled'} yes="Enrolled" no={r.state === 'pending' ? 'Waiting' : r.state} />],
        ['Endpoint', r => r.ep_id || '-'], ['Steps', r => r.steps.filter(x => x.done).length + ' / 16'],
        ['', r => r.ready && canWrite && <span className="row-actions"><button onClick={() => reveal(r.pre_id)}>Show credential</button><button onClick={() => go(() => post(startPath(r.pre_id), {}), () => 'Started ' + r.pre_id + ' on the endpoint VM. It enrols within a minute.')}>Start endpoint</button></span>]]} />}
      {cur && <><h4 style={{ margin: '14px 0 6px' }}>{cur.pre_id} {cur.label ? '(' + cur.label + ')' : ''}</h4>{cur.queued && <p className="muted">Waiting for the region. The credential is issued automatically when it is reachable again.</p>}<StepList steps={cur.steps} /></>}
    </Section>
  </>
}

const PROGRESS = /started (\d+) connected (\d+) dead (\d+) acked (\d+) suspended (\d+)/

function plain(line) {
  const m = PROGRESS.exec(line || '')
  return m ? `${m[1]} started, ${m[2]} connected, ${m[3]} failed, ${m[4]} on latest policy, ${m[5]} suspended` : line || '-'
}

function Operations({ canWrite, pickTenant }) {
  const cells = useData('/admin/cells', 8000).data?.cells || []
  const { data: tenants } = useData('/admin/tenants', 10000)
  const fl = useData('/admin/fleets', 5000)
  const [t, setT] = useState({ name: '', region: '', cell: '', endpoints: null })
  const regs = useData('/admin/regions', 8000).data
  const [p, setP] = useState({ tenant: '', count: 50, group: '' })
  const [note, setNote] = useState(null)
  const go = async (fn, ok) => { try { const r = await fn(); setNote({ text: ok(r) }) } catch (e) { setNote({ bad: true, text: e.message }) } }
  const noteAt = useRef(null)
  useEffect(() => { if (note) noteAt.current?.scrollIntoView({ behavior: 'smooth', block: 'center' }) }, [note])
  const list = fl.data?.fleets || []
  const regionIds = (regs?.regions || []).map(r => r.id)
  const inRegion = cells.filter(c => !t.region || c.region === t.region)
  const sel = cells.find(c => c.name === t.cell) || [...inRegion].sort((x, y) => y.free - x.free)[0]
  const pick = sel?.name || ''
  const maxFree = sel?.free ?? 0
  const baseP = useData('/admin/base-policy?cell=' + pick, 0).data
  const draft = usePolicyDraft(baseP)
  return <>
    {!canWrite && <p className="notice">This account is read-only. Sign in as an administrator to make changes.</p>}
    <div ref={noteAt}><Notice note={note} /></div>
    <Section title="Create a tenant" note="The Global control plane places the tenant in a region. Pick a region and cell yourself, or leave both automatic.">
      <div className="form">
        <label>Name<input value={t.name} onChange={e => setT({ ...t, name: e.target.value })} placeholder="Tenant name" /></label>
        {regionIds.length > 0 && <label>Region<select value={t.region} onChange={e => setT({ ...t, region: e.target.value, cell: '', endpoints: null })}><option value="">Automatic (least loaded)</option>{regionIds.map(r => <option key={r} value={r}>{r}</option>)}</select></label>}
        <label>Cell<select value={t.cell} onChange={e => setT({ ...t, cell: e.target.value, endpoints: null })}><option value="">Automatic (most free room)</option>{inRegion.map(c => <option key={c.name} value={c.name}>{c.name}{c.region ? ' in ' + c.region : ''} (up to {n(c.capacity)}, {n(c.free)} free)</option>)}</select></label>
        <label>Endpoints<input type="number" min="0" max={maxFree} value={t.endpoints ?? maxFree} onChange={e => setT({ ...t, endpoints: e.target.value })} /></label>
      </div>
      <h4 style={{ margin: '18px 0 6px' }}>Starting policy</h4>
      <p className="muted">This is the base policy. Use it as it is, or change anything below. The tenant can change it later at any time.</p>
      <PolicyEditor draft={draft} />
      <div className="row-actions">
        <button disabled={!canWrite || !t.name} onClick={() => go(() => post('/admin/tenants', { name: t.name, region: t.region, cell: t.cell, endpoints: +(t.endpoints ?? maxFree), policy: draft.d ? draft.body() : undefined }), r => `Created tenant ${r.tenant} in ${r.cell}${r.region ? ' (' + r.region + ')' : ''}, policy v${r.policy}` + (r.endpoints ? `, starting ${r.endpoints} endpoints` : ''))}>Create tenant</button>
      </div>
    </Section>
    <Section title="Provision endpoints" note="Issues enrolment tokens and starts that many simulated endpoints on the endpoint VM.">
      <div className="form">
        <label>Tenant<select value={p.tenant} onChange={e => setP({ ...p, tenant: e.target.value, group: '' })}><option value="">Choose</option>{(tenants || []).map(x => <option key={x.tenant}>{x.tenant}</option>)}</select></label>
        <label>Endpoints<input type="number" min="1" value={p.count} onChange={e => setP({ ...p, count: +e.target.value })} /></label>
        <label>Group<GroupPick tenant={p.tenant} value={p.group} onChange={g => setP({ ...p, group: g })} /></label>
        <button disabled={!canWrite || !p.tenant} onClick={() => go(() => post('/admin/provision', p), r => `Started fleet ${r.fleet} with ${r.tokens} endpoints`)}>Provision</button>
      </div>
    </Section>
    <Section title="Endpoint fleets" note="Simulated endpoints running on the endpoint VM.">
      {fl.error && !fl.data ? <p className="notice bad">{fl.error}</p> : <Table rows={list} empty="No fleets running" cols={[
        ['Fleet', r => r.info.id], ['Tenant (cell)', r => `${r.info.tenant} (${r.info.cell})`], ['Endpoints', r => n(r.info.count)], ['Started', r => ago(r.info.started_s * 1000)],
        ['State', r => <Badge ok={r.alive} yes="Running" no="Stopped" />], ['Progress', r => plain(r.last)],
        ['', r => canWrite && <button onClick={() => go(() => del('/admin/fleets/' + r.info.id), () => 'Stopped ' + r.info.id)}>Stop</button>]]} />}
    </Section>
    <Section title="Manage a tenant's endpoints and keys" note="Suspend, resume, revoke or re-issue keys for chosen endpoints from the tenant page."><Table rows={tenants || []} empty="No tenants" cols={[['Tenant (cell)', r => `${r.tenant} (${r.cell})`], ['Region', r => r.region || '-'], ['Endpoints', r => n(r.endpoints)], ['', r => <button onClick={() => pickTenant(r.tenant)}>Open</button>]]} /></Section>
  </>
}

function AdminAudit() {
  const cells = useCells()
  const [cell, setCell] = useState('')
  const [event, setEvent] = useState('')
  const c = cell || cells[0]?.name
  const { data: names } = useData(`/admin/event-names?cell=${c}`, 0)
  if (!c) return <Empty />
  return <>
    <p><CellPick cells={cells.map(x => x.name)} value={c} onChange={setCell} all={false} />
      Event <select value={event} onChange={e => setEvent(e.target.value)}><option value="">All events</option>{(names || []).map(x => <option key={x.event} value={x.event}>{x.event}</option>)}</select></p>
    <PagedTable path="/admin/audit" params={{ cell: c, event }} cols={[['#', r => r.id], ['When', r => ago(r.ts)], ['Endpoint', r => r.ep_id || '-'], ['Event', r => r.event.startsWith('admin.') ? <b>{r.event}</b> : r.event], ['Detail', r => r.detail]]} />
  </>
}

function App() {
  const [who, setWho] = useState(() => { const s = session(); return s?.role === 'admin' || s?.role === 'viewer' || s?.role === 'tenant' ? s : null })
  const admin = who && who.role !== 'tenant'
  const tabs = admin ? ['overview', 'tenants', 'cells', 'enrolment', 'operations', 'audit'] : who?.role === 'tenant' ? ['summary', 'endpoints', 'enrolment', 'cell', 'policy', 'activity'] : ['summary', 'endpoints', 'policy', 'activity']
  const [tab, setTab] = useState(tabs[0])
  const [tenant, setTenant] = useState('')
  if (!who) return <Login title="Console" console="dash" onDone={s => { setWho(s); setTab(s.role === 'tenant' ? 'summary' : 'overview') }} />
  const cur = tabs.includes(tab) ? tab : tabs[0]
  const canWrite = who.role === 'admin'
  const pick = t => { setTenant(t); setTab('tenants') }
  let body
  if (!admin) body = cur === 'summary' ? <TSummary base="/tenant" q="" /> : cur === 'endpoints' ? <TEndpoints base="/tenant" canWrite={false} /> : cur === 'enrolment' ? <Enrolment canWrite tenantMode /> : cur === 'cell' ? <CellSize canWrite={who.role === 'tenant'} /> : cur === 'policy' ? <TPolicy base="/tenant" canWrite={who.role === 'tenant'} /> : <TActivity base="/tenant" />
  else if (cur === 'overview') body = <Overview />
  else if (cur === 'tenants') body = tenant ? <TenantDetail tenant={tenant} canWrite={canWrite} back={() => setTenant('')} /> : <Tenants pickTenant={setTenant} canWrite={canWrite} />
  else if (cur === 'cells') body = <Cells />
  else if (cur === 'enrolment') body = <Enrolment canWrite={canWrite} />
  else if (cur === 'operations') body = <Operations canWrite={canWrite} pickTenant={pick} />
  else body = <AdminAudit />
  const product = who.role === 'tenant' ? who.tenant : who.role === 'viewer' ? 'Admin console (read-only)' : 'Admin console'
  return <Shell product={product} tabs={tabs} who={who} tab={cur} setTab={t => { setTenant(''); setTab(t) }} title={cur === 'tenants' && tenant ? tenant : undefined}>{body}</Shell>
}

createRoot(document.getElementById('root')).render(<App />)
