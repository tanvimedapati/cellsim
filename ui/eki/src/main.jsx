import { useState } from 'react'
import { createRoot } from 'react-dom/client'
import '../../shared/kit.css'
import { Notice, Login, Shell, session, useData, Strip, Badge, Section, Grid, Empty, Table, PagedTable, Bars, ScopeBar, useScope, useSeries, useEvents, PanelChart, EventChart, CellPick, useCells, n, ago } from '../../shared/kit.jsx'

const parts = [['Service', p => p.name], ['Status', p => <Badge ok={p.up} />], ['Open connections', p => n(p.connections)], ['Requests served', p => n(p.requests)]]
const xs = cell => (cell === 'all' ? '' : '&cell=' + cell)

function Overview({ cell }) {
  const scope = useScope()
  const { data: d, error } = useData('/eki/overview?' + xs(cell))
  const { panels } = useSeries('/eki', ['connections', 'logins', 'latency', 'keys', 'errors', 'requests'], scope, xs(cell))
  const ev = useEvents('/eki', scope, xs(cell))
  if (!d) return <Empty text={error || 'Loading'} />
  const e = d.endpoints, k = d.keys
  return <>
    {!e.total && <Notice note={{ text: 'No endpoints yet. Create a tenant and provision endpoints in the admin console (Operations), and the numbers and charts fill in.' }} />}
    <Strip items={[['Key sets active', n(k.sets_active), 'of ' + n(k.sets_total)], ['Revoked sets', n(k.sets_revoked)], ['Keys used', n(k.keys_used)], ['Keys unused', n(k.keys_unused)], ['Endpoints', n(e.total)],
      ['Services up', d.parts.filter(p => p.up).length + ' / ' + d.parts.length, d.cells.length + ' cell(s)']]} />
    <ScopeBar scope={scope} />
    <Grid><PanelChart panels={panels} id="logins" scope={scope} kind="area" /><PanelChart panels={panels} id="keys" scope={scope} kind="area" /></Grid>
    <Grid><PanelChart panels={panels} id="latency" scope={scope} /><PanelChart panels={panels} id="connections" scope={scope} kind="area" /></Grid>
    <Grid><PanelChart panels={panels} id="requests" scope={scope} /><EventChart events={ev} scope={scope} title="Audit events over time" /></Grid>
    <Section title="Services"><Table cols={parts} rows={d.parts} /></Section>
  </>
}

function KeySets({ cell, listCell }) {
  const scope = useScope()
  const { data: d, error } = useData('/eki/keysets?' + xs(cell))
  const { panels } = useSeries('/eki', ['keys', 'logins_result'], scope, xs(cell))
  const ev = useEvents('/eki', scope, xs(cell))
  if (!d) return <Empty text={error || 'Loading'} />
  const by = Object.fromEntries(d.states.map(s => [s.state, s.sets]))
  const used = d.usage.reduce((s, r) => s + r.used, 0), unused = d.usage.reduce((s, r) => s + r.unused, 0)
  return <>
    <Strip items={[['Active sets', n(by.active || 0)], ['Used up', n(by.used_up || 0)], ['Expired', n(by.expired || 0)], ['Revoked', n(by.revoked || 0)], ['Keys used', n(used)], ['Keys unused', n(unused)]]} />
    <ScopeBar scope={scope} />
    <Grid>
      <EventChart events={ev} names={['keyset.issued']} scope={scope} title="Key sets issued" unit="key sets per interval" />
      <PanelChart panels={panels} id="keys" scope={scope} kind="area" />
    </Grid>
    <Grid>
      <PanelChart panels={panels} id="logins_result" scope={scope} />
      <EventChart events={ev} names={['keys.revoked', 'keys.reissue']} scope={scope} title="Key revocations and re-issues" unit="per interval" />
    </Grid>
    <Grid>
      <Section title="Keys by tenant"><Bars names={['Used', 'Unused']} unit="keys" items={d.usage.map(r => ({ label: r.tenant, parts: [r.used, r.unused] }))} /></Section>
      <Section title="Active key sets by time to expiry"><Bars unit="key sets" items={d.expiry.map(r => ({ label: r.label, value: r.n }))} /></Section>
    </Grid>
    <Section title={'Endpoints low on key sets (fewer than ' + d.low_below + ' active)'} note={cell === 'all' ? 'Lists show cell ' + listCell + '. Choose a cell above to switch.' : null}>
      <PagedTable path="/eki/low" params={{ cell: listCell }} empty="No endpoint is low on keys" cols={[['Endpoint', r => r.ep_id], ['Tenant', r => r.tenant], ['Active sets', r => r.active_sets], ['Latest expiry', r => ago(r.last_expiry)]]} />
    </Section>
    <Section title="Refused authentications"><PagedTable path="/eki/refused" params={{ cell: listCell }} empty="None refused" cols={[['When', r => ago(r.ts)], ['Endpoint', r => r.ep_id], ['Reason', r => r.event], ['Detail', r => r.detail]]} /></Section>
  </>
}

function Traffic({ cell }) {
  const scope = useScope()
  const { panels } = useSeries('/eki', ['requests', 'logins_result', 'errors', 'latency', 'policy', 'keysets_fetched', 'connections', 'policy_ack'], scope, xs(cell))
  return <>
    <ScopeBar scope={scope} />
    <Grid><PanelChart panels={panels} id="requests" scope={scope} /><PanelChart panels={panels} id="logins_result" scope={scope} /></Grid>
    <Grid><PanelChart panels={panels} id="errors" scope={scope} /><PanelChart panels={panels} id="latency" scope={scope} /></Grid>
    <Grid><PanelChart panels={panels} id="policy" scope={scope} /><PanelChart panels={panels} id="keysets_fetched" scope={scope} /></Grid>
    <Grid><PanelChart panels={panels} id="connections" scope={scope} kind="area" /><PanelChart panels={panels} id="policy_ack" scope={scope} /></Grid>
  </>
}

function Regional({ cell }) {
  const scope = useScope()
  const { data: d, error } = useData('/eki/regional?' + xs(cell))
  const { panels } = useSeries('/eki', ['gateway', 'regional_replies', 'keysets_fetched', 'policy_ack'], scope, xs(cell))
  if (!d) return <Empty text={error || 'Loading'} />
  const tot = d.tenants.reduce((s, r) => s + r.endpoints, 0)
  return <>
    <Strip items={[['Tenants', n(d.tenants.length)], ['Endpoints', n(tot)], ['Policy versions', n(d.policy.length)],
      ['Services up', d.parts.filter(p => p.up).length + ' / ' + d.parts.length]]} />
    <ScopeBar scope={scope} />
    <Grid><PanelChart panels={panels} id="gateway" scope={scope} /><PanelChart panels={panels} id="regional_replies" scope={scope} /></Grid>
    <Grid><PanelChart panels={panels} id="keysets_fetched" scope={scope} /><PanelChart panels={panels} id="policy_ack" scope={scope} /></Grid>
    <Section title="Policy rollout" note="Share of active endpoints that have acknowledged each version.">
      <Table rows={d.policy} empty="No policy published yet" cols={[['Cell', r => r.cell], ['Tenant', r => r.tenant], ['Version', r => 'v' + r.ver], ['Published', r => ago(r.stored_at)], ['Acknowledged', r => n(r.acked) + ' / ' + n(r.active)],
        ['Coverage', r => r.active ? Math.round((100 * r.acked) / r.active) + '%' : '-']]} />
      <Bars names={['Acknowledged', 'Waiting']} unit="endpoints" items={d.policy.slice(0, 8).map(r => ({ label: r.tenant + ' v' + r.ver, parts: [r.acked, Math.max(0, r.active - r.acked)] }))} />
    </Section>
    <Section title="Tenants"><Table rows={d.tenants} empty="No tenants yet" cols={[['Tenant', r => r.tenant], ['Cell', r => r.cell], ['Endpoints', r => n(r.endpoints)], ['Active', r => n(r.active)], ['Suspended', r => n(r.suspended)],
      ['Policy', r => 'v' + r.policy_ver], ['On latest', r => n(r.on_latest)], ['Last seen', r => ago(r.last_seen)]]} /></Section>
    <Section title="Services"><Table cols={parts} rows={d.parts} /></Section>
  </>
}

function Audit({ cell, listCell }) {
  const scope = useScope()
  const [event, setEvent] = useState('')
  const { data: names } = useData('/eki/event-names?cell=' + listCell, 15000)
  const ev = useEvents('/eki', scope, xs(cell))
  return <>
    <ScopeBar scope={scope} />
    <EventChart events={ev} names={event ? [event] : undefined} scope={scope} title={event || 'All audit events'} />
    <p>Event <select value={event} onChange={e => setEvent(e.target.value)}><option value="">All events</option>{(names || []).map(x => <option key={x.event} value={x.event}>{x.event} ({n(x.n)})</option>)}</select>
      {cell === 'all' && <span className="muted"> · list shows cell {listCell}</span>}</p>
    <PagedTable path="/eki/audit" params={{ event, cell: listCell }} cols={[['#', r => r.id], ['When', r => ago(r.ts)], ['Endpoint', r => r.ep_id || '-'], ['Event', r => r.event.startsWith('admin.') ? <b>{r.event}</b> : r.event], ['Detail', r => r.detail]]} />
  </>
}

const VIEWS = { overview: Overview, 'key sets': KeySets, traffic: Traffic, regional: Regional, audit: Audit }
const TABS = Object.keys(VIEWS)

function App() {
  const [who, setWho] = useState(() => { const s = session(); return s?.role === 'admin' ? s : null })
  const [tab, setTab] = useState(TABS[0])
  const [cell, setCell] = useState('all')
  const cells = useCells('/eki/cells')
  if (!who) return <Login title="EKI console" console="eki" need="admin" onDone={setWho} />
  const names = cells.map(c => c.name)
  const listCell = cell === 'all' ? names[0] || '' : cell
  const View = VIEWS[tab]
  return <Shell product="EKI console" tabs={TABS} who={who} tab={tab} setTab={setTab}>
    <p><CellPick cells={names} value={cell} onChange={setCell} /></p>
    <View cell={cell} listCell={listCell} />
  </Shell>
}

createRoot(document.getElementById('root')).render(<App />)
