import { qs, useApi, type Bucket, type Top } from '../api';
import { tr } from '../i18n';
import { Bars, daily, Heat, TimeBars } from '../charts';
import { EventTable } from '../events';
import { logonTypes, statusText } from '../labels';
import { L, useScope } from '../scope';
import { State } from '../ui';
import { resultSeries } from './Overview';

const FAIL = '4625,4771,4776,4768';
export function Logons() {
  const s = useScope(); const d = daily(s.from, s.to); const f = { ...s.params, eventId: FAIL, success: false };
  const all = useApi<Bucket[]>('/timeline' + qs({ ...s.params, category: 'logon', by: 'success', daily: d, noMachines: true })); const bad = useApi<Bucket[]>('/timeline' + qs({ ...f, by: 'success', daily: d }));
  const top = (x: object) => '/top' + qs({ limit: 10, ...x }); const why = useApi<Top>(top({ ...f, by: 'status' })), who = useApi<Top>(top({ ...f, by: 'actor' })), ip = useApi<Top>(top({ ...f, by: 'ip' })), host = useApi<Top>(top({ ...f, by: 'host' }));
  const typ = useApi<Top>(top({ ...s.params, eventId: 4624, by: 'logonType', noMachines: true })); const rdp = useApi<Top>(top({ ...s.params, eventId: 4624, logonType: '2,10', by: 'actor' })); const ntlm = useApi<Top>(top({ ...s.params, eventId: 4776, by: 'actor' }));
  const list = (r: typeof who, to: (k: string, l: string | null) => string, color?: string, label?: (k: string, l: string | null) => string) => <State {...r} empty={r.data && !r.data.rows.length}>{r.data && <Bars color={color} rows={r.data.rows.map(x => ({ key: x.key!, title: x.key!, label: label?.(x.key!, x.label) ?? <>{r.data!.names[x.key!]?.name ?? x.label} <span className="muted">{r.data!.names[x.key!]?.domain}</span></>, count: x.count, to: to(x.key!, x.label) }))} />}</State>;
  const byLabel = (x: Top | undefined) => Object.values((x?.rows ?? []).reduce<Record<string, { key: string; label: string; count: number }>>((m, y) => { const l = statusText(y.key); const o = m[l]; m[l] = o ? { ...o, key: `${o.key},${y.key}`, count: o.count + y.count } : { key: y.key!, label: l, count: y.count }; return m; }, {})).sort((a, b) => b.count - a.count);
  const person = (k: string, l: string | null) => (k.startsWith('S-1-5-21') ? `/tozsamosc/${k}` : '/zdarzenia' + qs({ actor: l, category: 'logon' })); const red = 'var(--s8)';
  return <>
    <div className="head"><h1>{tr('Logowania', 'Logons')}</h1></div>
    <div className="grid">
      <div className="card c7"><h2>{tr('Logowania użytkowników', 'User logons')}</h2><State {...all} empty={all.data && !all.data.length}>{all.data && <TimeBars data={all.data} series={resultSeries} />}</State></div>
      <div className="card c5"><h2>{tr('Kiedy: dzień tygodnia i godzina', 'When: weekday and hour')}</h2><State {...all} empty={all.data && !all.data.length}>{all.data && (d ? <div className="note">{tr('Mapa godzin jest dostępna dla zakresu do 31 dni.', 'The hour map is available for ranges up to 31 days.')}</div> : <Heat data={all.data} />)}</State></div>
      <div className="card c8"><h2>{tr('Nieudane logowania', 'Failed logons')}</h2><State {...bad} empty={bad.data && !bad.data.length}>{bad.data && <TimeBars data={bad.data} series={[resultSeries[1]]} />}</State></div>
      <div className="card c4"><h2>{tr('Przyczyny', 'Reasons')}</h2><State {...why} empty={why.data && !why.data.rows.length}>{why.data && <Bars color={red} rows={byLabel(why.data).map(x => ({ ...x, title: x.key, to: '/zdarzenia' + qs({ status: x.key, category: 'logon', success: false }) }))} />}</State></div>
      <div className="card c4"><h2>{tr('Konta z błędami', 'Accounts with failures')}</h2>{list(who, person, red)}</div><div className="card c4"><h2>{tr('Adresy z błędami', 'Addresses with failures')}</h2>{list(ip, k => '/zdarzenia' + qs({ ip: k, category: 'logon', success: false }), red)}</div><div className="card c4"><h2>{tr('Komputery z błędami', 'Computers with failures')}</h2>{list(host, k => '/zdarzenia' + qs({ host: k, category: 'logon', success: false }), red)}</div>
      <div className="card flush c12"><div className="chead"><h2>{tr('Blokady kont', 'Account lockouts')}</h2><L to={'/zdarzenia' + qs({ action: 'user_locked,user_unlocked' })}>{tr('wszystkie', 'all')}</L></div><EventTable filter={{ action: 'user_locked,user_unlocked' }} limit={8} none={tr('Brak blokad w wybranym zakresie.', 'No lockouts in the selected range.')} /></div>
      <div className="card c4"><h2>{tr('Typy udanych logowań', 'Successful logon types')}</h2>{list(typ, k => '/zdarzenia' + qs({ logonType: k, eventId: 4624 }), undefined, k => logonTypes[+k] ?? k)}</div><div className="card c4"><h2>{tr('Logowania lokalne i RDP', 'Local and RDP logons')}</h2>{list(rdp, person)}</div><div className="card c4"><h2>{tr('Kto jeszcze używa NTLM', 'Who still uses NTLM')}</h2>{list(ntlm, person)}</div>
    </div>
  </>;
}
