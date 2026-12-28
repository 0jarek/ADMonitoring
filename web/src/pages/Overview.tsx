import { qs, useApi, type AlertCount, type Bucket, type Health, type Top } from '../api';
import { lang, tr } from '../i18n';
import { Bars, daily, TimeBars } from '../charts';
import { EventTable } from '../events';
import { categories, changeCategories, severities } from '../labels';
import { L, useScope } from '../scope';
import { ago, catColor, n, Sev, State } from '../ui';

export const changeSeries = changeCategories.map(c => ({ key: c, label: categories[c], color: catColor(c) }));
export const resultSeries = [{ key: 'success', label: tr('Udane', 'Successful'), color: 'var(--s1)' }, { key: 'failure', label: tr('Nieudane', 'Failed'), color: 'var(--s8)' }];

export function Overview() {
  const s = useScope(); const d = daily(s.from, s.to); const changes = { ...s.params, category: changeCategories };
  const counts = useApi<AlertCount[]>('/alerts/counts' + qs({ status: 'open', domain: s.domains }), 60); const health = useApi<Health>('/health', 60);
  const tl = useApi<Bucket[]>('/timeline' + qs({ ...changes, by: 'category', daily: d })); const fails = useApi<Bucket[]>('/timeline' + qs({ ...s.params, category: 'logon', success: false, by: 'success', daily: d }));
  const who = useApi<Top>('/top' + qs({ ...changes, by: 'actor', limit: 8, noMachines: true })); const locked = useApi<Top>('/top' + qs({ ...s.params, action: 'user_locked', by: 'target', limit: 8 })); const ips = useApi<Top>('/top' + qs({ ...s.params, category: 'logon', success: false, by: 'ip', limit: 8 }));
  const bySev = (x: string) => counts.data?.filter(a => a.severity === x).reduce((m, a) => m + a.count, 0) ?? 0; const a = health.data?.agents[0]; const late = a && Date.now() - +new Date(a.sentAt) > 5 * 60e3;
  return <>
    <div className="head"><h1>{tr('Przegląd', 'Overview')}</h1></div>
    <div className="figs">
      {['critical', 'high', 'medium'].map(x => <L key={x} to={'/alerty' + qs({ severity: x })}><b>{counts.data ? n(bySev(x)) : '…'}</b><span><Sev s={x} label={false} />{(lang === 'en' ? { critical: 'new critical', high: 'new high', medium: 'new medium' } : { critical: 'nowe krytyczne', high: 'nowe wysokie', medium: 'nowe średnie' } as Record<string, string>)[x] ?? severities[x]}</span></L>)}
      <L to={'/zdarzenia' + qs({ action: 'member_added,member_removed', privileged: true })}><b><Count q={qs({ ...s.params, action: 'member_added,member_removed', privileged: true })} /></b><span>{tr('zmian w grupach uprzywilejowanych', 'privileged group changes')}</span></L>
      <L to={'/zdarzenia' + qs({ action: 'user_locked' })}><b><Count q={qs({ ...s.params, action: 'user_locked' })} /></b><span>{tr('blokad kont', 'account lockouts')}</span></L>
      <L to="/zbieranie"><b>{!health.data ? '…' : !a ? tr('Brak', 'None') : late ? tr('Cisza', 'Silent') : tr('Działa', 'Working')}</b><span>{a ? `${tr('zbieranie, sygnał', 'collection, signal')} ${ago(a.sentAt)}` : tr('agent się nie zgłosił', 'agent has not reported')}</span></L>
    </div>
    <div className="grid">
      <div className="card c8"><div className="chead"><h2>{tr('Zmiany w Active Directory', 'Active Directory changes')}</h2></div><State {...tl} empty={tl.data && !tl.data.length}>{tl.data && <TimeBars data={tl.data} series={changeSeries} height={300} />}</State></div>
      <div className="card c4"><div className="chead"><h2>{tr('Kto zmieniał najwięcej', 'Top changers')}</h2></div><State {...who} empty={who.data && !who.data.rows.length}>{who.data && <Bars rows={who.data.rows.map(r => ({ key: r.key!, label: <>{who.data!.names[r.key!]?.name ?? r.label} <span className="muted">{who.data!.names[r.key!]?.domain ?? ''}</span></>, title: r.key!, count: r.count, to: r.key!.startsWith('S-1-5-21') ? `/tozsamosc/${r.key}` : '/zdarzenia' + qs({ actor: r.label }) }))} />}</State></div>
      <div className="card flush c12"><div className="chead"><h2>{tr('Ostatnie zmiany w grupach uprzywilejowanych', 'Recent privileged group changes')}</h2><L to={'/zdarzenia' + qs({ privileged: true, category: 'group' })}>{tr('wszystkie', 'all')}</L></div><EventTable filter={{ action: 'member_added,member_removed', privileged: true }} limit={6} /></div>
      <div className="card c4"><div className="chead"><h2>{tr('Nieudane logowania', 'Failed logons')}</h2><L to="/logowania">{tr('analiza', 'analysis')}</L></div><State {...fails} empty={fails.data && !fails.data.length}>{fails.data && <TimeBars data={fails.data} series={[resultSeries[1]]} height={170} />}</State></div>
      <div className="card c4"><div className="chead"><h2>{tr('Źródła nieudanych logowań', 'Failed logon sources')}</h2></div><State {...ips} empty={ips.data && !ips.data.rows.length}>{ips.data && <Bars color="var(--s8)" rows={ips.data.rows.map(r => ({ key: r.key!, label: r.key, count: r.count, to: '/zdarzenia' + qs({ ip: r.key, category: 'logon', success: false }) }))} />}</State></div>
      <div className="card c4"><div className="chead"><h2>{tr('Najczęściej blokowane konta', 'Most locked accounts')}</h2></div><State {...locked} empty={locked.data && !locked.data.rows.length}>{locked.data && <Bars rows={locked.data.rows.map(r => ({ key: r.key!, label: <>{locked.data!.names[r.key!]?.name ?? r.label} <span className="muted">{locked.data!.names[r.key!]?.domain}</span></>, title: r.key!, count: r.count, to: `/tozsamosc/${r.key}` }))} />}</State></div>
    </div>
  </>;
}
export function Count({ q }: { q: string }) { const { data, error } = useApi<{ count: number }>('/events/count' + q); return <>{data ? n(data.count) : error ? '?' : '…'}</>; }
