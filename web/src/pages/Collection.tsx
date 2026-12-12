import { useApi, type Health } from '../api';
import { tr } from '../i18n';
import { ago, fmtDay, n, State, Time } from '../ui';

const mb = (b: number) => `${n(Math.round(b / 1048576))} MB`;
export function Collection() {
  const r = useApi<Health>('/health', 30); const h = r.data; const now = Date.now(); const old = (t: string, min: number) => now - +new Date(t) > min * 60e3;
  return <>
    <div className="head"><h1>{tr('Zbieranie danych', 'Data collection')}</h1></div>
    <State loading={r.loading} error={r.error} empty={h ? false : undefined}>{h && <div className="grid">
      {h.agents.map(a => <div key={a.agent} className="card c12"><div className="chead"><h2>{tr('Agent na', 'Agent on')} {a.agent}</h2>{old(a.sentAt, 5) ? <span className="tag bad">{tr('brak sygnału od', 'no signal since')} {ago(a.sentAt)}</span> : <span className="tag ok">{tr('działa, sygnał', 'running, signal')} {ago(a.sentAt)}</span>}</div>
        <div className="figs"><div><b>{a.lastEventTime ? ago(a.lastEventTime) : '-'}</b><span>{tr('ostatni odczytany event', 'last event read')}</span></div><div><b>{n(a.queuedBatches)}</b><span>{tr('paczek czeka na wysłanie', 'batches waiting to send')} ({mb(a.queuedBytes)})</span></div><div><b>{n(a.missingEvents)}</b><span>{tr('brakujących eventów', 'missing events')}</span></div><div><b>{n(a.rejectedEvents)}</b><span>{tr('nieczytelnych eventów', 'unreadable events')}</span></div><div><b>{a.certificateExpires ? fmtDay(a.certificateExpires) : '-'}</b><span>{tr('ważność certyfikatu', 'certificate valid until')}</span></div></div>
        <p className="muted small">{tr('Pozycja w dzienniku Forwarded Events', 'Position in the Forwarded Events log')}: {n(a.position)}. {tr('Wersja', 'Version')} {a.version.split('+')[0]}.</p></div>)}
      {!h.agents.length && <div className="note c12">{tr('Żaden agent jeszcze się nie zgłosił.', 'No agent has reported yet.')}</div>}
      <div className="card flush c7"><div className="chead"><h2>{tr('Serwery źródłowe', 'Source servers')} ({h.sources.length})</h2></div><div className="tw"><table><thead><tr><th>{tr('Serwer', 'Server')}</th><th>{tr('Ostatni event', 'Last event')}</th><th>{tr('Odebrany', 'Received')}</th><th>{tr('Stan', 'State')}</th></tr></thead><tbody>{h.sources.map(s => <tr key={s.computer}><td>{s.computer}</td><td><Time t={s.lastEventTime} /></td><td className="nowrap">{ago(s.lastSeen)}</td><td>{old(s.lastEventTime, 1440) ? <span className="tag bad">{tr('cisza', 'silent')}</span> : old(s.lastEventTime, 60) ? <span className="tag" title={tr('Zwykły serwer może nie mieć eventów audytowych przez godziny. Ciszę kontrolerów zgłasza alert.', 'An ordinary server may have no audit events for hours. Silent domain controllers raise an alert.')}>{tr('bez nowych', 'nothing new')}</span> : <span className="tag ok">{tr('działa', 'working')}</span>}</td></tr>)}</tbody></table></div></div>
      <div className="card flush c5"><div className="chead"><h2>{tr('Synchronizacja katalogu', 'Directory synchronization')}</h2></div><div className="tw"><table><thead><tr><th>{tr('Domena', 'Domain')}</th><th className="num">{tr('Obiektów', 'Objects')}</th><th>{tr('Ostatnia', 'Last')}</th></tr></thead><tbody>{h.domains.map(d => <tr key={d.domain}><td>{d.domain} <span className="muted">{d.netbios}</span></td><td className="num">{n(d.objectCount)}</td><td className="nowrap">{ago(d.syncedAt)} {old(d.syncedAt, 180) && <span className="tag bad">{tr('stara', 'stale')}</span>}</td></tr>)}</tbody></table></div></div>
    </div>}</State>
  </>;
}
