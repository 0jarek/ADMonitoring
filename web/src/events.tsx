import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { api, qs, useApi, type EventDetail, type EventPage, type EventRow, type Names, type Origin, type Params } from './api';
import { tr } from './i18n';
import { actionName, attr, attributes, categories, detail, empty, logonTypes, rdn, statusText, subject, uacText, value } from './labels';
import { useMe } from './me';
import { AlertFromEvent } from './RuleEditor';
import { fromEvent } from './rules';
import { L, useScope } from './scope';
import { Cat, Copy, Drawer, Ident, State, Time } from './ui';

function Subject({ e, names, gpos }: { e: EventRow; names: Names; gpos: Names }) {
  const s = subject(e, names, gpos); const d = detail(e, names, gpos);
  if (e.category === 'certificate' && e.objectDn) return <>{e.objectClass === 'pKICertificateTemplate' && e.objectGuid ? <L to={`/certyfikaty?szablon=${encodeURIComponent(e.objectGuid.toLowerCase())}`} onClick={x => x.stopPropagation()}>{s.text}</L> : s.text}{d && <span className="muted">{': '}{d}</span>}</>;
  const head = !s.text || (e.category === 'certificate' && s.text === e.attribute) ? null : s.gpo ? <L to={`/gpo/${s.gpo}`} onClick={x => x.stopPropagation()}>{s.text}</L> : s.id ? <L to={`/tozsamosc/${s.id}`} onClick={x => x.stopPropagation()}>{s.text}</L> : s.text;
  if (e.action === 'member_added' || e.action === 'member_removed') return <><Ident sid={e.memberSid} name={rdn(e.memberName) || null} names={names} /> {e.action === 'member_added' ? '→' : '←'} {head}</>;
  return <>{head}{head && d ? <span className="muted">{': '}{d}</span> : d}</>;
}

const from = (e: EventRow, o?: Origin) => e.sourceIp ?? e.sourceHost ?? o?.ip ?? o?.host ?? null;
const Result = ({ e }: { e: EventRow }) => (e.success ? null : <span className="tag bad" title={e.status ?? ''}>{statusText(e.status) || tr('niepowodzenie', 'failure')}</span>);

export function EventTable({ filter, scoped = true, limit = 50, hide = [], none }: { filter: Params; scoped?: boolean; limit?: number; hide?: ('actor' | 'computer' | 'subject')[]; none?: string }) {
  const scope = useScope(); const [open, setOpen] = useState<{ id: number; time: string } | null>(null);
  const base = qs({ ...(scoped ? scope.params : { domain: scope.domains }), ...filter, limit });
  const [p, setP] = useState<{ base: string; pages: EventPage[]; loading: boolean; error?: string }>({ base: '', pages: [], loading: true });
  useEffect(() => {
    const c = new AbortController(); setP(o => ({ ...o, loading: true, error: undefined }));
    api<EventPage>('/events' + base, 'GET', undefined, c.signal).then(x => setP({ base, pages: [x], loading: false }), e => { if (!c.signal.aborted) setP({ base, pages: [], loading: false, error: e.message }); });
    return () => c.abort();
  }, [base]);
  const last = p.pages.at(-1); const more = async () => { setP(o => ({ ...o, loading: true })); try { const x = await api<EventPage>(`/events${base}&cursor=${encodeURIComponent(last!.next!)}`); setP(o => (o.base === base ? { ...o, pages: [...o.pages, x], loading: false } : o)); } catch (e) { setP(o => ({ ...o, loading: false, error: (e as Error).message })); } };
  const rows = p.pages.flatMap(x => x.rows.map(e => ({ e, x, o: x.origins.find(o => o.eventId === e.id) })));
  return <>
    <State loading={p.loading} error={p.error} empty={p.pages.length ? rows.length === 0 : undefined} none={none}>
      <div className="tw"><table>
        <thead><tr><th>{tr('Czas', 'Time')}</th><th>{tr('Zdarzenie', 'Event')}</th>{!hide.includes('subject') && <th>{tr('Czego dotyczy', 'Subject')}</th>}{!hide.includes('actor') && <th>{tr('Wykonawca', 'Actor')}</th>}<th>{tr('Skąd', 'From')}</th>{!hide.includes('computer') && <th>{tr('Zapisane na', 'Logged on')}</th>}</tr></thead>
        <tbody>{rows.map(({ e, x, o }) => <tr key={e.id} className={'row' + (open?.id === e.id ? ' on' : '')} tabIndex={0} onClick={() => setOpen(e)} onKeyDown={k => { if (k.key === 'Enter' && k.target === k.currentTarget) setOpen(e); }}>
          <td><Time t={e.time} /></td>
          <td className="nowrap"><span className="sev"><i className="dot" title={categories[e.category]} style={{ background: e.category === 'logon' ? 'var(--ink3)' : undefined }} data-cat={e.category} />{actionName(e)}</span> <Result e={e} /></td>
          {!hide.includes('subject') && <td className="wrap"><Subject e={e} names={x.names} gpos={x.gpos} /></td>}
          {!hide.includes('actor') && <td><Ident sid={e.actorSid} name={e.actorName} domain={e.actorDomain} names={x.names} /></td>}
          <td className="nowrap">{from(e, o) ? <span title={o && !e.sourceIp ? `${tr('z logowania w tej samej sesji', 'from the logon of the same session')} (${logonTypes[o.logonType ?? -1] ?? ''})` : undefined}>{from(e, o)}{e.sourceIp && e.sourceHost ? <span className="muted"> {e.sourceHost}</span> : null}</span> : <span className="muted">-</span>}</td>
          {!hide.includes('computer') && <td className="nowrap" title={e.computer}>{e.computer.split('.')[0]}<span className="muted"> {e.domain}</span></td>}
        </tr>)}</tbody></table></div>
      {last?.next && <div style={{ padding: 12, textAlign: 'center' }}><button className="btn" disabled={p.loading} onClick={more}>{tr('Pokaż starsze', 'Show older')}</button></div>}
    </State>
    {open && <EventDrawer id={open.id} time={open.time} onClose={() => setOpen(null)} onOpen={setOpen} />}
  </>;
}

const Section = ({ t, children }: { t: string; children: ReactNode }) => <section><h3>{t}</h3>{children}</section>;

const anonHelp = tr('Bez danych organizacji: SID-y domen, konta, domeny, komputery, adresy IP i dane osobowe zastąpione stałymi zamiennikami. To samo konto ma ten sam zamiennik we wszystkich eventach.', 'Without organization data: domain SIDs, accounts, domains, computers, IP addresses and personal data replaced with stable substitutes. The same account gets the same substitute in every event.');

export function EventDrawer({ id, time, onClose, onOpen }: { id: number; time: string; onClose: () => void; onOpen: (e: { id: number; time: string }) => void }) {
  const { data: d, loading, error } = useApi<EventDetail>(`/events/${id}${qs({ time })}`); const [raw, setRaw] = useState(false); const [alarm, setAlarm] = useState(false); const [saved, setSaved] = useState(false); const me = useMe(); const e = d?.event;
  const anon = () => api<{ xml: string | null; message: string | null }>(`/events/${id}/anonymized${qs({ time })}`);
  const fields = useMemo(() => { try { return Object.entries(JSON.parse(e?.data ?? '{}') as Record<string, string>); } catch { return []; } }, [e]);
  return <><Drawer onClose={onClose} title={e ? <><h2>{actionName(e)}</h2><div className="chips small muted" style={{ marginTop: 4 }}><Cat c={e.category} /><Time t={e.time} /><span>{e.domain}</span><Result e={e} /></div></> : <h2>{tr('Zdarzenie', 'Event')}</h2>}>
    <State loading={loading} error={error} empty={d ? false : undefined}>{d && e && <div style={{ display: 'grid', gap: 20 }}>
      {me.isAdmin && (saved ? <p className="note" role="status">{tr('Alert zapisany. Działa od teraz, dla nowych zdarzeń. Zmienisz go w Administracja > Reguły alertów.', 'Alert saved. It works from now on, for new events. Change it in Administration > Alert rules.')}</p> : <div><button className="btn" onClick={() => setAlarm(true)}>{tr('Alarmuj o takich zdarzeniach', 'Alert me about events like this')}</button></div>)}
      <Section t={tr('Kto, co i skąd', 'Who, what and from where')}><dl className="facts">
        <dt>{tr('Wykonawca', 'Actor')}</dt><dd><Ident sid={e.actorSid} name={e.actorName} domain={e.actorDomain} names={d.names} />{e.actorDomain && <span className="muted"> {e.actorDomain}</span>}{e.actorSid && <div className="mono small muted">{e.actorSid}{e.actorSidSource === 'directory' && tr(' (SID dopasowany po nazwie, nie było go w evencie)', ' (SID matched by name, it was not in the event)')}</div>}</dd>
        {(e.targetName || e.targetSid) && <><dt>{e.category === 'group' ? tr('Grupa', 'Group') : tr('Cel', 'Target')}</dt><dd><Ident sid={e.targetSid} name={e.targetName} domain={e.targetDomain} names={d.names} />{e.targetSid && <div className="mono small muted">{e.targetSid}</div>}</dd></>}
        {(e.memberSid || e.memberName) && <><dt>{tr('Członek', 'Member')}</dt><dd><Ident sid={e.memberSid} name={rdn(e.memberName) || null} names={d.names} /><div className="mono small muted">{e.memberSid}</div></dd></>}
        {e.objectDn && <><dt>{tr('Obiekt', 'Object')}</dt><dd><Subject e={{ ...e, attribute: null }} names={d.names} gpos={d.gpos} /><div className="mono small muted">{e.objectDn}</div></dd></>}
        {(e.sourceIp || e.sourceHost) && <><dt>{tr('Adres', 'Address')}</dt><dd>{[e.sourceIp, e.sourceHost].filter(Boolean).join(', ')}</dd></>}
        {d.origin && <><dt>{tr('Skąd sesja', 'Session from')}</dt><dd>{[d.origin.ip, d.origin.host].filter(Boolean).join(', ') || tr('lokalnie', 'local')}{d.origin.logonType !== null && `, ${tr('logowanie', 'logon')} ${logonTypes[d.origin.logonType] ?? d.origin.logonType}`} <button className="btn link" onClick={() => onOpen({ id: d.origin!.logonEventId, time: d.origin!.time })}>{tr('pokaż logowanie', 'show logon')}</button></dd></>}
        {e.logonType !== null && <><dt>{tr('Typ logowania', 'Logon type')}</dt><dd>{e.logonType}: {logonTypes[e.logonType] ?? ''}</dd></>}
        {e.status && e.status !== '0x0' && <><dt>{tr('Status', 'Status')}</dt><dd>{statusText(e.status)} <span className="mono muted">{e.status}</span></dd></>}
        <dt>{tr('Zapisane na', 'Logged on')}</dt><dd>{e.computer}, {e.channel} {e.eventId}, {tr('rekord', 'record')} {e.recordId}</dd>
      </dl></Section>

      {d.changes.length > 0 && <Section t={tr('Co się zmieniło', 'What changed')}>{d.changes.map((c, i) => <div key={i}><div className="small" style={{ marginBottom: 4 }}><b>{attr(c.attribute)}</b>{attributes[c.attribute] && <span className="mono muted"> {c.attribute}</span>}</div>
        {c.attribute.toLowerCase() === 'ntsecuritydescriptor' ? <Acl d={d} /> : <div className="diff">{c.before.map((v, k) => <div key={'b' + k} className="del">{value(c.attribute, v, d.gpos) || empty}</div>)}{c.after.map((v, k) => <div key={'a' + k} className="add">{value(c.attribute, v, d.gpos) || empty}</div>)}</div>}</div>)}</Section>}

      <Section t={tr('Korelacje', 'Correlations')}><div className="chips">
        {e.actorLogonId && !['0x3e7', '0x3e4', '0x3e5'].includes(e.actorLogonId) && <Pivot e={e} f={{ logonId: e.actorLogonId, computer: e.computer }} days={2}>{tr('Ta sama sesja', 'Same session')}</Pivot>}
        {e.actorSid?.startsWith('S-1-5-21') && <Pivot e={e} f={{ sid: e.actorSid }} minutes={60}>{tr('Wykonawca, ±1 godzina', 'Actor, ±1 hour')}</Pivot>}
        {e.targetSid?.startsWith('S-1-5-21') && <Pivot e={e} f={{ sid: e.targetSid }} days={30}>{tr('Historia celu', 'Target history')}</Pivot>}
        {e.memberSid && <Pivot e={e} f={{ sid: e.memberSid }} days={30}>{tr('Historia członka', 'Member history')}</Pivot>}
        {e.objectGuid && <Pivot e={e} f={{ objectGuid: e.objectGuid }} days={90}>{tr('Historia obiektu', 'Object history')}</Pivot>}
        {e.category === 'certificate' && e.correlationId && !e.objectDn && <Pivot e={e} f={{ correlationId: e.correlationId }} days={400}>{tr('Ten sam certyfikat (wydanie, unieważnienie)', 'Same certificate (issuance, revocation)')}</Pivot>}
        {(e.sourceIp ?? d.origin?.ip) && <Pivot e={e} f={{ ip: e.sourceIp ?? d.origin!.ip }} days={1}>{tr('Ten sam adres IP', 'Same IP address')}</Pivot>}
        <Pivot e={e} f={{ computer: e.computer }} minutes={5}>{tr('Ten komputer, ±5 minut', 'This computer, ±5 minutes')}</Pivot>
      </div></Section>

      {d.related.length > 0 && <Section t={`${tr('Ta sama operacja', 'Same operation')} (${d.related.length})`}><div className="tw"><table><tbody>{d.related.map(r => <tr key={r.id} className="row" onClick={() => onOpen(r)}><td><Time t={r.time} /></td><td>{actionName(r)}</td><td className="wrap"><Subject e={r} names={d.names} gpos={d.gpos} /></td></tr>)}</tbody></table></div></Section>}

      <Section t={tr('Wszystkie pola', 'All fields')}><dl className="facts small">{fields.map(([k, v]) => <div key={k} style={{ display: 'contents' }}><dt>{k}</dt><dd className="mono">{v === '' ? '-' : /UserAccountControl|UacValue/.test(k) && /^0x/.test(v) ? `${v} ${k.includes('Uac') ? `(${uacText(parseInt(v, 16))})` : ''}` : v}</dd></div>)}</dl></Section>
      {d.message && <Section t={tr('Opis z Windows', 'Windows message')}><div className="chips"><Copy text={d.message} /><Copy get={() => anon().then(x => x.message ?? '')} label={tr('kopiuj zanonimizowane', 'copy anonymized')} title={anonHelp} /></div><pre>{d.message}</pre></Section>}
      <Section t={tr('Oryginalny event', 'Original event')}>{d.canSeeRaw ? <><div className="chips"><button className="btn" onClick={() => setRaw(!raw)}>{raw ? tr('Ukryj XML', 'Hide XML') : tr('Pokaż XML', 'Show XML')}</button><Copy text={e.xml} /><Copy get={() => anon().then(x => x.xml ?? '')} label={tr('kopiuj zanonimizowane', 'copy anonymized')} title={anonHelp} /></div>{raw && <pre>{e.xml}</pre>}</> : <p className="muted">{tr('Surowy XML widzi rola Audytor i wyższe.', 'Raw XML is visible to the Auditor role and above.')}</p>}</Section>
    </div>}</State>
  </Drawer>{alarm && d && e && <AlertFromEvent prefill={fromEvent(e, d)} onClose={() => setAlarm(false)} onSaved={() => { setAlarm(false); setSaved(true); }} />}</>;
}

export function Acl({ d }: { d: Pick<EventDetail, 'acl' | 'names'> }) {
  const own = d.acl.filter(a => !a.inherited); const inh = d.acl.length - own.length;
  if (!d.acl.length) return <p className="muted">{tr('Bez różnic we wpisach dostępu (zmienił się właściciel, kolejność albo brakuje drugiej wersji).', 'No differences in access entries (the owner or order changed, or the other version is missing).')}</p>;
  return <div className="diff">{own.map((a, i) => <div key={i} className={a.added ? 'add' : 'del'}>{!a.allow && <b>{tr('Odmowa', 'Deny')} </b>}<Ident sid={a.trustee} name={a.trustee} names={d.names} />: {a.rights} {a.critical && <span className="tag bad">{tr('niebezpieczne', 'dangerous')}</span>}</div>)}{inh > 0 && <p className="muted small">{tr('oraz', 'and')} {inh} {tr('zmian odziedziczonych', 'inherited changes')}</p>}</div>;
}

function Pivot({ e, f, days, minutes, children }: { e: EventRow; f: Params; days?: number; minutes?: number; children: ReactNode }) {
  const ms = (minutes ?? (days ?? 1) * 1440) * 60e3; const t = new Date(e.time).getTime();
  return <L className="chip" to={'/zdarzenia' + qs({ ...f, t: 'c', f: new Date(t - ms).toISOString(), u: new Date(Math.min(t + ms, Date.now() + 60e3)).toISOString() })}>{children}</L>;
}
