import { useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { api, type ApiError, qs, useApi, type Alert, type AlertCount, type Rule } from '../api';
import { lang, tr } from '../i18n';
import { alertStatuses, severities } from '../labels';
import { useMe } from '../me';
import { L, useScope } from '../scope';
import { Drawer, Err, n, Sev, State, Time } from '../ui';

/** Alert prowadzi do zdarzeń, które go wywołały. Bez własnego czasu: od doby przed do godziny po. */
export function alertLink(a: Alert) {
  const q = JSON.parse(a.query) as Record<string, string>; const { from, to, domain, ...rest } = q;
  const page = rest._page === 'files' ? '/pliki' : '/zdarzenia'; delete rest._page;
  // alert mógł urosnąć po zapisaniu zakresu
  const until = to && +new Date(to) <= +new Date(a.lastEvent) ? new Date(+new Date(a.lastEvent) + 1000).toISOString() : to;
  return page + qs({ ...rest, d: domain, t: 'c', f: from ?? new Date(+new Date(a.firstEvent) - 3600e3).toISOString(), u: until ?? new Date(+new Date(a.lastEvent) + 3600e3).toISOString() });
}

/** Tyle alertów zwraca serwer naraz i tyle można zmienić jednym ruchem. */
const PAGE = 500;
export function Alerts() {
  const [sp, setSp] = useSearchParams(); const s = useScope(); const status = sp.get('status') ?? 'open', sev = sp.get('severity') ?? '', rule = sp.get('rule') ?? ''; const [open, setOpen] = useState<string | null>(sp.get('alert'));       // odnośnik z powiadomienia
  const put = (k: string, v: string) => { const x = new URLSearchParams(sp); if (v) x.set(k, v); else x.delete(k); if (k !== 'p') x.delete('p'); setSp(x); }; const page = Math.max(0, Math.floor(+(sp.get('p') ?? 0)) || 0);
  const days = Math.max(1, Math.ceil((Date.now() - +s.from) / 86400e3)); const scope = { status: status === 'all' ? '' : status, domain: s.domains, days: status === 'open' || status === 'in_progress' ? undefined : days };
  const r = useApi<Alert[]>('/alerts' + qs({ ...scope, severity: sev, rule, offset: page * PAGE }), 60); const counts = useApi<AlertCount[]>('/alerts/counts' + qs(scope), 60);
  const custom = useApi<Record<string, string>>('/rule-names'); const nameOf = (k: string) => ruleNames[k] ?? custom.data?.[k] ?? k;
  const rows = r.data; const count = (k: 'severity' | 'rule') => Object.entries((counts.data ?? []).reduce<Record<string, number>>((m, c) => ({ ...m, [c[k]]: (m[c[k]] ?? 0) + c.count }), {})).sort((a, b) => b[1] - a[1]);
  const total = (counts.data ?? []).filter(c => (!sev || c.severity === sev) && (!rule || c.rule === rule)).reduce((m, c) => m + c.count, 0);
  // zaznaczenie pamięta stan alertu z chwili zaznaczenia: jeśli dojdą nowe zdarzenia, serwer go pominie
  const me = useMe(); const [picked, setPicked] = useState<Map<string, Alert>>(new Map()); const [msg, setMsg] = useState(''); const can = (a: Alert) => (me.levels[a.domain] ?? 0) >= 3;
  // po zmianie filtra stare wiersze są na ekranie do przyjścia nowych; nie wolno na nich działać
  const mine = r.stale ? [] : rows?.filter(can) ?? []; const sel = mine.filter(a => picked.has(a.id)).map(a => picked.get(a.id)!); const all = mine.length > 0 && sel.length === mine.length;
  const pick = (l: Alert[], on: boolean) => { setMsg(''); setPicked(o => { const m = new Map(o); for (const a of l) if (on) m.set(a.id, m.get(a.id) ?? a); else m.delete(a.id); return m; }); };
  return <>
    <div className="head"><h1>{tr('Alerty', 'Alerts')}</h1></div>
    <div className="tabs">{Object.entries({ ...alertStatuses, all: tr('Wszystkie', 'All') }).map(([k, v]) => <button key={k} className={status === k ? 'on' : ''} onClick={() => put('status', k)}>{k === 'open' ? tr('Nowe', 'New') : k === 'closed' ? tr('Zamknięte', 'Closed') : k === 'false_positive' ? tr('Fałszywe alarmy', 'False positives') : v}</button>)}</div>
    <div className="chips">{Object.keys(severities).slice(0, 3).map(k => <button key={k} className={'chip' + (sev === k ? ' on' : '')} aria-pressed={sev === k} onClick={() => put('severity', sev === k ? '' : k)}><Sev s={k} /> {count('severity').find(x => x[0] === k)?.[1] ?? 0}</button>)}
      <select style={{ width: 'auto' }} aria-label={tr('Reguła', 'Rule')} value={rule} onChange={e => put('rule', e.target.value)}><option value="">{tr('Wszystkie reguły', 'All rules')}</option>{count('rule').map(([k, c]) => <option key={k} value={k}>{nameOf(k)} ({c})</option>)}</select></div>
    {msg && <p className="note" role="status" style={{ marginBottom: 12 }}>{msg}</p>}
    {sel.length > 0 && <Bulk sel={sel} status={status} onClear={() => setPicked(new Map())} onDone={t => { setPicked(new Map()); setMsg(t); put('p', ''); r.reload(); counts.reload(); }} />}
    <div className="card flush"><State {...r} empty={rows && !rows.length} none={status === 'open' ? tr('Nie ma nowych alertów.', 'There are no new alerts.') : tr('Brak alertów dla tych filtrów.', 'No alerts match these filters.')}><div className="tw"><table><thead><tr>{mine.length > 0 && <th><input type="checkbox" aria-label={tr('Zaznacz wszystkie widoczne', 'Select all shown')} title={tr('Zaznacz wszystkie widoczne', 'Select all shown')} checked={all} ref={e => { if (e) e.indeterminate = sel.length > 0 && !all; }} onChange={() => pick(mine, !all)} /></th>}<th>{tr('Ważność', 'Severity')}</th><th>Alert</th><th>{tr('Domena', 'Domain')}</th><th className="num">{tr('Zdarzeń', 'Events')}</th><th>{tr('Ostatnio', 'Last')}</th><th>Status</th></tr></thead><tbody>
      {rows?.map(a => <tr key={a.id} className={'row' + (open === a.id ? ' on' : '')} tabIndex={0} onClick={() => setOpen(a.id)} onKeyDown={e => { if (e.key === 'Enter' && e.target === e.currentTarget) setOpen(a.id); }}>{mine.length > 0 && <td onClick={e => e.stopPropagation()}>{can(a) && <input type="checkbox" aria-label={`${tr('Zaznacz', 'Select')}: ${a.title}`} checked={picked.has(a.id)} onChange={e => pick([a], e.target.checked)} />}</td>}<td><Sev s={a.severity} /></td><td className="wrap"><b>{a.title}</b><div className="muted small">{a.details.length > 220 ? a.details.slice(0, 220) + '…' : a.details}</div></td><td className="nowrap">{a.domain}</td><td className="num">{n(a.eventCount)}</td><td><Time t={a.lastEvent} /></td><td className="nowrap">{alertStatuses[a.status]}{a.assignedTo && <div className="muted small">{a.assignedTo}</div>}</td></tr>)}
    </tbody></table></div></State></div>
    {(total > PAGE || page > 0) && <div className="chips" style={{ marginTop: 10 }}><button className="btn" disabled={page === 0} onClick={() => put('p', page > 1 ? String(page - 1) : '')}>← {tr('Nowsze', 'Newer')}</button><span className="muted">{n(page * PAGE + (rows?.length ? 1 : 0))}-{n(page * PAGE + (rows?.length ?? 0))} {tr('z', 'of')} {n(total)}</span><button className="btn" disabled={(page + 1) * PAGE >= total} onClick={() => put('p', String(page + 1))}>{tr('Starsze', 'Older')} →</button></div>}
    {open && <AlertDrawer key={open} id={open} onClose={() => { setOpen(null); if (sp.has('alert')) put('alert', ''); }} onChange={() => { r.reload(); counts.reload(); }} />}
  </>;
}
export const ruleNames: Record<string, string> = lang === 'en' ? { files_mass_change: 'Files: mass change or deletion', files_mass_read: 'Files: mass read', files_watched: 'Files: watched folder', files_denied: 'Files: many access denials', files_broad_access: 'Files: access for everyone', files_audit_off: 'Files: auditing reduced', files_share_changed: 'Files: share changed', files_server_silent: 'Files: silent server', cert_impersonation: 'Certificate for another account', cert_powerful: 'Powerful certificate', cert_template_risk: 'Dangerous certificate template', pki_trust_changed: 'New logon CA', ca_config_changed: 'CA settings', pki_object_changed: 'Certificate template change', privileged_member_added: 'Privileged group', dangerous_acl: 'Dangerous permissions', log_cleared: 'Log cleared', sid_history: 'SID history', password_spray: 'Password spray', brute_force: 'Password guessing', success_after_failures: 'Success after failures', notify_failed: 'Notifications failing', gpo_sensitive: 'Sensitive GPO change', gpo_bypass: 'GPO changed outside editor', kerberoasting: 'Kerberoasting', mass_lockout: 'Mass lockouts', preauth_disabled: 'Preauth disabled', short_lived_account: 'Short-lived account', service_on_dc: 'Service on DC', dsrm_password: 'DSRM password', trust_changed: 'Trust', policy_changed: 'Policy change', gpo_changed: 'GPO change', spn_added: 'SPN added', task_on_dc: 'Task on DC', source_silent: 'Silent source', agent_problem: 'WEC agent' }
  : { files_mass_change: 'Pliki: masowa zmiana lub usuwanie', files_mass_read: 'Pliki: masowy odczyt', files_watched: 'Pliki: folder pod nadzorem', files_denied: 'Pliki: wiele odmów dostępu', files_broad_access: 'Pliki: dostęp dla wszystkich', files_audit_off: 'Pliki: ograniczony audyt', files_share_changed: 'Pliki: zmiana udziału', files_server_silent: 'Pliki: serwer milczy', cert_impersonation: 'Certyfikat na cudze konto', cert_powerful: 'Certyfikat do działania za innych', cert_template_risk: 'Niebezpieczny szablon', pki_trust_changed: 'Nowy urząd do logowania', ca_config_changed: 'Ustawienia urzędu', pki_object_changed: 'Zmiana szablonu certyfikatu', privileged_member_added: 'Grupa uprzywilejowana', dangerous_acl: 'Niebezpieczne uprawnienia', log_cleared: 'Wyczyszczony dziennik', sid_history: 'Historia SID', password_spray: 'Password spray', brute_force: 'Zgadywanie hasła', success_after_failures: 'Sukces po błędach', notify_failed: 'Powiadomienia nie wychodzą', gpo_sensitive: 'Groźna zmiana GPO', gpo_bypass: 'GPO zmienione poza edytorem', kerberoasting: 'Kerberoasting', mass_lockout: 'Masowe blokady', preauth_disabled: 'Wyłączone preauth', short_lived_account: 'Krótkotrwałe konto', service_on_dc: 'Usługa na DC', dsrm_password: 'Hasło DSRM', trust_changed: 'Relacja zaufania', policy_changed: 'Zmiana polityki', gpo_changed: 'Zmiana GPO', spn_added: 'Dodany SPN', task_on_dc: 'Zadanie na DC', source_silent: 'Cisza źródła', agent_problem: 'Agent WEC' };

/** Co robi każdy przycisk obsługi. Status alertu: Nowy → W toku → Zamknięty albo Fałszywy alarm. */
const actionsHelp: [string, string, string][] = [
  ['in_progress', tr('Zajmę się tym', 'I will handle it'), tr('alert dostaje status „W toku” i Twoją nazwę, żeby inni wiedzieli, że ktoś go już sprawdza.', 'the alert becomes “In progress” with your name, so others know someone is already checking it.')],
  ['closed', tr('Wyjaśnione, zamknij', 'Resolved, close'), tr('sprawdzone: zmiana była zamierzona albo problem usunięto. Alert znika z listy nowych.', 'checked: the change was intended or the problem was fixed. The alert leaves the new list.')],
  ['false_positive', tr('Fałszywy alarm', 'False positive'), tr('reguła zadziałała niepotrzebnie. Takie alerty widać osobno, co pomaga dostroić reguły.', 'the rule fired needlessly. These alerts are listed separately, which helps tune the rules.')],
];

/** Jedna decyzja i jedna notatka dla zaznaczonych alertów. */
function Bulk({ sel, status, onClear, onDone }: { sel: Alert[]; status: string; onClear: () => void; onDone: (text: string) => void }) {
  const [note, setNote] = useState(''); const [err, setErr] = useState<string>(); const [busy, setBusy] = useState(false); const serious = sel.filter(a => a.severity === 'critical' || a.severity === 'high').length;
  const send = (to: string, label: string) => {
    if (!confirm(`${label}: ${n(sel.length)}${serious ? tr(` (w tym krytyczne i wysokie: ${serious})`, ` (critical and high among them: ${serious})`) : ''}. ${tr('Kontynuować?', 'Continue?')}`)) return;
    setErr(undefined); setBusy(true);
    api<{ changed: number; skipped: number }>('/alerts/bulk', 'POST', { alerts: sel.map(a => ({ id: a.id, status: a.status, lastEvent: a.lastEvent, eventCount: a.eventCount })), status: to, note }).then(x => onDone(tr(`Zmienione alerty: ${x.changed}.`, `Alerts changed: ${x.changed}.`) + (x.skipped ? tr(` Pominięte: ${x.skipped}, bo mają już ten status, doszły do nich nowe zdarzenia albo ktoś je w międzyczasie zmienił. Sprawdź je jeszcze raz.`, ` Skipped: ${x.skipped}, because they already have this status, received new events or were changed by someone meanwhile. Check them again.`) : '')), e => { setBusy(false); setErr((e as Error).message); });
  };
  return <div className="card" style={{ marginBottom: 12, position: 'sticky', top: 60, zIndex: 10 }}><Err e={err} /><div className="chips"><b>{tr('Zaznaczone', 'Selected')}: {n(sel.length)}</b><button className="btn link small" onClick={onClear}>{tr('odznacz', 'clear')}</button>
    <input style={{ flex: 1, minWidth: 220 }} aria-label={tr('Wspólna notatka', 'Shared note')} placeholder={tr('Wspólna notatka (nieobowiązkowa), trafi do historii każdego alertu', 'Shared note (optional), added to the history of each alert')} value={note} maxLength={2000} onChange={e => setNote(e.target.value)} />
    {actionsHelp.filter(([k]) => k !== status).map(([k, label, help]) => <button key={k} className={'btn' + (k === 'closed' ? ' primary' : '')} title={help} disabled={busy} onClick={() => send(k, label)}>{label}</button>)}</div></div>;
}

function AlertDrawer({ id, onClose, onChange }: { id: string; onClose: () => void; onChange: () => void }) {
  const r = useApi<{ alert: Alert; rule: Rule | null; notes: { id: string; author: string; status: string; note: string; createdAt: string }[]; canHandle: boolean }>(`/alerts/${id}`); const [note, setNote] = useState(''); const [err, setErr] = useState<string>(); const a = r.data?.alert;
  const send = (status: string) => { setErr(undefined); api(`/alerts/${id}`, 'POST', { status, note, seen: { id, status: a!.status, lastEvent: a!.lastEvent, eventCount: a!.eventCount } }).then(() => { setNote(''); r.reload(); onChange(); }, e => { setErr((e as Error).message); if ((e as ApiError).status === 409) { r.reload(); onChange(); } }); };
  const done = a && (a.status === 'closed' || a.status === 'false_positive'); const shown = actionsHelp.filter(([k]) => a && a.status !== k && !(done && k !== 'in_progress'));
  return <Drawer onClose={onClose} title={a ? <><h2>{a.title}</h2><div className="chips small muted" style={{ marginTop: 4 }}><Sev s={a.severity} /><span>{a.domain}</span><span>{alertStatuses[a.status]}</span></div></> : <h2>Alert</h2>}><State loading={r.loading} error={r.error} empty={a ? false : undefined}>{a && <div style={{ display: 'grid', gap: 20 }}>
    <section><p className="wrap">{a.details}</p>{r.data!.rule && <p className="muted">{r.data!.rule.description}</p>}<dl className="facts"><dt>{tr('Pierwsze zdarzenie', 'First event')}</dt><dd><Time t={a.firstEvent} /></dd><dt>{tr('Ostatnie zdarzenie', 'Last event')}</dt><dd><Time t={a.lastEvent} /></dd>{a.subjectSid && <><dt>{tr('Dotyczy', 'Subject')}</dt><dd><L to={`/tozsamosc/${a.subjectSid}`}>{a.subjectName ?? a.subjectSid}</L></dd></>}<dt>Status</dt><dd>{alertStatuses[a.status]}{a.assignedTo && <span className="muted"> · {tr('zajmuje się', 'handled by')} {a.assignedTo}</span>}</dd></dl>
      {a.query !== '{}' && <div><L className="btn" to={alertLink(a)}>{tr('Pokaż zdarzenia', 'Show events')}</L></div>}</section>
    {r.data!.canHandle ? <section><h3>{tr('Obsługa alertu', 'Handling')}</h3><Err e={err} />
      <label className="field">{tr('Notatka (nieobowiązkowa)', 'Note (optional)')}<textarea placeholder={tr('Co sprawdzono i co ustalono? Notatka zostaje w historii alertu.', 'What was checked and found? The note stays in the alert history.')} value={note} maxLength={2000} onChange={e => setNote(e.target.value)} /></label>
      <div className="chips">{shown.map(([k, label], i) => <button key={k} className={'btn' + (i === 0 ? ' primary' : '')} onClick={() => send(k)}>{done && k === 'in_progress' ? tr('Otwórz ponownie i zajmij się', 'Reopen and handle') : label}</button>)}
        {a.status === 'in_progress' && <button className="btn" disabled={!note.trim()} onClick={() => send('in_progress')}>{tr('Tylko dodaj notatkę', 'Just add the note')}</button>}</div>
      <dl className="facts small muted" style={{ marginTop: 4 }}>{shown.map(([k, label, help]) => <div key={k} style={{ display: 'contents' }}><dt><b>{done && k === 'in_progress' ? tr('Otwórz ponownie', 'Reopen') : label}</b></dt><dd>{done && k === 'in_progress' ? tr('alert wraca do obsługi ze statusem „W toku”.', 'the alert goes back to handling as “In progress”.') : help}</dd></div>)}</dl>
    </section> : <p className="muted">{tr('Alerty w tej domenie obsługuje rola Operator.', 'Alerts in this domain are handled by the Operator role.')}</p>}
    {r.data!.notes.length > 0 && <section><h3>{tr('Historia', 'History')}</h3><div className="tl">{r.data!.notes.map(x => <div key={x.id}><span className="muted small"><Time t={x.createdAt} /></span><div><b>{x.author}</b> <span className="muted">{alertStatuses[x.status]}</span>{x.note && <div className="wrap">{x.note}</div>}</div></div>)}</div></section>}
  </div>}</State></Drawer>;
}
