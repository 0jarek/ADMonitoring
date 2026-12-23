import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { api, qs, useApi, type AceChange, type Agent, type Names, type Params } from '../api';
import { Bars, daily, TimeBars } from '../charts';
import { Acl } from '../events';
import { lang, tr } from '../i18n';
import { severities } from '../labels';
import { useMe } from '../me';
import { ObjectSearch } from '../RuleEditor';
import { L, useScope } from '../scope';
import { ago, Drawer, Err, n, State, Time } from '../ui';

export interface FileRow { id: number; time: string; lastTime: string; server: string; domain: string; recordId: number; action: string; success: boolean; path: string; target: string | null; actorSid: string | null; actorName: string | null; actorDomain: string | null; sourceIp: string | null; share: string | null; process: string | null; count: number; detail: string | null }
export interface FileServers { servers: { name: string; domain: string; lastSeen: string; lastEventTime: string }[]; agents: Agent[]; policy: { deleteAfterMonths: number | null } }
interface FileTop { key: string; name: string | null; count: number; files: number; last: string }

export const fileActions: Record<string, string> = lang === 'en'
  ? { file_created: 'Created', file_modified: 'Changed', file_deleted: 'Deleted', file_renamed: 'Renamed or moved', file_read: 'Read', file_denied: 'Access denied', file_permissions: 'Permissions changed', file_owner: 'Owner changed', file_audit_changed: 'Auditing changed', share_created: 'Share created', share_changed: 'Share changed', share_deleted: 'Share deleted', file_log_cleared: 'Log cleared' }
  : { file_created: 'Utworzenie', file_modified: 'Zmiana', file_deleted: 'Usunięcie', file_renamed: 'Zmiana nazwy lub przeniesienie', file_read: 'Odczyt', file_denied: 'Odmowa dostępu', file_permissions: 'Zmiana uprawnień', file_owner: 'Zmiana właściciela', file_audit_changed: 'Zmiana audytu', share_created: 'Nowy udział', share_changed: 'Zmiana udziału', share_deleted: 'Usunięcie udziału', file_log_cleared: 'Wyczyszczenie dziennika' };
const color: Record<string, string> = { file_created: 'var(--s6)', file_modified: 'var(--s1)', file_deleted: 'var(--s8)', file_renamed: 'var(--s7)', file_read: 'var(--ink3)', file_denied: 'var(--s4)', file_permissions: 'var(--s2)', file_owner: 'var(--s2)', file_audit_changed: 'var(--s5)', share_created: 'var(--s3)', share_changed: 'var(--s3)', share_deleted: 'var(--s3)', file_log_cleared: 'var(--s5)' };
const main = ['file_created', 'file_modified', 'file_deleted', 'file_renamed', 'file_read', 'file_denied', 'file_permissions'];
const series = [...main.map(k => ({ key: k, label: fileActions[k], color: color[k] })), { key: 'other', label: tr('Pozostałe', 'Other'), color: 'var(--s5)' }];
const fields: [string, string, string][] = [['path', tr('Ścieżka zawiera', 'Path contains'), tr('place, *.xlsx', 'payroll, *.xlsx')], ['folder', tr('Folder z zawartością', 'Folder with contents'), 'D:\\Dane\\Kadry'], ['actor', tr('Kto', 'Who'), tr('nazwa, * = dowolne', 'name, * = any')], ['ip', tr('Adres IP', 'IP address'), '10.0.0.1']];
const hidden: Record<string, string> = { exact: tr('Plik', 'File'), actorSid: tr('SID wykonawcy', 'Actor SID') };
const keys = [...fields.map(f => f[0]), ...Object.keys(hidden), 'server', 'action', 'noMachines'];
const base = (p: string) => p.replace(/\\+$/, '').split('\\').pop() || p;
const folder = (p: string) => (p.includes('\\') ? p.slice(0, p.lastIndexOf('\\')) : '');

const Who = ({ r }: { r: FileRow }) => (r.actorSid?.startsWith('S-1-5-21') ? <L to={`/tozsamosc/${r.actorSid}`} title={[r.actorDomain, r.actorSid].filter(Boolean).join('\n')} onClick={e => e.stopPropagation()}>{r.actorName}</L> : <span title={r.actorSid ?? ''}>{r.actorName ?? '-'}</span>);
const Act = ({ r }: { r: FileRow }) => <span className="sev"><i className="dot" style={{ background: color[r.action] }} />{fileActions[r.action] ?? r.action}{r.count > 1 && <span className="muted" title={tr('tyle razy w kilkanaście minut', 'times within several minutes')}>×{n(r.count)}</span>}</span>;

export function FileTable({ filter, scoped = true, limit = 100, none, onOpen, short }: { filter: Params; scoped?: boolean; limit?: number; none?: string; onOpen: (r: FileRow) => void; short?: boolean }) {
  const s = useScope(); const q = qs({ ...(scoped ? s.params : { domain: s.domains }), ...filter, limit });
  const [p, set] = useState<{ q: string; rows?: FileRow[]; next: string | null; loading: boolean; error?: string }>({ q: '', next: null, loading: true });
  useEffect(() => {
    const c = new AbortController(); set(o => ({ ...o, loading: true, error: undefined }));
    api<{ rows: FileRow[]; next: string | null }>('/files' + q, 'GET', undefined, c.signal).then(x => set({ q, ...x, loading: false }), e => { if (!c.signal.aborted) set({ q, next: null, loading: false, error: e.message }); });
    return () => c.abort();
  }, [q]);
  const more = async () => { set(o => ({ ...o, loading: true })); try { const x = await api<{ rows: FileRow[]; next: string | null }>(`/files${q}&cursor=${encodeURIComponent(p.next!)}`); set(o => (o.q === q ? { ...o, rows: [...(o.rows ?? []), ...x.rows], next: x.next, loading: false } : o)); } catch (e) { set(o => ({ ...o, loading: false, error: (e as Error).message })); } };
  return <State loading={p.loading} error={p.error} empty={p.rows ? !p.rows.length : undefined} none={none}><div className="tw"><table>
    <thead><tr><th>{tr('Czas', 'Time')}</th><th>{tr('Działanie', 'Action')}</th>{!short && <th>{tr('Plik lub folder', 'File or folder')}</th>}<th>{tr('Kto', 'Who')}</th><th>{tr('Skąd', 'From')}</th>{!short && <th>{tr('Serwer', 'Server')}</th>}</tr></thead>
    <tbody>{p.rows?.map(r => <tr key={r.id} className="row" tabIndex={0} onClick={() => onOpen(r)} onKeyDown={k => { if (k.key === 'Enter' && k.target === k.currentTarget) onOpen(r); }}>
      <td><Time t={r.time} /></td><td className="nowrap"><Act r={r} /></td>
      {!short && <td className="wrap">{base(r.path)}<div className="muted small">{folder(r.path)}{r.target && <> → {r.target}</>}</div></td>}
      <td><Who r={r} /></td><td className="nowrap">{r.sourceIp ?? (r.process ? <span title={r.process}>{tr('na serwerze', 'on the server')} <span className="muted">{base(r.process)}</span></span> : <span className="muted">-</span>)}</td>{!short && <td className="nowrap" title={r.server}>{r.server.split('.')[0]}</td>}
    </tr>)}</tbody></table></div>
    {p.next && <div style={{ padding: 12, textAlign: 'center' }}><button className="btn" disabled={p.loading} onClick={more}>{tr('Pokaż starsze', 'Show older')}</button></div>}</State>;
}

function FileDrawer({ r, onClose, onOpen }: { r: FileRow; onClose: () => void; onOpen: (r: FileRow) => void }) {
  const q = useApi<{ file: FileRow; acl: AceChange[]; auditReduced: boolean; names: Names }>(`/files/${r.id}` + qs({ time: r.time })); const d = q.data; const e = d?.file ?? r; const share = e.action.startsWith('share_');
  const x = (() => { try { return JSON.parse(e.detail ?? '{}') as Record<string, string>; } catch { return {}; } })();
  const link = (f: Params) => '/pliki' + qs(f);
  return <Drawer onClose={onClose} title={<><h2 className="wrap">{base(e.path)}</h2><div className="chips small muted" style={{ marginTop: 4 }}><Act r={e} /><Time t={e.time} /></div></>}><div style={{ display: 'grid', gap: 20 }}>
    <Err e={q.error} />
    <section><h3>{tr('Kto, co i skąd', 'Who, what and from where')}</h3><dl className="facts">
      <dt>{tr('Kto', 'Who')}</dt><dd><Who r={e} />{e.actorDomain && <span className="muted"> {e.actorDomain}</span>}<div className="mono small muted">{e.actorSid}</div></dd>
      <dt>{share ? tr('Udział', 'Share') : tr('Ścieżka', 'Path')}</dt><dd className="mono">{e.path}{x.kind === 'folder' && <span className="muted"> ({tr('folder', 'folder')})</span>}</dd>
      {x.path && <><dt>{tr('Folder udziału', 'Share folder')}</dt><dd className="mono">{x.path}</dd></>}
      {e.target && <><dt>{tr('Do folderu', 'To folder')}</dt><dd><span className="mono">{e.target}</span><div className="muted small">{e.target.toLowerCase() === folder(e.path).toLowerCase() ? tr('Ten sam folder, więc zmieniono nazwę. Nowej nazwy Windows nie zapisuje; pokaże ją następna operacja na pliku.', 'Same folder, so it was renamed. Windows does not log the new name; the next operation on the file will show it.') : tr('Inny folder, więc przeniesiono.', 'Another folder, so it was moved.')}</div></dd></>}
      <dt>{tr('Skąd', 'From')}</dt><dd>{e.sourceIp ?? (e.process ? <>{tr('na samym serwerze', 'on the server itself')}, <span className="mono">{e.process}</span></> : '-')}{e.share && !share && <span className="muted"> ({tr('udział', 'share')} {e.share})</span>}</dd>
      <dt>{tr('Serwer', 'Server')}</dt><dd>{e.server}, {tr('rekord', 'record')} {e.recordId}</dd>
      {e.count > 1 && <><dt>{tr('Ile razy', 'Times')}</dt><dd>{n(e.count)}, {tr('ostatnio', 'last')} <Time t={e.lastTime} /></dd></>}
      {x.uncertain && <><dt>{tr('Uwaga', 'Note')}</dt><dd>{tr('Plik otwarto z prawem usunięcia, ale Windows nie zapisał, czym się to skończyło: zmianą nazwy czy usunięciem.', 'The file was opened with delete rights, but Windows did not log the outcome: rename or deletion.')}</dd></>}
    </dl></section>
    {['file_permissions', 'file_owner', 'share_changed'].includes(e.action) && d && <section><h3>{tr('Co się zmieniło', 'What changed')}</h3><Acl d={d} /></section>}
    {e.action === 'file_audit_changed' && d && <section><h3>{tr('Co się zmieniło', 'What changed')}</h3><p>{d.auditReduced ? <span className="tag bad">{tr('audyt obejmuje teraz mniej', 'auditing now covers less')}</span> : tr('Audyt obejmuje teraz tyle samo albo więcej.', 'Auditing now covers the same or more.')}</p></section>}
    <section><h3>{tr('Powiązane', 'Related')}</h3><div className="chips">{!share && folder(e.path) && <L className="chip" to={link({ folder: folder(e.path) })} onClick={onClose}>{tr('Cały folder', 'Whole folder')}</L>}{e.actorSid && <L className="chip" to={link({ actorSid: e.actorSid })} onClick={onClose}>{tr('Wszystko, co robiła ta osoba', 'Everything this person did')}</L>}{e.sourceIp && <L className="chip" to={link({ ip: e.sourceIp })} onClick={onClose}>{tr('Ten sam adres', 'Same address')}</L>}{e.sourceIp && <L className="chip" to={'/zdarzenia' + qs({ ip: e.sourceIp })}>{tr('Logowania z tego adresu', 'Logons from this address')}</L>}</div></section>
    <section><h3>{tr('Historia tego pliku', 'History of this file')}</h3><FileTable filter={{ exact: e.path, server: e.server }} limit={20} short onOpen={onOpen} /></section>
  </div></Drawer>;
}

interface Watch { id: string; path: string; server: string; actions: string[]; allowed: { sid: string; name: string }[]; severity: string }
const watchable = [...main, 'file_owner', 'file_audit_changed'];
function WatchDrawer({ servers, onClose }: { servers: string[]; onClose: () => void }) {
  const r = useApi<Watch[]>('/files/watch'); const [l, setL] = useState<Watch[] | null>(null); const [err, setErr] = useState(''); const [ok, setOk] = useState(false); const list = l ?? r.data ?? [];
  const put = (i: number, p: Partial<Watch>) => { setOk(false); setL(list.map((w, k) => (k === i ? { ...w, ...p } : w))); };
  const save = () => { setErr(''); api<Watch[]>('/files/watch', 'PUT', list).then(x => { setL(x); setOk(true); }, e => setErr((e as Error).message)); };
  return <Drawer onClose={onClose} title={<><h2>{tr('Foldery pod nadzorem', 'Watched folders')}</h2><div className="small muted" style={{ marginTop: 4 }}>{tr('Alert, gdy w folderze działa ktoś spoza listy, np. otwiera plik z wynagrodzeniami.', 'Alert when someone outside the list acts in the folder, e.g. opens a payroll file.')}</div></>}
    footer={<><Err e={err} /><div className="chips"><button className="btn primary" disabled={!l} onClick={save}>{tr('Zapisz', 'Save')}</button><button className="btn" onClick={() => { setOk(false); setL([...list, { id: '', path: '', server: '', actions: ['file_read', 'file_modified', 'file_deleted'], allowed: [], severity: 'high' }]); }}>{tr('Dodaj folder', 'Add folder')}</button>{ok && <span role="status">{tr('Zapisano. Działa dla nowych operacji.', 'Saved. Applies to new operations.')}</span>}</div></>}>
    <State loading={r.loading} error={r.error} empty={r.data ? !list.length : undefined} none={tr('Nie ma jeszcze żadnego folderu.', 'No folders yet.')}><div style={{ display: 'grid', gap: 14 }}>{list.map((w, i) => <div key={i} className="card">
      <div className="frow"><label className="field">{tr('Folder na serwerze', 'Folder on the server')}<input value={w.path} placeholder="D:\Dane\Kadry" onChange={e => put(i, { path: e.target.value })} /></label>
        <label className="field">{tr('Serwer', 'Server')}<select value={w.server} onChange={e => put(i, { server: e.target.value })}><option value="">{tr('każdy', 'any')}</option>{[...new Set([...servers, w.server])].filter(Boolean).map(s => <option key={s}>{s}</option>)}</select></label>
        <label className="field">{tr('Waga alertu', 'Alert severity')}<select value={w.severity} onChange={e => put(i, { severity: e.target.value })}>{Object.entries(severities).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label></div>
      <div><h3 style={{ marginBottom: 6 }}>{tr('Alarmuj przy', 'Alert on')}</h3><div className="chips">{watchable.map(a => <button type="button" key={a} aria-pressed={w.actions.includes(a)} className={'chip' + (w.actions.includes(a) ? ' on' : '')} onClick={() => put(i, { actions: w.actions.includes(a) ? w.actions.filter(x => x !== a) : [...w.actions, a] })}>{fileActions[a]}</button>)}</div></div>
      <div><h3 style={{ marginBottom: 6 }}>{tr('Bez alertu dla (osoby lub grupy)', 'No alert for (people or groups)')}</h3><div className="tokens">{w.allowed.map(a => <span key={a.sid} className="token" title={a.sid}>{a.name}<button type="button" className="btn ghost" aria-label={`${tr('Usuń', 'Remove')} ${a.name}`} onClick={() => put(i, { allowed: w.allowed.filter(x => x.sid !== a.sid) })}>✕</button></span>)}
        <ObjectSearch type="group,user,gmsa" directory label={tr('Dodaj osobę lub grupę', 'Add a person or group')} onPick={x => { if (x.sid && !w.allowed.some(a => a.sid === x.sid)) put(i, { allowed: [...w.allowed, { sid: x.sid, name: x.name }] }); }} /></div></div>
      <div><button className="btn link" onClick={() => { setOk(false); setL(list.filter((_, k) => k !== i)); }}>{tr('Usuń z listy', 'Remove from the list')}</button></div></div>)}
      <p className="muted small">{tr('Odczyty widać tylko tam, gdzie na serwerze włączono ich audyt: pliki-sacl.ps1 -Read. Członkostwo w grupach pochodzi ze zsynchronizowanego katalogu i z AD.', 'Reads are visible only where their auditing is on: pliki-sacl.ps1 -Read. Group membership comes from the synchronized directory and AD.')}</p></div></State></Drawer>;
}

export function Files() {
  const me = useMe(); return me.files ? <Page /> : <><div className="head"><h1>{tr('Pliki', 'Files')}</h1></div><div className="note">{tr('Audyt serwerów plików nie jest włączony. Wymaga osobnej bazy, ustawień na serwerach plików (bez instalowania czegokolwiek) i osobnej usługi na serwerze WEC. Kroki opisuje rozdział „Serwery plików” w docs/instalacja.md.', 'File server auditing is not enabled. It needs a separate database, settings on the file servers (nothing is installed there) and a separate service on the WEC server. The steps are in the "Serwery plików" chapter of docs/instalacja.md.')}</div></>;
}

function Page() {
  const [sp, setSp] = useSearchParams(); const s = useScope(); const me = useMe(); const f: Params = Object.fromEntries(keys.filter(k => sp.get(k)).map(k => [k, sp.get(k)!])); const q = { ...s.params, ...f };
  const put = (c: Record<string, string | null>) => { const x = new URLSearchParams(sp); for (const [k, v] of Object.entries(c)) if (v) x.set(k, v); else x.delete(k); setSp(x); };
  const [draft, setDraft] = useState<Record<string, string>>({}); const key = fields.map(t => sp.get(t[0]) ?? '').join('|'); useEffect(() => setDraft(Object.fromEntries(fields.map(t => [t[0], sp.get(t[0]) ?? '']))), [key]);
  const [open, setOpen] = useState<FileRow | null>(null); const [watch, setWatch] = useState(false); const acts = (f.action as string)?.split(',') ?? [];
  const servers = useApi<FileServers>('/files/servers', 60); const tl = useApi<{ time: string; action: string; count: number }[]>('/files/counts' + qs({ ...q, daily: daily(s.from, s.to) })); const total = tl.data?.reduce((a, b) => a + b.count, 0);
  const who = useApi<FileTop[]>('/files/top' + qs({ ...q, by: 'actor', limit: 8 })); const what = useApi<FileTop[]>('/files/top' + qs({ ...q, by: 'path', limit: 8 })); const keep = (p: Params) => '/pliki' + qs({ ...f, ...p });
  const names = servers.data?.servers.map(x => x.name) ?? []; const canExport = Object.values(me.levels).some(l => l >= 2);
  return <>
    <div className="head"><h1>{tr('Pliki', 'Files')}</h1><div className="acts">{me.isAdmin && <button className="btn" onClick={() => setWatch(true)}>{tr('Foldery pod nadzorem', 'Watched folders')}</button>}{canExport && <a className="btn" href={'/api/files/export' + qs({ ...q, lang })} download>{tr('Eksport CSV', 'Export CSV')}</a>}</div></div>
    {servers.data && !servers.data.servers.length && <div className="note">{tr('Nie przyszła jeszcze żadna operacja z serwera plików. Sprawdź GPO, SACL na folderach i subskrypcję na WEC (rozdział „Serwery plików” we wdrożeniu).', 'No operation has arrived from a file server yet. Check the GPO, folder SACLs and the WEC subscription ("Serwery plików" chapter of the deployment guide).')}</div>}
    <form className="card filters" onSubmit={e => { e.preventDefault(); put(Object.fromEntries(fields.map(t => [t[0], draft[t[0]]?.trim() || null]))); }}>
      <div className="chips">{Object.keys(fileActions).map(a => <button type="button" key={a} aria-pressed={acts.includes(a)} className={'chip' + (acts.includes(a) ? ' on' : '')} onClick={() => put({ action: (acts.includes(a) ? acts.filter(y => y !== a) : [...acts, a]).join(',') })}><i className="dot" style={{ background: color[a] }} />{fileActions[a]}</button>)}</div>
      <div className="frow">{fields.map(([k, l, ph]) => <label key={k} className="field">{l}<input value={draft[k] ?? ''} placeholder={ph} onChange={e => setDraft({ ...draft, [k]: e.target.value })} /></label>)}
        <label className="field">{tr('Serwer', 'Server')}<select value={sp.get('server') ?? ''} onChange={e => put({ server: e.target.value || null })}><option value="">{tr('każdy', 'any')}</option>{[...new Set([...names, sp.get('server') ?? ''])].filter(Boolean).map(x => <option key={x}>{x}</option>)}</select></label>
        <div className="chips"><button className="btn primary">{tr('Szukaj', 'Search')}</button></div></div>
      <div className="chips"><label className="check"><input type="checkbox" checked={sp.get('noMachines') === 'true'} onChange={e => put({ noMachines: e.target.checked ? 'true' : null })} />{tr('Pomiń konta komputerów i systemu', 'Skip computer and system accounts')}</label>
        {Object.keys(hidden).filter(k => f[k]).map(k => <button type="button" key={k} className="chip on" title={tr('Usuń filtr', 'Remove filter')} onClick={() => put({ [k]: null })}>{hidden[k]}: {String(f[k]).slice(0, 80)} ✕</button>)}{Object.keys(f).length > 0 && <button type="button" className="btn link" onClick={() => put(Object.fromEntries(keys.map(k => [k, null])))}>{tr('Wyczyść wszystko', 'Clear all')}</button>}</div>
    </form>
    <div className="card"><div className="chead"><h2>{total === undefined ? tr('Zliczanie…', 'Counting…') : `${tr('Operacji', 'Operations')}: ${n(total)}`}</h2></div><State {...tl} empty={tl.data && !tl.data.length}>{tl.data && <TimeBars data={tl.data.map(b => ({ time: b.time, key: main.includes(b.action) ? b.action : 'other', count: b.count }))} series={series} height={130} />}</State></div>
    <div className="grid"><div className="card c5"><div className="chead"><h2>{tr('Kto, na ilu plikach', 'Who, on how many files')}</h2></div><State {...who} empty={who.data && !who.data.length}>{who.data && <Bars rows={who.data.map(r => ({ key: r.key ?? r.name ?? '?', label: r.name ?? r.key, count: r.files, title: `${tr('ostatnio', 'last')} ${ago(r.last)}`, to: r.key ? keep({ actorSid: r.key, actor: null }) : undefined }))} />}</State></div>
      <div className="card c7"><div className="chead"><h2>{tr('Najczęściej używane pliki', 'Most used files')}</h2></div><State {...what} empty={what.data && !what.data.length}>{what.data && <Bars rows={what.data.map(r => ({ key: r.key, label: <>{base(r.key)} <span className="muted small">{folder(r.key)}</span></>, title: r.key, count: r.count, to: keep({ exact: r.key, path: null, folder: null }) }))} />}</State></div></div>
    <div className="card flush"><FileTable filter={f} onOpen={setOpen} none={tr('Nic nie pasuje do filtrów w wybranym zakresie czasu i domen.', 'Nothing matches the filters in the selected time range and domains.')} /></div>
    {open && <FileDrawer key={open.id} r={open} onClose={() => setOpen(null)} onOpen={setOpen} />}{watch && <WatchDrawer servers={names} onClose={() => setWatch(false)} />}
  </>;
}
