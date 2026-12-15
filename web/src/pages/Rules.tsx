import { useState, type ReactNode } from 'react';
import { api, qs, useApi, type Rule } from '../api';
import { tr } from '../i18n';
import { actions, actionsByCategory, categories, severities } from '../labels';
import { Drawer, Err, n, Sev, State, Time } from '../ui';

interface GroupRef { sid: string; name: string }
interface Subject { is: string[]; isNot: string[]; inGroups: GroupRef[]; inOus: string[]; excludeMachines: boolean }
interface FieldTest { field: string; op: string; value: string }
interface Match { eventIds: number[]; categories: string[]; actions: string[]; success: boolean | null; computers: string[]; onDomainControllers: boolean; actor: Subject | null; target: Subject | null; member: Subject | null; attributes: string[]; fields: FieldTest[] }
interface Threshold { count: number; minutes: number; groupBy: string; distinct: string | null }
export interface CustomRule { id: string; name: string; description: string; severity: string; enabled: boolean; basedOn: string | null; domains: string[]; match: Match; threshold: Threshold | null; updatedBy?: string | null; updatedAt?: string | null }
interface Config { enabled: boolean; threshold: number; minutes: number }
interface Builtin { rule: Rule; config: Config; match: Match | null; threshold: Threshold | null; notes: string[] }
interface Data { builtin: Builtin[]; custom: CustomRule[]; directory: boolean }
interface Preview { scanned: number; truncated: boolean; matched: number; alerts: number; needsDirectory: boolean; sample: { id: number; time: string; eventId: number; action: string; computer: string; actor: string; target: string; member: string | null }[] }

const subj = (): Subject => ({ is: [], isNot: [], inGroups: [], inOus: [], excludeMachines: false });
const emptyMatch = (): Match => ({ eventIds: [], categories: [], actions: [], success: null, computers: [], onDomainControllers: false, actor: null, target: null, member: null, attributes: [], fields: [] });
const fresh = (): CustomRule => ({ id: '', name: '', description: '', severity: 'medium', enabled: true, basedOn: null, domains: [], match: emptyMatch(), threshold: null });

const roles = (): Record<'actor' | 'target' | 'member', [string, string]> => ({
  actor: [tr('Wykonawca', 'Actor'), tr('kto wykonał operację', 'who performed the operation')],
  target: [tr('Cel', 'Target'), tr('obiekt, który się zmienił: konto, grupa, komputer, obiekt AD', 'the object that changed: account, group, computer, AD object')],
  member: [tr('Członek', 'Member'), tr('konto dodawane do grupy lub z niej usuwane', 'the account added to or removed from a group')],
});
export const groupBys = (): Record<string, string> => ({ actor: tr('wykonawca', 'actor'), target: tr('cel', 'target'), member: tr('członek', 'member'), source: tr('źródło (adres IP lub komputer)', 'source (IP address or computer)'), computer: tr('komputer, na którym powstał event', 'computer that logged the event'), object: tr('obiekt AD', 'AD object'), domain: tr('domena', 'domain') });
const ops = (): Record<string, string> => ({ eq: '=', ne: '≠', like: tr('pasuje do wzorca (*)', 'matches pattern (*)'), notlike: tr('nie pasuje do wzorca', 'does not match pattern'), contains: tr('zawiera', 'contains'), notcontains: tr('nie zawiera', 'does not contain'), regex: tr('wyrażenie regularne', 'regular expression') });
const columns = (): Record<string, string> => ({ computer: tr('komputer', 'computer'), channel: tr('dziennik', 'log'), actorName: tr('nazwa wykonawcy', 'actor name'), actorDomain: tr('domena wykonawcy', 'actor domain'), targetName: tr('nazwa celu', 'target name'), targetDomain: tr('domena celu', 'target domain'), memberName: tr('członek (DN)', 'member (DN)'), objectDn: tr('DN obiektu', 'object DN'), objectClass: tr('klasa obiektu', 'object class'), attribute: tr('atrybut', 'attribute'), attributeValue: tr('wartość atrybutu', 'attribute value'), valueChange: tr('zmiana wartości (added/deleted)', 'value change (added/deleted)'), sourceIp: tr('adres IP', 'IP address'), sourceHost: tr('komputer źródłowy', 'source computer'), logonType: tr('typ logowania', 'logon type'), status: tr('kod błędu', 'error code'), data: tr('całe dane eventu', 'whole event data') });

/** Reguła słowami: lista warunków, z których się składa. */
export function describe(m: Match, t: Threshold | null): ReactNode[] {
  const out: ReactNode[] = []; const list = (x: string[]) => x.map((v, i) => <span key={i}>{i > 0 && ', '}<b>{v}</b></span>);
  const ev: string[] = [...m.eventIds.map(i => `ID ${i}`), ...m.categories.map(c => `${tr('kategoria', 'category')} ${categories[c] ?? c}`), ...m.actions.map(a => actions[a] ?? a)];
  if (ev.length) out.push(<>{tr('Zdarzenie: ', 'Event: ')}{list(ev)}</>);
  if (m.success !== null) out.push(m.success ? tr('Tylko udane', 'Successful only') : tr('Tylko nieudane', 'Failed only'));
  if (m.computers.length) out.push(<>{tr('Komputer: ', 'Computer: ')}{list(m.computers)}</>);
  if (m.onDomainControllers) out.push(tr('Tylko na kontrolerach domeny', 'Only on domain controllers'));
  for (const k of ['target', 'member', 'actor'] as const) {
    const s = m[k]; if (!s) continue; const p: ReactNode[] = []; const label = roles()[k][0];
    if (s.is.length) p.push(<>{tr('jeden z: ', 'one of: ')}{list(s.is)}</>);
    if (s.isNot.length) p.push(<>{tr('żaden z: ', 'none of: ')}{list(s.isNot)}</>);
    if (s.inGroups.length) p.push(<>{tr('w grupie (także pośrednio) albo sama grupa: ', 'in group (also nested) or the group itself: ')}{list(s.inGroups.map(g => g.name))}</>);
    if (s.inOus.length) p.push(<>{tr('w OU (z pod-OU): ', 'in OU (with sub-OUs): ')}{list(s.inOus)}</>);
    if (s.excludeMachines) p.push(tr('bez kont komputerów i systemowych', 'no computer or system accounts'));
    if (p.length) out.push(<>{label}: {p.map((x, i) => <span key={i}>{i > 0 && '; '}{x}</span>)}</>);
  }
  if (m.attributes.length) out.push(<>{tr('Atrybut: ', 'Attribute: ')}{list(m.attributes)}</>);
  for (const f of m.fields) out.push(<>{tr('Pole ', 'Field ')}<b>{columns()[f.field] ?? f.field}</b> {ops()[f.op] ?? f.op} <b className="mono">{f.value}</b></>);
  out.push(t ? (t.count === 1 ? <>{tr('Jeden alert na ', 'One alert per ')}<b>{groupBys()[t.groupBy]}</b>{tr(` w ciągu ${t.minutes} min`, ` within ${t.minutes} min`)}</>
    : <>{tr('Alert, gdy jest co najmniej ', 'Alert when there are at least ')}<b>{t.count}</b> {t.distinct ? <>{tr('różnych: ', 'distinct: ')}<b>{groupBys()[t.distinct]}</b></> : tr('eventów', 'events')}{tr(` w ciągu ${t.minutes} min dla jednego: `, ` within ${t.minutes} min for one `)}<b>{groupBys()[t.groupBy]}</b></>)
    : tr('Alert przy każdym pasującym evencie', 'Alert on every matching event'));
  return out;
}
const Lines = ({ x }: { x: ReactNode[] }) => <ul style={{ margin: '4px 0', paddingLeft: 18 }}>{x.map((l, i) => <li key={i}>{l}</li>)}</ul>;

export function Rules() {
  const r = useApi<Data>('/admin/rules'); const [err, setErr] = useState<string>(); const [show, setShow] = useState<Builtin | null>(null); const [edit, setEdit] = useState<CustomRule | null>(null); const [quick, setQuick] = useState(false);
  const save = (x: Builtin, c: Partial<Config>) => { setErr(undefined); api(`/admin/rules/${x.rule.id}`, 'PUT', { ...x.config, ...c }).then(r.reload, e => { setErr(e.message); r.reload(); }); };
  const toggle = (c: CustomRule) => { setErr(undefined); api('/admin/rules/custom', 'POST', { ...c, enabled: !c.enabled }).then(r.reload, e => setErr(e.message)); };
  const copy = (b: Builtin) => { setShow(null); setEdit({ ...fresh(), name: `${b.rule.title} (${tr('kopia', 'copy')})`, description: b.rule.description, severity: b.rule.severity, basedOn: b.rule.id, match: b.match!, threshold: b.threshold }); };
  return <><Err e={err} /><State {...r} empty={r.data ? false : undefined}>{r.data && <>
    <div className="card flush" style={{ marginBottom: 16 }}><div className="chead"><h2>{tr('Reguły własne', 'Custom rules')}</h2><div className="chips"><button className="btn primary" onClick={() => setQuick(true)}>{tr('Prosta reguła', 'Simple rule')}</button><button className="btn" onClick={() => setEdit(fresh())}>{tr('Nowa reguła', 'New rule')}</button></div></div>
      {r.data.custom.length ? <div className="tw"><table><thead><tr><th>{tr('Włączona', 'Enabled')}</th><th>{tr('Reguła', 'Rule')}</th><th>{tr('Ważność', 'Severity')}</th><th /></tr></thead><tbody>
        {r.data.custom.map(c => <tr key={c.id}><td><input type="checkbox" aria-label={c.name} checked={c.enabled} onChange={() => toggle(c)} /></td><td className="wrap"><b>{c.name}</b>{c.description && <div className="muted small">{c.description}</div>}<div className="small"><Lines x={describe(c.match, c.threshold)} /></div>
          <div className="muted small">{c.basedOn && <>{tr('Kopia reguły: ', 'Copy of: ')}{r.data!.builtin.find(b => b.rule.id === c.basedOn)?.rule.title ?? c.basedOn}. </>}{c.updatedBy && <>{tr('Zmienił: ', 'Changed by: ')}{c.updatedBy}, {c.updatedAt && <Time t={c.updatedAt} />}</>}</div></td>
          <td><Sev s={c.severity} /></td><td><button className="btn" onClick={() => setEdit(c)}>{tr('Edytuj', 'Edit')}</button></td></tr>)}</tbody></table></div>
        : <p className="muted" style={{ padding: '0 16px 12px' }}>{tr('Brak. Najprościej: Prosta reguła (alert na zmianę wskazanej grupy, obiektów w OU, konta albo komputera). Możesz też utworzyć regułę od zera albo zrobić kopię reguły wbudowanej (przycisk Szczegóły).', 'None yet. The easiest: Simple rule (alert on a change of a chosen group, objects in an OU, an account or a computer). You can also build a rule from scratch or copy a built-in rule (Details button).')}</p>}
    </div>
    <div className="card flush"><div className="chead"><h2>{tr('Reguły wbudowane', 'Built-in rules')}</h2></div><div className="tw"><table><thead><tr><th>{tr('Włączona', 'Enabled')}</th><th>{tr('Reguła', 'Rule')}</th><th>{tr('Ważność', 'Severity')}</th><th>{tr('Próg', 'Threshold')}</th><th>{tr('Okno (min)', 'Window (min)')}</th><th /></tr></thead><tbody>
      {r.data.builtin.map(x => <tr key={x.rule.id}><td><input type="checkbox" aria-label={x.rule.title} checked={x.config.enabled} onChange={e => save(x, { enabled: e.target.checked })} /></td><td><b>{x.rule.title}</b><div className="muted small">{x.rule.description}</div></td><td><Sev s={x.rule.severity} /></td>
        {(['threshold', 'minutes'] as const).map(k => <td key={k}>{(k === 'threshold' ? x.rule.defaultThreshold : x.rule.defaultMinutes) > 0 && <label className="field small" style={{ width: 120 }}><input type="number" min={1} defaultValue={x.config[k]} key={x.config[k]} onBlur={e => { const v = +e.target.value; if (v !== x.config[k]) save(x, { [k]: v }); }} />{k === 'threshold' && x.rule.thresholdLabel}</label>}</td>)}
        <td><button className="btn" onClick={() => setShow(x)}>{tr('Szczegóły', 'Details')}</button></td></tr>)}</tbody></table></div></div>
    {show && <Drawer onClose={() => setShow(null)} title={<><h2>{show.rule.title}</h2><div className="chips small muted" style={{ marginTop: 4 }}><Sev s={show.rule.severity} /></div></>}><div style={{ display: 'grid', gap: 14 }}>
      <p>{show.rule.description}</p>
      <section><h3>{tr('Z czego się składa', 'What it consists of')}</h3>{show.match ? <Lines x={describe(show.match, show.threshold)} /> : <p className="muted">{tr('Ta reguła nie jest prostym filtrem eventów:', 'This rule is not a simple event filter:')}</p>}{show.notes.length > 0 && <Lines x={show.notes} />}</section>
      {show.match ? <div className="note">{tr('Reguły wbudowanej nie zmienia się wprost, żeby zawsze było wiadomo, jak działa. Kopia jest zwykłą regułą własną: zmienisz w niej każdy warunek. Działa obok oryginału, więc jeśli ma go zastąpić, wyłącz oryginał.', 'Built-in rules are not edited directly, so their behaviour is always known. A copy is an ordinary custom rule where every condition can be changed. It runs next to the original, so turn the original off if the copy replaces it.')}<div style={{ marginTop: 10 }}><button className="btn primary" onClick={() => copy(show)}>{tr('Utwórz kopię', 'Create a copy')}</button></div></div>
        : <p className="muted">{tr('Takiej logiki nie da się zapisać jako reguły własnej, więc nie ma kopii. Możesz zmienić próg i okno w tabeli albo wyłączyć regułę.', 'Such logic cannot be written as a custom rule, so there is no copy. You can change the threshold and window in the table or turn the rule off.')}</p>}
    </div></Drawer>}
    {quick && <Quick directory={r.data.directory} onClose={() => setQuick(false)} onSaved={() => { setQuick(false); r.reload(); }} onAdvanced={x => { setQuick(false); setEdit(x); }} />}
    {edit && <Editor key={edit.id || edit.name} rule={edit} directory={r.data.directory} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); r.reload(); }} />}
  </>}</State></>;
}

const lines = (s: string) => s.split(/[\n,;]+/).map(x => x.trim()).filter(Boolean);
function ListInput({ label, value, onChange, hint, mono }: { label: string; value: string[]; onChange: (v: string[]) => void; hint?: string; mono?: boolean }) {
  const [text, setText] = useState(value.join('\n'));
  return <label className="field">{label}<textarea rows={Math.min(5, Math.max(2, value.length + 1))} className={mono ? 'mono' : undefined} value={text} placeholder={hint} onChange={e => { setText(e.target.value); onChange(lines(e.target.value)); }} /></label>;
}

function Pick({ type, onPick, placeholder }: { type: 'group' | 'ou' | 'user' | 'computer'; onPick: (x: { sid: string | null; name: string; dn: string }) => void; placeholder: string }) {
  const [q, setQ] = useState(''); const r = useApi<{ sid: string | null; name: string; dn: string; domain: string }[]>(q.trim().length > 1 ? '/admin/rules/objects' + qs({ type, q }) : null);
  return <div><input value={q} placeholder={placeholder} onChange={e => setQ(e.target.value)} />{q.trim().length > 1 && r.data && <div className="plist" style={{ maxHeight: 180, overflow: 'auto' }}>{r.data.length ? r.data.map(x => <button key={x.dn} type="button" className="btn link small" style={{ display: 'block', textAlign: 'left' }} onClick={() => { onPick(x); setQ(''); }}><b>{x.name}</b> <span className="muted">{x.dn}</span></button>) : <span className="muted small">{tr('Nic nie znaleziono.', 'Nothing found.')}</span>}</div>}</div>;
}

function SubjectEditor({ k, s, set, directory }: { k: 'actor' | 'target' | 'member'; s: Subject | null; set: (s: Subject | null) => void; directory: boolean }) {
  const v = s ?? subj(); const up = (p: Partial<Subject>) => set({ ...v, ...p }); const [label, help] = roles()[k]; const [ou, setOu] = useState('');
  const used = !!s && (s.is.length + s.isNot.length + s.inGroups.length + s.inOus.length > 0 || s.excludeMachines);
  return <details open={used} className="card" style={{ padding: 12 }}><summary><b>{label}</b> <span className="muted small">{help}</span></summary><div style={{ display: 'grid', gap: 10, marginTop: 10 }}>
    <div className="frow"><ListInput label={tr('Jest jednym z (puste: dowolny)', 'Is one of (empty: any)')} value={v.is} onChange={x => up({ is: x })} hint={tr('nazwa, DOMENA\\nazwa, SID albo DN; * zastępuje dowolny ciąg, np. adm-* albo *-512', 'name, DOMAIN\\name, SID or DN; * matches anything, e.g. adm-* or *-512')} />
      <ListInput label={tr('Nie jest żadnym z', 'Is none of')} value={v.isNot} onChange={x => up({ isNot: x })} hint={tr('np. konta usług: svc-*', 'e.g. service accounts: svc-*')} /></div>
    <div><div className="small">{tr('Należy do grupy (także przez grupy zagnieżdżone) albo jest tą grupą', 'Belongs to a group (also through nested groups) or is that group')}</div>
      <div className="chips">{v.inGroups.map(g => <span key={g.sid} className="tag">{g.name}<button type="button" className="btn link small" aria-label={tr('usuń', 'remove')} onClick={() => up({ inGroups: v.inGroups.filter(x => x.sid !== g.sid) })}>×</button></span>)}</div>
      {directory ? <Pick type="group" placeholder={tr('szukaj grupy', 'search for a group')} onPick={x => x.sid && !v.inGroups.some(g => g.sid === x.sid) && up({ inGroups: [...v.inGroups, { sid: x.sid, name: x.name }] })} /> : <p className="muted small">{tr('Wymaga synchronizacji katalogu AD (Administracja > Katalog AD).', 'Requires AD directory sync (Administration > AD directory).')}</p>}</div>
    <div><div className="small">{tr('Leży w OU (także w jego pod-OU)', 'Is in an OU (also in its sub-OUs)')}</div>
      <div className="chips">{v.inOus.map(o => <span key={o} className="tag mono">{o}<button type="button" className="btn link small" aria-label={tr('usuń', 'remove')} onClick={() => up({ inOus: v.inOus.filter(x => x !== o) })}>×</button></span>)}</div>
      {directory && <Pick type="ou" placeholder={tr('szukaj OU po nazwie', 'search for an OU by name')} onPick={x => !v.inOus.includes(x.dn) && up({ inOus: [...v.inOus, x.dn] })} />}
      <div className="chips" style={{ marginTop: 6 }}><input className="mono" style={{ flex: 1 }} value={ou} placeholder="OU=Grupy,DC=firma,DC=pl" onChange={e => setOu(e.target.value)} /><button type="button" className="btn" disabled={!ou.trim()} onClick={() => { up({ inOus: [...v.inOus, ou.trim()] }); setOu(''); }}>{tr('Dodaj DN', 'Add DN')}</button></div>
      <p className="muted small">{tr('Gdy event podaje DN obiektu (zmiany w AD, 5136-5141), liczy się DN z eventu. Dla kont i grup z eventów 47xx położenie pochodzi z katalogu, więc potrzebna jest synchronizacja.', 'When the event has the object DN (AD changes, 5136-5141), the event DN is used. For accounts and groups in 47xx events the location comes from the directory, so sync is needed.')}</p></div>
    <label className="check"><input type="checkbox" checked={v.excludeMachines} onChange={e => up({ excludeMachines: e.target.checked })} />{tr('Pomiń konta komputerów i systemowe (SYSTEM, kończące się na $)', 'Skip computer and system accounts (SYSTEM, ending with $)')}</label>
  </div></details>;
}

function Editor({ rule, directory, onClose, onSaved }: { rule: CustomRule; directory: boolean; onClose: () => void; onSaved: () => void }) {
  const [x, setX] = useState<CustomRule>(rule); const [err, setErr] = useState<string>(); const [prev, setPrev] = useState<Preview | null>(null); const [busy, setBusy] = useState(false);
  const m = x.match; const up = (p: Partial<CustomRule>) => { setX({ ...x, ...p }); setPrev(null); }; const um = (p: Partial<Match>) => up({ match: { ...m, ...p } });
  const dom = useApi<{ domain: string }[]>('/domains');
  const run = (path: string, then: (v: never) => void) => { setErr(undefined); setBusy(true); api(path, 'POST', x).then(v => { setBusy(false); then(v as never); }, e => { setBusy(false); setErr(e.message); }); };
  const del = () => { if (confirm(tr('Usunąć regułę? Alerty, które już utworzyła, zostaną.', 'Delete the rule? Alerts it already created will remain.'))) api(`/admin/rules/custom/${x.id}`, 'DELETE').then(onSaved, e => setErr(e.message)); };
  const t = x.threshold; const toggleIn = <T,>(list: T[], v: T) => (list.includes(v) ? list.filter(y => y !== v) : [...list, v]);
  const shownActions = m.categories.length ? m.categories.flatMap(c => actionsByCategory[c] ?? []) : Object.keys(actions);
  return <Drawer onClose={onClose} title={<h2>{x.id ? tr('Reguła własna', 'Custom rule') : x.basedOn ? tr('Kopia reguły', 'Rule copy') : tr('Nowa reguła', 'New rule')}</h2>}><form style={{ display: 'grid', gap: 14 }} onSubmit={e => { e.preventDefault(); run('/admin/rules/custom', onSaved); }}>
    <div className="frow"><label className="field" style={{ gridColumn: 'span 2' }}>{tr('Nazwa (początek tytułu alertu)', 'Name (start of the alert title)')}<input value={x.name} maxLength={120} required onChange={e => up({ name: e.target.value })} /></label>
      <label className="field">{tr('Ważność', 'Severity')}<select value={x.severity} onChange={e => up({ severity: e.target.value })}>{Object.entries(severities).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label></div>
    <label className="field">{tr('Opis (widać go przy alercie)', 'Description (shown with the alert)')}<textarea rows={2} value={x.description} onChange={e => up({ description: e.target.value })} /></label>
    <div className="chips"><label className="check"><input type="checkbox" checked={x.enabled} onChange={e => up({ enabled: e.target.checked })} />{tr('Włączona', 'Enabled')}</label>
      <span className="small muted">{tr('Domeny (bez zaznaczenia: wszystkie):', 'Domains (none selected: all):')}</span>{dom.data?.map(d => <label key={d.domain} className="check"><input type="checkbox" checked={x.domains.includes(d.domain)} onChange={() => up({ domains: toggleIn(x.domains, d.domain) })} />{d.domain}</label>)}</div>

    <section><h3>{tr('Jakie zdarzenia', 'Which events')}</h3><div style={{ display: 'grid', gap: 10 }}>
      <div className="chips">{Object.entries(categories).map(([k, v]) => <label key={k} className="check"><input type="checkbox" checked={m.categories.includes(k)} onChange={() => um({ categories: toggleIn(m.categories, k) })} />{v}</label>)}</div>
      <details open={m.actions.length > 0}><summary>{tr('Akcje', 'Actions')} {m.actions.length > 0 && `(${m.actions.length})`} <span className="muted small">{tr('bez zaznaczenia: wszystkie z wybranych kategorii', 'none selected: all in the chosen categories')}</span></summary>
        <div className="chips" style={{ marginTop: 6 }}>{[...new Set([...m.actions, ...shownActions])].map(a => <label key={a} className="check small"><input type="checkbox" checked={m.actions.includes(a)} onChange={() => um({ actions: toggleIn(m.actions, a) })} />{actions[a] ?? a}</label>)}</div></details>
      <div className="frow"><ListInput label={tr('ID eventów', 'Event IDs')} value={m.eventIds.map(String)} onChange={v => um({ eventIds: v.map(Number).filter(i => Number.isInteger(i) && i > 0) })} hint="4728, 4732" />
        <label className="field">{tr('Wynik', 'Result')}<select value={m.success === null ? '' : String(m.success)} onChange={e => um({ success: e.target.value === '' ? null : e.target.value === 'true' })}><option value="">{tr('dowolny', 'any')}</option><option value="true">{tr('udane', 'successful')}</option><option value="false">{tr('nieudane', 'failed')}</option></select></label>
        <ListInput label={tr('Komputer, na którym powstał event', 'Computer that logged the event')} value={m.computers} onChange={v => um({ computers: v })} hint="DC01, *-DC*" />
        <ListInput label={tr('Atrybut AD (5136)', 'AD attribute (5136)')} value={m.attributes} onChange={v => um({ attributes: v })} hint="member, servicePrincipalName" /></div>
      <label className="check"><input type="checkbox" checked={m.onDomainControllers} onChange={e => um({ onDomainControllers: e.target.checked })} />{tr('Tylko eventy z kontrolerów domeny', 'Only events from domain controllers')}</label>
    </div></section>

    <section><h3>{tr('Kogo dotyczy', 'Who it concerns')}</h3><div style={{ display: 'grid', gap: 8 }}>
      {(['target', 'member', 'actor'] as const).map(k => <SubjectEditor key={k} k={k} s={m[k]} directory={directory} set={s => um({ [k]: s } as Partial<Match>)} />)}
      <p className="muted small">{tr('Przykład: zmiana dowolnej grupy z OU: kategoria Grupy, Cel leży w OU. Zmiana grup należących do grupy X: kategoria Grupy, Cel należy do grupy X.', 'Example: a change of any group in an OU: Groups category, Target is in the OU. A change of groups that belong to group X: Groups category, Target belongs to group X.')}</p>
    </div></section>

    <section><h3>{tr('Pola eventu', 'Event fields')}</h3><div style={{ display: 'grid', gap: 6 }}>
      {m.fields.map((f, i) => { const set = (p: Partial<FieldTest>) => um({ fields: m.fields.map((y, j) => (j === i ? { ...y, ...p } : y)) }); const custom = f.field.startsWith('data.');
        return <div key={i} className="chips"><select style={{ width: 'auto' }} value={custom ? 'data.' : f.field} onChange={e => set({ field: e.target.value })}>{Object.entries(columns()).map(([k, v]) => <option key={k} value={k}>{v}</option>)}<option value="data.">{tr('pole danych eventu…', 'event data field…')}</option></select>
          {custom && <input className="mono" style={{ width: 170 }} value={f.field.slice(5)} placeholder="TicketEncryptionType" onChange={e => set({ field: 'data.' + e.target.value })} />}
          <select style={{ width: 'auto' }} value={f.op} onChange={e => set({ op: e.target.value })}>{Object.entries(ops()).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
          <input className="mono" style={{ flex: 1, minWidth: 120 }} value={f.value} onChange={e => set({ value: e.target.value })} /><button type="button" className="btn ghost" aria-label={tr('usuń', 'remove')} onClick={() => um({ fields: m.fields.filter((_, j) => j !== i) })}>×</button></div>; })}
      <div><button type="button" className="btn" onClick={() => um({ fields: [...m.fields, { field: 'objectClass', op: 'eq', value: '' }] })}>{tr('Dodaj warunek na pole', 'Add a field condition')}</button> <span className="muted small">{tr('Nazwy pól danych są w szczegółach eventu, w sekcji Wszystkie pola.', 'Data field names are in the event details, under All fields.')}</span></div>
    </div></section>

    <section><h3>{tr('Kiedy alert', 'When to alert')}</h3><div style={{ display: 'grid', gap: 8 }}>
      <label className="check"><input type="radio" checked={!t} onChange={() => up({ threshold: null })} />{tr('Przy każdym pasującym evencie', 'On every matching event')}</label>
      <label className="check"><input type="radio" checked={!!t} onChange={() => up({ threshold: { count: 5, minutes: 10, groupBy: 'actor', distinct: null } })} />{tr('Gdy pasujących eventów jest dużo w krótkim czasie (próg)', 'When there are many matching events in a short time (threshold)')}</label>
      {t && <div className="frow"><label className="field">{tr('Co najmniej', 'At least')}<input type="number" min={1} value={t.count} onChange={e => up({ threshold: { ...t, count: +e.target.value } })} /></label>
        <label className="field">{tr('Licz', 'Count')}<select value={t.distinct ?? ''} onChange={e => up({ threshold: { ...t, distinct: e.target.value || null } })}><option value="">{tr('eventy', 'events')}</option>{Object.entries(groupBys()).map(([k, v]) => <option key={k} value={k}>{tr('różne: ', 'distinct: ')}{v}</option>)}</select></label>
        <label className="field">{tr('W ciągu minut', 'Within minutes')}<input type="number" min={1} max={1440} value={t.minutes} onChange={e => up({ threshold: { ...t, minutes: +e.target.value } })} /></label>
        <label className="field">{tr('Dla jednego', 'For one')}<select value={t.groupBy} onChange={e => up({ threshold: { ...t, groupBy: e.target.value } })}>{Object.entries(groupBys()).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label></div>}
      {t?.count === 1 && <p className="muted small">{tr('Próg 1 łączy w jeden alert wszystkie pasujące eventy z okna, np. jeden alert na edycję GPO zamiast dziesięciu.', 'Threshold 1 merges all matching events in the window into one alert, e.g. one alert per GPO edit instead of ten.')}</p>}
    </div></section>

    <section className="note"><h3 style={{ marginTop: 0 }}>{tr('Podsumowanie', 'Summary')}</h3><Lines x={describe(m, t)} />
      <button type="button" className="btn" disabled={busy} onClick={() => run('/admin/rules/custom/preview', (p: Preview) => setPrev(p))}>{tr('Sprawdź na ostatnich 7 dniach', 'Test on the last 7 days')}</button>
      {prev && <div style={{ marginTop: 8 }}><p>{tr(`Przejrzano ${n(prev.scanned)} eventów, pasuje ${n(prev.matched)}, alertów byłoby: `, `Scanned ${n(prev.scanned)} events, ${n(prev.matched)} match, alerts: `)}<b>{n(prev.alerts)}</b>.</p>
        {prev.truncated && <p className="muted small">{tr('To tylko część eventów z 7 dni: zawęź zdarzenia, żeby wynik był pełny.', 'Only part of the 7 days was scanned: narrow the events for a full result.')}</p>}
        {prev.needsDirectory && <p className="err small">{tr('Warunki na grupy i OU wymagają synchronizacji katalogu, a ta jest wyłączona.', 'Group and OU conditions require directory sync, which is off.')}</p>}
        {prev.sample.length > 0 && <div className="tw"><table className="small"><tbody>{prev.sample.map(s => <tr key={s.id}><td><Time t={s.time} /></td><td>{actions[s.action] ?? s.action} ({s.eventId})</td><td>{s.actor}</td><td>{s.member ? `${s.member} → ` : ''}{s.target}</td></tr>)}</tbody></table></div>}</div>}
    </section>
    <Err e={err} />
    <div className="chips"><button className="btn primary" disabled={busy}>{tr('Zapisz', 'Save')}</button><button type="button" className="btn" onClick={onClose}>{tr('Anuluj', 'Cancel')}</button>{x.id && <button type="button" className="btn ghost" style={{ marginLeft: 'auto' }} onClick={del}>{tr('Usuń regułę', 'Delete rule')}</button>}</div>
  </form></Drawer>;
}

type Kind = 'group' | 'ou' | 'user' | 'computer';
interface Picked { sid: string | null; name: string; dn: string }
const kinds = (): Record<Kind, { label: string; what: string; search: string }> => ({
  group: { label: tr('Grupa', 'Group'), what: tr('Zmiana grupy', 'Group change'), search: tr('szukaj grupy', 'search for a group') },
  ou: { label: tr('Obiekty w OU', 'Objects in an OU'), what: tr('Zmiana w OU', 'Change in OU'), search: tr('szukaj OU po nazwie', 'search for an OU by name') },
  user: { label: tr('Konto użytkownika', 'User account'), what: tr('Zmiana konta', 'Account change'), search: tr('szukaj konta', 'search for an account') },
  computer: { label: tr('Komputer', 'Computer'), what: tr('Zmiana komputera', 'Computer change'), search: tr('szukaj komputera', 'search for a computer') },
});
const ouKinds = (): Record<string, string> => ({ account: tr('konta', 'accounts'), group: tr('grupy', 'groups'), computer: tr('komputery', 'computers'), directory: tr('inne obiekty AD (zmiany atrybutów, przeniesienia, usunięcia)', 'other AD objects (attribute changes, moves, deletions)') });

/** Prosta reguła: wskazujesz obiekt, a reguła łapie każdą jego zmianę. Wynik to zwykła reguła własna. */
function Quick({ directory, onClose, onSaved, onAdvanced }: { directory: boolean; onClose: () => void; onSaved: () => void; onAdvanced: (r: CustomRule) => void }) {
  const [kind, setKind] = useState<Kind>('group'); const [picked, setPicked] = useState<Picked[]>([]); const [nested, setNested] = useState(false);
  const [ouCats, setOuCats] = useState(['account', 'group', 'computer', 'directory']); const [merge, setMerge] = useState(true); const [severity, setSeverity] = useState('high');
  const [name, setName] = useState(''); const [err, setErr] = useState<string>(); const [busy, setBusy] = useState(false);
  const k = kinds()[kind]; const auto = picked.length ? `${k.what}: ${picked.map(p => p.name).join(', ')}` : '';
  const build = (): CustomRule => {
    const target = subj();
    if (kind === 'ou') target.inOus = picked.map(p => p.dn);
    else if (kind === 'group' && nested) target.inGroups = picked.filter(p => p.sid).map(p => ({ sid: p.sid!, name: p.name }));
    else target.is = picked.flatMap(p => [p.sid, p.dn].filter((v): v is string => !!v));
    const cats = kind === 'ou' ? ouCats : kind === 'group' ? ['group', 'directory'] : kind === 'user' ? ['account', 'directory'] : ['computer', 'directory'];
    return { ...fresh(), name: (name || auto).slice(0, 120), severity, description: kind === 'ou' ? tr('Zmiany obiektów w OU (także w pod-OU).', 'Changes of objects in the OU (also sub-OUs).') : '',
      match: { ...emptyMatch(), categories: cats, target }, threshold: merge ? { count: 1, minutes: 10, groupBy: 'target', distinct: null } : null };
  };
  const save = () => { setErr(undefined); setBusy(true); api('/admin/rules/custom', 'POST', build()).then(onSaved, e => { setBusy(false); setErr(e.message); }); };
  const change = (v: Kind) => { setKind(v); setPicked([]); };
  return <Drawer onClose={onClose} title={<h2>{tr('Prosta reguła', 'Simple rule')}</h2>}><div style={{ display: 'grid', gap: 14 }}>
    <p className="muted">{tr('Wskaż, co obserwować. Alert przyjdzie przy każdej zmianie: członkostwa, atrybutów, nazwy, przeniesienia albo usunięcia.', 'Choose what to watch. An alert comes with every change: membership, attributes, name, move or deletion.')}</p>
    {!directory && <p className="err">{tr('Wybór obiektów wymaga synchronizacji katalogu AD (Administracja > Katalog AD). Bez niej użyj pełnego edytora i wpisz nazwy lub DN ręcznie.', 'Picking objects requires AD directory sync (Administration > AD directory). Without it use the full editor and type names or DNs.')}</p>}
    <div className="chips">{(Object.keys(kinds()) as Kind[]).map(v => <label key={v} className="check"><input type="radio" checked={kind === v} onChange={() => change(v)} />{kinds()[v].label}</label>)}</div>
    {directory && <Pick key={kind} type={kind} placeholder={k.search} onPick={x => !picked.some(p => p.dn === x.dn) && setPicked([...picked, x])} />}
    <div className="chips">{picked.map(p => <span key={p.dn} className="tag" title={p.dn}>{p.name}<button type="button" className="btn link small" aria-label={tr('usuń', 'remove')} onClick={() => setPicked(picked.filter(x => x.dn !== p.dn))}>×</button></span>)}</div>
    {kind === 'group' && <label className="check"><input type="checkbox" checked={nested} onChange={e => setNested(e.target.checked)} />{tr('Także grupy, które do niej należą (zagnieżdżone)', 'Also groups that belong to it (nested)')}</label>}
    {kind === 'ou' && <div className="chips"><span className="small">{tr('Obiekty:', 'Objects:')}</span>{Object.entries(ouKinds()).map(([c, l]) => <label key={c} className="check"><input type="checkbox" checked={ouCats.includes(c)} onChange={() => setOuCats(ouCats.includes(c) ? ouCats.filter(x => x !== c) : [...ouCats, c])} />{l}</label>)}</div>}
    <label className="check"><input type="checkbox" checked={merge} onChange={e => setMerge(e.target.checked)} />{tr('Łącz zmiany tego samego obiektu z 10 minut w jeden alert', 'Merge changes of one object within 10 minutes into one alert')}</label>
    <div className="frow"><label className="field" style={{ gridColumn: 'span 2' }}>{tr('Nazwa', 'Name')}<input value={name} placeholder={auto} maxLength={120} onChange={e => setName(e.target.value)} /></label>
      <label className="field">{tr('Ważność', 'Severity')}<select value={severity} onChange={e => setSeverity(e.target.value)}>{Object.entries(severities).map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label></div>
    {picked.length > 0 && <section className="note"><h3 style={{ marginTop: 0 }}>{tr('Podsumowanie', 'Summary')}</h3><Lines x={describe(build().match, build().threshold)} /></section>}
    <Err e={err} />
    <div className="chips"><button className="btn primary" disabled={busy || !picked.length || kind === 'ou' && !ouCats.length} onClick={save}>{tr('Zapisz', 'Save')}</button>
      <button type="button" className="btn" disabled={!picked.length} onClick={() => onAdvanced(build())}>{tr('Otwórz w pełnym edytorze', 'Open in the full editor')}</button><button type="button" className="btn ghost" onClick={onClose}>{tr('Anuluj', 'Cancel')}</button></div>
  </div></Drawer>;
}
