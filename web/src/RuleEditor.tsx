import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { api, qs, useApi } from './api';
import { tr } from './i18n';
import { actionName, actions, actionsByCategory, attributes, categories, severities, types } from './labels';
import { autoName, columns, decodeEvents, describe, emptySubject, encodeEvents, eventTokens, freshRule, groupBys, isLogon, kindCategories, kinds, ops, perEach, roleLabel, scenarios, Sentence, tokens, type Builtin, type CustomRule, type FieldTest, type Kind, type KnownMap, type Match, type Prefill, type Role, type RulesData, type Scenario, type Subject, type Threshold } from './rules';
import { Drawer, Err, n, State, Time } from './ui';

interface Found { sid: string | null; name: string; dn: string; domain: string; type: string }
interface PreviewData { scanned: number; truncated: boolean; since: string; matched: number; alerts: number; needsDirectory: boolean; sample: { id: number; time: string; eventId: number; action: string; computer: string; actor: string; target: string; member: string | null }[] }

const Chip = ({ children, title, onRemove }: { children: ReactNode; title?: string; onRemove: () => void }) => <span className="token" title={title}>{children}<button type="button" aria-label={tr('usuń', 'remove')} onClick={onRemove}>×</button></span>;
const Dom = ({ d }: { d?: string | null }) => (d ? <span className="muted small">{d}</span> : null);
const toggleIn = <T,>(list: T[], v: T) => (list.includes(v) ? list.filter(y => y !== v) : [...list, v]);

/** Wartości z klawiatury: Enter, przecinek albo wyjście z pola dodaje wpis. */
function TextTokens({ value, onChange, placeholder, label, options, mono }: { value: string[]; onChange: (v: string[]) => void; placeholder: string; label: string; options?: Record<string, string>; mono?: boolean }) {
  const [q, setQ] = useState(''); const add = (s: string) => { const v = s.split(/[\n,;]+/).map(x => x.trim()).filter(x => x && !value.includes(x)); if (v.length) onChange([...value, ...new Set(v)]); setQ(''); }; const id = 'opt-' + label.replace(/\W/g, '');
  return <div className="tokens">{value.map(v => <Chip key={v} onRemove={() => onChange(value.filter(x => x !== v))}><span className={mono ? 'mono' : undefined}>{v}</span>{options?.[v] && <span className="muted"> {options[v]}</span>}</Chip>)}
    <input aria-label={label} list={options && id} value={q} placeholder={placeholder} onChange={e => (/[,;]$/.test(e.target.value) ? add(e.target.value) : setQ(e.target.value))} onBlur={() => add(q)} onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); add(q); } }} />
    {options && <datalist id={id}>{Object.entries(options).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</datalist>}</div>;
}

/** Wyszukiwarka obiektów w katalogu. Tekst, którego nie ma w katalogu, można dodać jako nazwę lub wzorzec z *. */
export function ObjectSearch({ type, directory, onPick, onText, label }: { type: string; directory: boolean; onPick: (x: Found) => void; onText?: (s: string) => void; label: string }) {
  const [q, setQ] = useState(''); const [d, setD] = useState(''); const [open, setOpen] = useState(false); const [on, setOn] = useState(0); const t = q.trim(); const ref = useRef<HTMLDivElement>(null);
  useEffect(() => { const x = setTimeout(() => setD(t), 200); return () => clearTimeout(x); }, [t]);
  const r = useApi<Found[]>(directory && d.length > 1 ? '/admin/rules/objects' + qs({ type, q: d }) : null); const ready = d === t && !r.loading && !r.stale; const found = ready && t.length > 1 ? r.data ?? [] : [];
  useEffect(() => { const c = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); }; addEventListener('mousedown', c); return () => removeEventListener('mousedown', c); }, []);
  const items: { key: string; run: () => void; body: ReactNode }[] = [...found.map(x => ({ key: x.dn, run: () => onPick(x), body: <><span><b>{x.name}</b> <span className="muted small">{types[x.type] ?? x.type}, {x.domain}</span></span><span className="muted small dn">{x.dn}</span></> })),
    ...(onText && t && (ready || !directory) ? [{ key: '*', run: () => onText(t), body: <span>{t.includes('*') ? tr('Użyj wzorca ', 'Use the pattern ') : tr('Wpisz ręcznie: ', 'Enter manually: ')}<b className="mono">{t}</b></span> }] : [])];
  const pick = (i: number) => { const x = items[i]; if (!x) return; x.run(); setQ(''); setOpen(false); setOn(0); };
  return <div className="search" ref={ref}><input aria-label={label} value={q} placeholder={directory ? tr('zacznij pisać nazwę…', 'start typing a name…') : onText ? tr('nazwa, DOMENA\\nazwa, SID lub DN', 'name, DOMAIN\\name, SID or DN') : 'OU=…,DC=…'} onFocus={() => setOpen(true)} onChange={e => { setQ(e.target.value); setOpen(true); setOn(0); }}
    onKeyDown={e => { if (e.key === 'ArrowDown') { setOn(Math.min(on + 1, items.length - 1)); e.preventDefault(); } else if (e.key === 'ArrowUp') { setOn(Math.max(on - 1, 0)); e.preventDefault(); } else if (e.key === 'Enter') { e.preventDefault(); pick(on); } else if (e.key === 'Escape' && open && t) { e.stopPropagation(); setOpen(false); } }} />
    {open && t.length > 0 && <div className="pop">{items.map((x, i) => <button key={x.key} type="button" className={'item' + (i === on ? ' on' : '')} onMouseEnter={() => setOn(i)} onClick={() => pick(i)}>{x.body}</button>)}
      {directory && !ready && t.length > 1 && <div className="muted small" style={{ padding: '7px 10px' }}>{tr('Szukam…', 'Searching…')}</div>}{ready && t.length > 1 && !found.length && directory && <div className="muted small" style={{ padding: '7px 10px' }}>{r.error ?? tr('Nie ma takiego obiektu w katalogu.', 'No such object in the directory.')}</div>}</div>}</div>;
}

const plain = (s: string) => s.toLowerCase().normalize('NFD').replace(/\p{M}/gu, '').replace(/ł/g, 'l');
/** Wybór zdarzeń: kategorie z akcjami i szukanie. Kilka zaznaczeń znaczy „lub”. */
function EventsRow({ m, set }: { m: Match; set: (p: Partial<Match>) => void }) {
  const list = eventTokens(m); const on = decodeEvents(m); const [open, setOpen] = useState(!list.length); const [q, setQ] = useState(''); const [forced, setForced] = useState(false);
  const put = (want: Set<string>) => { const e = encodeEvents(want); const got = decodeEvents(e); setForced(got.size !== want.size); set(e); };
  const flip = (pairs: string[], add: boolean) => { const x = new Set(on); pairs.forEach(p => (add ? x.add(p) : x.delete(p))); put(x); };
  return <div style={{ display: 'grid', gap: 8 }}><div className="tokens">{list.map((t, i) => <span key={t.label} className="sev">{i > 0 && <span className="muted small">{tr('lub', 'or')}</span>}<Chip onRemove={() => flip(t.pairs, false)}>{t.label}</Chip></span>)}
    <button type="button" className="btn link" aria-expanded={open} onClick={() => setOpen(!open)}>{open ? tr('zwiń listę', 'collapse list') : list.length ? tr('zmień', 'change') : tr('wybierz zdarzenia', 'choose events')}</button></div>
    {open && <div className="pickev"><input type="search" aria-label={tr('Szukaj zdarzenia', 'Search for an event')} placeholder={tr('szukaj, np. hasło, blokada, grupa', 'search, e.g. password, lock, group')} value={q} onChange={e => setQ(e.target.value)} />
      <div className="evgroups">{Object.entries(actionsByCategory).map(([c, acts]) => { const hit = acts.filter(a => !q.trim() || plain(`${categories[c]} ${actionName({ action: a, category: c })}`).includes(plain(q.trim()))); if (!hit.length) return null; const pairs = acts.map(a => `${c}/${a}`); const all = pairs.every(p => on.has(p));
        return <fieldset key={c}><legend><label className="check"><input type="checkbox" checked={all} ref={el => { if (el) el.indeterminate = !all && pairs.some(p => on.has(p)); }} onChange={() => flip(pairs, !all)} /><b>{categories[c]}</b></label></legend>{hit.map(a => <label key={a} className="check small"><input type="checkbox" checked={on.has(`${c}/${a}`)} onChange={e => flip([`${c}/${a}`], e.target.checked)} />{actionName({ action: a, category: c })}</label>)}</fieldset>; })}</div></div>}
    {forced && <p className="muted small">{tr('Zmiany obiektów mają wspólne nazwy dla GPO, uprawnień i obiektów AD, więc przy tym zestawie nie da się wybrać ich osobno. Zaznaczenie pokazuje, co reguła naprawdę obejmie. Jeśli to za dużo, zrób dwie reguły.', 'Object changes share names across GPO, permissions and AD objects, so they cannot be chosen separately in this combination. The ticks show what the rule really covers. If that is too much, make two rules.')}</p>}</div>;
}

type Facet = 'is' | 'isNot' | 'inGroups' | 'inOus' | 'noMachines';
const facets = (): Record<Facet, string> => ({ is: tr('tylko wskazane', 'only the chosen'), isNot: tr('z wyjątkiem', 'except'), inGroups: tr('należy do grupy', 'belongs to a group'), inOus: tr('leży w OU', 'is in an OU'), noMachines: tr('bez komputerów i SYSTEM-u', 'no computers or SYSTEM') });
const roleKeys: Role[] = ['target', 'member', 'actor']; const facetKeys: Facet[] = ['is', 'isNot', 'inGroups', 'inOus', 'noMachines'];
const hasFacet = (s: Subject | null, f: Facet) => !!s && (f === 'noMachines' ? s.excludeMachines : s[f].length > 0);
const clearFacet = (s: Subject | null, f: Facet): Subject => ({ ...(s ?? emptySubject()), ...(f === 'noMachines' ? { excludeMachines: false } : { [f]: [] }) });
/** Czy wiersz ma wartość. Wiersz bez wartości nic nie zawęża. */
function filled(r: CustomRule, k: string): boolean {
  const m = r.match; const [role, f] = k.split('.') as [Role, Facet];
  if (f) return hasFacet(m[role], f);
  return k === 'events' ? m.categories.length + m.actions.length > 0 : k === 'ids' ? m.eventIds.length > 0 : k === 'success' ? m.success !== null : k === 'computers' ? m.computers.length > 0 : k === 'dc' ? m.onDomainControllers : k === 'domains' ? r.domains.length > 0 : k === 'attributes' ? m.attributes.length > 0 : m.fields.length > 0;
}
function cleared(r: CustomRule, k: string): CustomRule {
  const m = r.match; const [role, f] = k.split('.') as [Role, Facet]; const mm = (p: Partial<Match>) => ({ ...r, match: { ...m, ...p } });
  if (f) return mm({ [role]: clearFacet(m[role], f) });
  return k === 'events' ? mm({ categories: [], actions: [] }) : k === 'ids' ? mm({ eventIds: [] }) : k === 'success' ? mm({ success: null }) : k === 'computers' ? mm({ computers: [] }) : k === 'dc' ? mm({ onDomainControllers: false }) : k === 'domains' ? { ...r, domains: [] } : k === 'attributes' ? mm({ attributes: [] }) : mm({ fields: [] });
}
const order = ['events', 'attributes', 'ids', 'success', ...roleKeys.flatMap(r => facetKeys.map(f => `${r}.${f}`)), 'dc', 'computers', 'domains', 'fields'];
const plainLabels = (): Record<string, string> => ({ events: tr('Co się dzieje', 'What happens'), attributes: tr('Zmieniony atrybut AD', 'Changed AD attribute'), ids: tr('Numer eventu Windows', 'Windows event ID'), success: tr('Wynik', 'Result'), dc: tr('Tylko kontrolery domeny', 'Domain controllers only'), computers: tr('Na komputerze', 'On computer'), domains: tr('W domenie', 'In domain'), fields: tr('Pole eventu', 'Event field') });

function AddCondition({ m, shown, onAdd }: { m: Match; shown: string[]; onAdd: (k: string) => void }) {
  const [open, setOpen] = useState(false); const l = plainLabels(); const f = facets();
  const groups: [string, string[]][] = [...(['actor', 'target', 'member'] as Role[]).map(r => [roleLabel(r, m), facetKeys.filter(x => r !== 'target' || x !== 'noMachines').map(x => `${r}.${x}`)] as [string, string[]]), [tr('Gdzie', 'Where'), ['domains', 'dc', 'computers']], [tr('Szczegóły zdarzenia', 'Event details'), ['events', 'success', 'attributes', 'ids', 'fields']]];
  return <div><button type="button" className="btn" aria-expanded={open} onClick={() => setOpen(!open)}>+ {tr('Dodaj warunek', 'Add condition')}</button>
    {open && <div className="addcond">{groups.map(([g, keys]) => { const left = keys.filter(k => !shown.includes(k)); return left.length ? <div key={g}><h3>{g}</h3><div className="chips">{left.map(k => <button key={k} type="button" className="chip" onClick={() => { onAdd(k); setOpen(false); }}>{k.includes('.') ? f[k.split('.')[1] as Facet] : l[k]}</button>)}</div></div> : null; })}</div>}</div>;
}

const plural = (x: number, one: string, few: string, many: string, en: string) => `${n(x)} ${tr(x === 1 ? one : x % 10 >= 2 && x % 10 <= 4 && (x % 100 < 12 || x % 100 > 14) ? few : many, x === 1 ? en : en + 's')}`;
const alertsText = (x: number) => plural(x, 'alert', 'alerty', 'alertów', 'alert');

/** Co reguła dałaby w ostatnich 7 dniach. Liczy się sama po każdej zmianie warunków. */
function Preview({ rule, blocked, onCalm }: { rule: CustomRule; blocked: string; onCalm: (minutes: number) => void }) {
  const [s, set] = useState<{ data?: PreviewData; error?: string; loading: boolean }>({ loading: false }); const [again, setAgain] = useState(0);
  const body = JSON.stringify({ ...rule, name: 'x', description: '', severity: 'low' });
  useEffect(() => {
    if (blocked) { set({ loading: false }); return; }
    const c = new AbortController(); set(o => ({ ...o, loading: true }));
    const t = setTimeout(() => api<PreviewData>('/admin/rules/custom/preview', 'POST', JSON.parse(body), c.signal).then(data => set({ data, loading: false }), e => { if (!c.signal.aborted) set({ error: (e as Error).message, loading: false }); }), 600);
    return () => { clearTimeout(t); c.abort(); };
  }, [body, blocked, again]);
  const p = s.data; const days = p ? Math.max(1 / 24, p.truncated ? (Date.now() - +new Date(p.since)) / 86400e3 : 7) : 7; const perDay = p ? p.alerts / days : 0;
  return <section className="preview" aria-live="polite"><div className="chead"><h3>{tr('Gdyby alert działał od 7 dni', 'If this alert had been on for 7 days')}</h3>{!blocked && <button type="button" className="btn link small" onClick={() => setAgain(again + 1)}>{tr('sprawdź ponownie', 'check again')}</button>}</div>
    {blocked ? <p className="muted">{blocked}</p> : s.error ? <p className="err">{s.error}</p> : !p ? <p className="muted">{tr('Sprawdzam…', 'Checking…')}</p> : <div className={s.loading ? 'load' : undefined} style={{ display: 'grid', gap: 8 }}>
      <p>{p.alerts ? <><b className="big">{alertsText(p.alerts)}</b> <span className="muted">{tr(`(pasujących zdarzeń: ${n(p.matched)})`, `(matching events: ${n(p.matched)})`)}</span></> : <b className="big">{tr('Brak alertów', 'No alerts')}</b>}</p>
      {p.truncated && <p className="muted small">{tr(`Zdarzeń jest dużo, więc sprawdzono tylko ${n(p.scanned)} najnowszych, od `, `There are many events, so only the newest ${n(p.scanned)} were checked, since `)}<Time t={p.since} />.</p>}
      {!p.alerts && <p className="muted small">{p.matched ? tr(`Pasujących zdarzeń: ${n(p.matched)}, ale nigdy nie było ich dość w wybranym czasie.`, `Matching events: ${n(p.matched)}, but never enough of them within the chosen time.`) : tr('Nic takiego się nie zdarzyło. Przy rzadkich zdarzeniach to normalne. Jeśli spodziewasz się wyników, usuń po kolei warunki i zobacz, który je odcina.', 'Nothing like this happened. That is normal for rare events. If you expect results, remove conditions one by one to see which cuts them off.')}</p>}
      {p.needsDirectory && <p className="err small">{tr('Warunki na grupy i OU wymagają synchronizacji katalogu, a ta jest wyłączona.', 'Group and OU conditions require directory sync, which is off.')}</p>}
      {perDay > 20 && <div className="err">{tr(`To około ${alertsText(Math.round(perDay))} dziennie: za dużo, żeby je czytać. `, `That is about ${alertsText(Math.round(perDay))} a day: too many to read. `)}{rule.threshold ? tr('Zawęź warunki, podnieś próg albo wydłuż czas łączenia.', 'Narrow the conditions, raise the threshold or merge over a longer time.') : <button type="button" className="btn link" onClick={() => onCalm(60)}>{tr('Łącz w jeden alert na godzinę', 'Merge into one alert per hour')}</button>}</div>}
      {p.sample.length > 0 && <div className="tw"><table className="small"><tbody>{p.sample.slice(0, 5).map(x => <tr key={x.id}><td><Time t={x.time} /></td><td>{actions[x.action] ?? x.action}</td><td className="wrap">{x.member ? `${x.member} ${x.action === 'member_removed' ? '←' : '→'} ` : ''}{x.target === '?' ? '' : x.target}</td><td className="wrap">{x.actor === '?' ? '' : <><span className="muted">{tr('kto: ', 'by: ')}</span>{x.actor}</>}</td></tr>)}</tbody></table></div>}</div>}
  </section>;
}

function WhenRow({ t, set, m }: { t: Threshold | null; set: (t: Threshold | null) => void; m: Match }) {
  const mode = !t ? 'each' : t.count === 1 && !t.distinct ? 'merge' : 'many'; const by = t?.groupBy ?? (isLogon(m) ? 'actor' : 'target'); const minutes = t?.minutes ?? 10; const [many, setMany] = useState(mode === 'many'); const now = mode === 'each' ? 'each' : many ? 'many' : 'merge';
  const num = (v: number, on: (v: number) => void, max: number, label: string) => <input type="number" className="numin" aria-label={label} min={1} max={max} value={v || ''} onChange={e => on(+e.target.value)} />;
  const one = <select aria-label={tr('dla jednego', 'for one')} value={by} onChange={e => set({ count: 1, distinct: null, ...t, minutes, groupBy: e.target.value })}>{Object.entries(perEach()).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>;
  return <div className="when">
    <label className="check"><input type="radio" checked={now === 'each'} onChange={() => { setMany(false); set(null); }} />{tr('za każdym razem', 'every time')}</label>
    <label className="check"><input type="radio" checked={now === 'merge'} onChange={() => { setMany(false); set({ count: 1, minutes, groupBy: by, distinct: null }); }} />{tr('zbierz powtórzenia w jeden alert', 'merge repeats into one alert')}</label>
    {now === 'merge' && <div className="line">{tr('jeden na', 'one per')} {num(minutes, v => set({ ...t!, minutes: v }), 1440, tr('minuty', 'minutes'))} {tr('min, osobno dla', 'min, separately for')} {one}</div>}
    <label className="check"><input type="radio" checked={now === 'many'} onChange={() => { setMany(true); set({ count: 5, minutes, groupBy: by, distinct: null }); }} />{tr('dopiero gdy będzie ich dużo', 'only when there are many')}</label>
    {now === 'many' && t && <div className="line">{tr('co najmniej', 'at least')} {num(t.count, v => set({ ...t, count: v }), 20000, tr('liczba', 'count'))} <select aria-label={tr('co liczyć', 'what to count')} value={t.distinct ?? ''} onChange={e => set({ ...t, distinct: e.target.value || null })}><option value="">{tr('zdarzeń', 'events')}</option>{Object.entries(groupBys()).map(([k, v]) => <option key={k} value={k}>{tr('różnych: ', 'distinct: ')}{v}</option>)}</select> {tr('w ciągu', 'within')} {num(minutes, v => set({ ...t, minutes: v }), 1440, tr('minuty', 'minutes'))} {tr('min, osobno dla', 'min, separately for')} {one}</div>}
  </div>;
}

function Fields({ list, set }: { list: FieldTest[]; set: (f: FieldTest[]) => void }) {
  const rows = list.length ? list : [];
  return <div style={{ display: 'grid', gap: 6 }}>{rows.map((f, i) => { const up = (p: Partial<FieldTest>) => set(list.map((y, j) => (j === i ? { ...y, ...p } : y))); const data = f.field.startsWith('data.');
    return <div key={i} className="line"><select aria-label={tr('pole', 'field')} value={data ? 'data.' : f.field} onChange={e => up({ field: e.target.value })}>{Object.entries(columns()).map(([k, v]) => <option key={k} value={k}>{v}</option>)}<option value="data.">{tr('pole danych eventu…', 'event data field…')}</option></select>
      {data && <input className="mono" style={{ width: 170 }} aria-label={tr('nazwa pola', 'field name')} value={f.field.slice(5)} placeholder="TicketEncryptionType" onChange={e => up({ field: 'data.' + e.target.value })} />}
      <select aria-label={tr('porównanie', 'comparison')} value={f.op} onChange={e => up({ op: e.target.value })}>{Object.entries(ops()).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
      <input className="mono" style={{ flex: 1, minWidth: 120 }} aria-label={tr('wartość', 'value')} value={f.value} onChange={e => up({ value: e.target.value })} />{list.length > 1 && <button type="button" className="btn ghost" aria-label={tr('usuń pole', 'remove field')} onClick={() => set(list.filter((_, j) => j !== i))}>×</button>}</div>; })}
    <div><button type="button" className="btn link small" onClick={() => set([...list, { field: 'objectClass', op: 'eq', value: '' }])}>{tr('+ kolejne pole', '+ another field')}</button> <span className="muted small">{tr('Nazwy pól danych są w szczegółach zdarzenia, w sekcji Wszystkie pola.', 'Data field names are in the event details, under All fields.')}</span></div></div>;
}

export interface Start { rule: CustomRule; scenario?: Scenario; names?: KnownMap; suggest?: Prefill['suggest']; note?: string }
export function RuleEditor({ start, data, onClose, onSaved, onBack }: { start: Start; data: Pick<RulesData, 'directory' | 'names'>; onClose: () => void; onSaved: () => void; onBack?: () => void }) {
  const sc = start.scenario; const [x, setX] = useState<CustomRule>(start.rule); const [added, setAdded] = useState<string[]>(sc?.rows ?? []); const [known, setKnown] = useState<KnownMap>({ ...data.names, ...start.names }); const [kind, setKind] = useState<Kind>('group'); const [last, setLast] = useState(sc?.need.length ? sc.rows[0] : '');
  const [err, setErr] = useState<string>(); const [busy, setBusy] = useState(false); const [more, setMore] = useState(!!start.rule.description); const dom = useApi<{ domain: string }[]>('/domains'); const m = x.match; const directory = data.directory;
  const um = (p: Partial<Match>) => setX(o => ({ ...o, match: { ...o.match, ...p } })); const us = (r: Role, p: Partial<Subject>) => um({ [r]: { ...(m[r] ?? emptySubject()), ...p } });
  const auto = useMemo(() => autoName(x, known, sc?.prefix), [x, known, sc]); const final: CustomRule = { ...x, name: x.name.trim() || auto };
  const top = (k: string) => (sc?.rows.includes(k) || sc?.need.includes(k) ? 0 : 1); // w gotowym scenariuszu to, co trzeba wskazać, jest na górze
  const shown = order.filter(k => filled(x, k) || added.includes(k) || k === 'events' && !filled(x, 'ids') && !filled(x, 'attributes')).sort((a, b) => top(a) - top(b));
  const base = filled(x, 'events') || filled(x, 'ids') || filled(x, 'attributes');
  const blocked = sc?.need.length && !sc.need.some(k => filled(x, k)) ? sc.needText : !base ? tr('Wybierz, co ma się wydarzyć: zdarzenia, atrybut albo numer eventu.', 'Choose what should happen: events, an attribute or an event ID.') : '';
  const dirty = JSON.stringify(x) !== JSON.stringify(start.rule); const leave = (f: () => void) => () => { if (!dirty || confirm(tr('Porzucić niezapisane zmiany?', 'Discard unsaved changes?'))) f(); };
  const save = () => { setErr(undefined); setBusy(true); api('/admin/rules/custom', 'POST', final).then(onSaved, e => { setBusy(false); setErr((e as Error).message); }); };
  const del = () => { if (confirm(tr('Usunąć regułę? Alerty, które już utworzyła, zostaną.', 'Delete the rule? Alerts it already created will remain.'))) api(`/admin/rules/custom/${x.id}`, 'DELETE').then(onSaved, e => setErr((e as Error).message)); };
  const add = (k: string) => { setAdded([...added, k]); setLast(k); if (k === 'dc') um({ onDomainControllers: true }); else if (k.endsWith('.noMachines')) us(k.split('.')[0] as Role, { excludeMachines: true }); else if (k === 'fields') um({ fields: [{ field: 'objectClass', op: 'eq', value: '' }] }); else if (k === 'success') um({ success: true }); };
  const remove = (k: string) => { setAdded(added.filter(y => y !== k)); setX(cleared(x, k)); };
  const learn = (f: Found) => setKnown(o => ({ ...o, ...(f.sid ? { [f.sid]: { name: f.name, dn: f.dn, domain: f.domain, type: f.type } } : { [f.dn]: { name: f.name, domain: f.domain, type: f.type } }) }));
  useEffect(() => { if (last) document.querySelector<HTMLElement>(`[data-cond="${last}"] :is(input, select)`)?.focus(); }, [last]);

  const nested = !!sc?.nested && added.includes('target.inGroups');
  const setNested = (on: boolean) => { const t = m.target ?? emptySubject();
    if (on) { const g = tokens(t.is, known).filter(v => v.values[0].startsWith('S-1-')); us('target', { is: [], inGroups: g.map(v => ({ sid: v.values[0], name: v.label })) }); } else us('target', { inGroups: [], is: t.inGroups.flatMap(g => [g.sid, known[g.sid]?.dn].filter((v): v is string => !!v)) });
    setAdded([...added.filter(k => k !== 'target.is' && k !== 'target.inGroups'), on ? 'target.inGroups' : 'target.is']); };
  const changeKind = (k: Kind) => { setKind(k); setLast(k === 'ou' ? 'target.inOus' : 'target.is'); setAdded([k === 'ou' ? 'target.inOus' : 'target.is', ...added.filter(y => !y.startsWith('target.'))]); um({ target: null, categories: kindCategories[k], actions: [] }); };
  const canNest = sc?.nested && directory && (sc.id === 'member' || kind === 'group');

  const subjectRow = (r: Role, f: Facet): ReactNode => {
    const s = m[r] ?? emptySubject(); const label = `${roleLabel(r, m)}: ${facets()[f]}`; const first = sc?.rows[0]?.startsWith(r + '.'); const type = first && sc?.id === 'change' ? (kind === 'user' ? 'user,gmsa' : kind) : first && sc?.pick ? sc.pick : r === 'target' ? 'group,user,computer,gmsa,ou' : 'user,gmsa,computer';
    if (f === 'noMachines') return <span className="muted">{tr('pomijane są konta kończące się na $ i konta SYSTEM, LOCAL SERVICE, NETWORK SERVICE', 'accounts ending with $ and SYSTEM, LOCAL SERVICE, NETWORK SERVICE are skipped')}</span>;
    if (f === 'inGroups') return <><div className="tokens">{s.inGroups.map(g => <Chip key={g.sid} title={g.sid} onRemove={() => us(r, { inGroups: s.inGroups.filter(y => y.sid !== g.sid) })}>{g.name}<Dom d={known[g.sid]?.domain} /></Chip>)}
      {directory ? <ObjectSearch type="group" directory label={label} onPick={g => { learn(g); if (g.sid && !s.inGroups.some(y => y.sid === g.sid)) us(r, { inGroups: [...s.inGroups, { sid: g.sid, name: g.name }] }); }} /> : <span className="muted small">{tr('Wymaga synchronizacji katalogu AD (Administracja > Katalog AD).', 'Requires AD directory sync (Administration > AD directory).')}</span>}</div>{!nested && <p className="muted small">{tr('Także przez grupy zagnieżdżone. Pasuje też sama grupa.', 'Also through nested groups. The group itself matches too.')}</p>}</>;
    if (f === 'inOus') return <><div className="tokens">{s.inOus.map(o => <Chip key={o} title={o} onRemove={() => us(r, { inOus: s.inOus.filter(y => y !== o) })}>{known[o]?.name ?? eventRdn(o)}<Dom d={known[o]?.domain} /></Chip>)}
      <ObjectSearch type="ou" directory={directory} label={label} onPick={o => { learn(o); if (!s.inOus.includes(o.dn)) us(r, { inOus: [...s.inOus, o.dn] }); }} onText={o => us(r, { inOus: [...s.inOus, o] })} /></div><p className="muted small">{tr('Razem z OU w środku.', 'Including OUs inside it.')}{!directory && tr(' Bez synchronizacji katalogu działa tylko dla zmian, które podają DN obiektu (5136-5141).', ' Without directory sync this works only for changes that give the object DN (5136-5141).')}</p></>;
    const values = s[f]; const put = (v: string[]) => us(r, { [f]: v });
    return <div className="tokens">{tokens(values, known).map(t => <Chip key={t.values[0]} title={t.title} onRemove={() => put(values.filter(v => !t.values.includes(v)))}>{t.label}<Dom d={t.known?.domain} /></Chip>)}
      <ObjectSearch type={type} directory={directory} label={label} onPick={o => { learn(o); const v = r === 'target' ? [o.sid, o.dn] : [o.sid ?? o.dn]; put([...new Set([...values, ...v.filter((y): y is string => !!y)])]); }} onText={t => !values.includes(t) && put([...values, t])} /></div>;
  };
  const control = (k: string): ReactNode => {
    const [r, f] = k.split('.') as [Role, Facet]; if (f) return subjectRow(r, f);
    switch (k) {
      case 'events': return <EventsRow m={m} set={um} key={kind} />;
      case 'attributes': return <TextTokens mono label={plainLabels().attributes} value={m.attributes} options={attributes} placeholder={tr('np. servicePrincipalName', 'e.g. servicePrincipalName')} onChange={v => um({ attributes: v })} />;
      case 'ids': return <TextTokens mono label={plainLabels().ids} value={m.eventIds.map(String)} placeholder="4728" onChange={v => um({ eventIds: v.map(Number).filter(i => Number.isInteger(i) && i > 0) })} />;
      case 'success': return <select style={{ width: 'auto' }} aria-label={plainLabels().success} value={String(m.success)} onChange={e => um({ success: e.target.value === 'null' ? null : e.target.value === 'true' })}><option value="true">{tr('tylko udane', 'successful only')}</option><option value="false">{tr('tylko nieudane', 'failed only')}</option><option value="null">{tr('dowolny', 'any')}</option></select>;
      case 'computers': return <TextTokens label={plainLabels().computers} value={m.computers} placeholder={tr('np. DC01 albo *-DC*', 'e.g. DC01 or *-DC*')} onChange={v => um({ computers: v })} />;
      case 'dc': return <span className="muted">{tr('zdarzenia z innych serwerów są pomijane', 'events from other servers are skipped')}</span>;
      case 'domains': return <div className="chips">{dom.data?.map(d => <label key={d.domain} className="check"><input type="checkbox" checked={x.domains.includes(d.domain)} onChange={() => setX({ ...x, domains: toggleIn(x.domains, d.domain) })} />{d.domain}</label>)}</div>;
      default: return <Fields list={m.fields} set={v => um({ fields: v })} />;
    }
  };
  const label = (k: string) => { const [r, f] = k.split('.') as [Role, Facet]; return f ? <>{roleLabel(r, m)}<small>{nested && f === 'inGroups' && r === 'target' ? tr('ta grupa i grupy, które do niej należą', 'this group and groups that belong to it') : facets()[f]}</small></> : plainLabels()[k]; };
  const suggest = (start.suggest ?? []).map(s => ({ ...s, next: s.add(x) })).filter(s => JSON.stringify(s.next) !== JSON.stringify(x));

  return <Drawer onClose={leave(onClose)} title={<><h2>{x.id ? tr('Edycja alertu', 'Edit alert') : x.basedOn ? tr('Kopia reguły wbudowanej', 'Copy of a built-in rule') : sc?.title ?? tr('Nowy alert', 'New alert')}</h2>{onBack && <button type="button" className="btn link small" onClick={leave(onBack)}>← {tr('wybierz coś innego', 'choose something else')}</button>}</>}
    footer={<><Err e={err} /><div className="chips"><button type="button" className="btn primary" disabled={busy || !!blocked} title={blocked || undefined} onClick={save}>{x.id ? tr('Zapisz zmiany', 'Save changes') : tr('Zapisz alert', 'Save alert')}</button><button type="button" className="btn" onClick={leave(onClose)}>{tr('Anuluj', 'Cancel')}</button>{blocked && <span className="muted small">{blocked}</span>}{x.id && <button type="button" className="btn ghost danger" style={{ marginLeft: 'auto' }} onClick={del}>{tr('Usuń regułę', 'Delete rule')}</button>}</div></>}>
    {start.note && <p className="note">{start.note}</p>}
    <section><div className="chead"><h3>{tr('Powiadom, gdy', 'Notify when')}</h3>{shown.length > 1 && <span className="muted small">{tr('wszystkie warunki muszą być spełnione', 'all conditions must be met')}</span>}</div>
      {sc?.id === 'change' && <div className="seg" role="group" aria-label={tr('Co obserwować', 'What to watch')}>{Object.entries(kinds()).map(([k, v]) => <button key={k} type="button" aria-pressed={kind === k} className={kind === k ? 'on' : ''} onClick={() => k !== kind && changeKind(k as Kind)}>{v}</button>)}</div>}
      <div className="conds">{shown.map(k => <div key={k} className="cond" data-cond={k}><div className="cl">{label(k)}</div><div className="cc">{control(k)}{canNest && (k === 'target.is' || k === 'target.inGroups') && <label className="check small"><input type="checkbox" checked={nested} onChange={e => setNested(e.target.checked)} />{tr('także grupy, które do niej należą', 'also groups that belong to it')}</label>}{!filled(x, k) && k !== 'events' && !(sc?.need.includes(k)) && <p className="muted small">{tr('Puste, czyli dowolne.', 'Empty, so anything matches.')}</p>}</div>
        {!(sc?.need.includes(k) && !filled(x, k)) && !(k === 'events' && !filled(x, k)) ? <button type="button" className="btn ghost" aria-label={tr('usuń warunek', 'remove condition')} title={tr('usuń warunek', 'remove condition')} onClick={() => remove(k)}>×</button> : <span />}</div>)}</div>
      <div className="chips">{suggest.map(s => <button key={s.label} type="button" className="chip" onClick={() => setX(s.next)}>+ {s.label}</button>)}</div>
      <AddCondition m={m} shown={shown} onAdd={add} />
    </section>
    <section><h3>{tr('Jak często', 'How often')}</h3><WhenRow t={x.threshold} m={m} set={t => setX({ ...x, threshold: t })} /></section>
    <Preview rule={final} blocked={blocked} onCalm={v => setX({ ...x, threshold: { count: 1, minutes: v, groupBy: 'actor', distinct: null } })} />
    <section><h3>{tr('Jak ma się nazywać', 'What to call it')}</h3><div className="frow name"><label className="field">{tr('Nazwa (początek tytułu alertu)', 'Name (start of the alert title)')}<input value={x.name} placeholder={auto} maxLength={120} onChange={e => setX({ ...x, name: e.target.value })} /></label>
      <label className="field">{tr('Ważność', 'Severity')}<select value={x.severity} onChange={e => setX({ ...x, severity: e.target.value })}>{Object.entries(severities).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label></div>
      {more ? <label className="field">{tr('Opis: co zrobić, gdy przyjdzie ten alert', 'Description: what to do when this alert comes')}<textarea rows={2} value={x.description} onChange={e => setX({ ...x, description: e.target.value })} /></label> : <div><button type="button" className="btn link small" onClick={() => setMore(true)}>+ {tr('dodaj opis widoczny przy alercie', 'add a description shown with the alert')}</button></div>}
      {!blocked && <p className="note small"><Sentence x={describe(m, x.threshold, known, x.domains)} /></p>}</section>
  </Drawer>;
}
const eventRdn = (dn: string) => dn.split(',')[0].replace(/^[A-Za-z]+=/, '');

export const copyOf = (b: Builtin): Start => ({ rule: { ...freshRule(), name: `${b.rule.title} (${tr('kopia', 'copy')})`.slice(0, 120), description: b.rule.description, severity: b.rule.severity, basedOn: b.rule.id, match: b.match!, threshold: b.threshold }, note: tr('Kopia działa obok oryginału. Jeśli ma go zastąpić, wyłącz oryginał na liście.', 'The copy runs next to the original. If it replaces it, turn the original off in the list.') });

/** „Dodaj alert”: najpierw pytanie, o czym chcesz wiedzieć, potem kilka pól do uzupełnienia. */
export function AddAlert({ data, onClose, onSaved }: { data: RulesData; onClose: () => void; onSaved: () => void }) {
  const [start, setStart] = useState<Start | null>(null); const [copy, setCopy] = useState(false);
  if (start) return <RuleEditor key={start.scenario?.id ?? start.rule.basedOn ?? 'x'} start={start} data={data} onClose={onClose} onSaved={onSaved} onBack={() => setStart(null)} />;
  return <Drawer onClose={onClose} title={<h2>{tr('O czym chcesz wiedzieć?', 'What do you want to know about?')}</h2>}>
    {!data.directory && <p className="note">{tr('Katalog AD nie jest synchronizowany, więc obiektów nie da się wyszukać. Nazwy, SID-y i DN wpiszesz ręcznie.', 'The AD directory is not synchronized, so objects cannot be searched. You can type names, SIDs and DNs.')}</p>}
    <div className="choices">{scenarios().map(s => <button key={s.id} type="button" onClick={() => setStart({ scenario: s, rule: { ...freshRule(), ...s.make() } })}><b>{s.title}</b><span className="muted small">{s.text}</span></button>)}</div>
    <section><h3>{tr('Inaczej', 'Other ways')}</h3><div className="choices">
      <button type="button" onClick={() => setCopy(!copy)} aria-expanded={copy}><b>{tr('Kopia reguły wbudowanej', 'Copy of a built-in rule')}</b><span className="muted small">{tr('Weź gotową regułę i zmień jej próg, wyjątki albo zakres.', 'Take a ready rule and change its threshold, exceptions or scope.')}</span></button>
      <button type="button" onClick={() => setStart({ rule: freshRule() })}><b>{tr('Od zera', 'From scratch')}</b><span className="muted small">{tr('Dowolne zdarzenia i warunki.', 'Any events and conditions.')}</span></button></div>
      {copy && <div className="plist">{data.builtin.filter(b => b.match).map(b => <button key={b.rule.id} type="button" className="item" onClick={() => setStart(copyOf(b))}><b>{b.rule.title}</b> <span className="muted small">{b.rule.description}</span></button>)}</div>}</section>
    <p className="muted small">{tr('Masz konkretne zdarzenie? Otwórz je w Zdarzeniach i wybierz „Alarmuj o takich zdarzeniach”.', 'Have a specific event? Open it in Events and choose “Alert me about events like this”.')}</p>
  </Drawer>;
}

/** Reguła z konkretnego zdarzenia, otwierana z jego szczegółów. */
export function AlertFromEvent({ prefill, onClose, onSaved }: { prefill: Prefill; onClose: () => void; onSaved: () => void }) {
  const r = useApi<RulesData>('/admin/rules');
  if (!r.data) return <Drawer onClose={onClose} title={<h2>{tr('Nowy alert', 'New alert')}</h2>}><State {...r} empty={undefined} /></Drawer>;
  return <RuleEditor data={r.data} onClose={onClose} onSaved={onSaved} start={{ ...prefill, note: tr('Warunki wzięto ze zdarzenia. Usuń te, które nie mają znaczenia, albo dodaj propozycje poniżej.', 'The conditions come from the event. Remove those that do not matter or add the suggestions below.') }} />;
}
