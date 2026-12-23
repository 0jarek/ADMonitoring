import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { api, qs, useApi, type Bucket, type Params } from '../api';
import { lang, tr } from '../i18n';
import { daily, TimeBars } from '../charts';
import { EventTable } from '../events';
import { actions, actionsByCategory, categories, changeCategories, logonTypes } from '../labels';
import { useMe } from '../me';
import { useGo, useScope } from '../scope';
import { catColor, n, Popover, State } from '../ui';

const any = tr('nazwa, * = dowolne', 'name, * = any');
const text: [string, string, string][] = [['actor', tr('Wykonawca', 'Actor'), any], ['target', tr('Cel, członek lub obiekt', 'Target, member or object'), any], ['sid', tr('SID (w każdej roli)', 'SID (in any role)'), 'S-1-5-21-…'], ['ip', tr('Adres IP', 'IP address'), '10.0.0.1'], ['host', tr('Komputer źródłowy', 'Source computer'), any], ['computer', tr('Zapisane na', 'Logged on'), 'DC01.firma.pl'], ['eventId', tr('ID eventu', 'Event ID'), '4728, 4732'], ['attribute', tr('Atrybut', 'Attribute'), 'gPLink, member'], ['logonId', tr('Identyfikator sesji', 'Logon ID'), '0x3a4f1'], ['text', tr('Dowolny tekst', 'Any text'), tr('fragment', 'fragment')]];
const hidden: Record<string, string> = { actorSid: tr('SID wykonawcy', 'Actor SID'), targetSid: tr('SID celu', 'Target SID'), correlationId: tr('Jedna operacja', 'One operation'), objectGuid: tr('Obiekt', 'Object'), objectDn: 'DN', status: 'Status' };
const all = [...text.map(t => t[0]), ...Object.keys(hidden), 'category', 'action', 'success', 'logonType', 'noMachines', 'privileged'];
const names: Record<string, string> = { ...Object.fromEntries(text.map(t => [t[0], t[1]])), ...hidden };
const series = ['logon', ...changeCategories, 'certificate'].map(c => ({ key: c, label: categories[c], color: catColor(c) }));

export function Events() {
  const [sp, setSp] = useSearchParams(); const s = useScope(); const me = useMe(); const go = useGo();
  const f: Params = Object.fromEntries(all.filter(k => sp.get(k)).map(k => [k, sp.get(k)!]));
  const put = (c: Record<string, string | null>) => { const x = new URLSearchParams(sp); for (const [k, v] of Object.entries(c)) if (v) x.set(k, v); else x.delete(k); setSp(x); };
  const cats = (f.category as string)?.split(',') ?? []; const acts = (f.action as string)?.split(',') ?? [];
  const [draft, setDraft] = useState<Record<string, string>>({}); const key = text.map(t => sp.get(t[0]) ?? '').join('|');
  useEffect(() => setDraft(Object.fromEntries(text.map(t => [t[0], sp.get(t[0]) ?? '']))), [key]);
  const [wide, setWide] = useState(() => text.slice(3).some(t => sp.get(t[0]))); const [arch, setArch] = useState(false);
  const q = { ...s.params, ...f }; const tl = useApi<Bucket[]>('/timeline' + qs({ ...q, by: 'category', daily: daily(s.from, s.to) })); const total = tl.data?.reduce((a, b) => a + b.count, 0);
  const searches = useApi<{ id: string; name: string; query: string; shared: boolean; mine: boolean }[]>('/searches'); const [name, setName] = useState(''); const [shared, setShared] = useState(false);
  const canExport = Object.values(me.levels).some(l => l >= 2); const apply = () => put(Object.fromEntries(text.map(t => [t[0], draft[t[0]]?.trim().replace(/,\s+/g, ',') || null])));
  return <>
    <div className="head"><h1>{tr('Zdarzenia', 'Events')}</h1><div className="acts">
      <Popover right label={tr('Zapisane wyszukiwania', 'Saved searches')}>{close => <div style={{ minWidth: 290 }}>{searches.data?.map(x => <div key={x.id} style={{ display: 'flex' }}><button className="item" onClick={() => { go('/zdarzenia' + x.query); close(); }}>{x.name}{x.shared && <span className="muted small">{tr('wspólne', 'shared')}</span>}</button>{x.mine && <button className="btn ghost" aria-label={`${tr('Usuń', 'Delete')} ${x.name}`} onClick={() => void api(`/searches/${x.id}`, 'DELETE').then(searches.reload)}>✕</button>}</div>)}{!searches.data?.length && <p className="muted small" style={{ padding: 8 }}>{tr('Nie masz zapisanych wyszukiwań.', 'You have no saved searches.')}</p>}
        <form style={{ padding: 10, display: 'grid', gap: 8, borderTop: '1px solid var(--line)' }} onSubmit={e => { e.preventDefault(); void api('/searches', 'POST', { name, query: qs({ ...f, t: s.t === 'c' ? '7d' : s.t }), shared }).then(() => { setName(''); searches.reload(); }); }}><label className="field">{tr('Zapisz obecne filtry jako', 'Save current filters as')}<input value={name} maxLength={100} onChange={e => setName(e.target.value)} /></label><label className="check"><input type="checkbox" checked={shared} onChange={e => setShared(e.target.checked)} />{tr('Widoczne dla wszystkich', 'Visible to everyone')}</label><button className="btn primary" disabled={!name.trim()}>{tr('Zapisz', 'Save')}</button></form></div>}</Popover>
      {canExport && <a className="btn" href={'/api/events/export' + qs({ ...q, archive: arch, lang })} download>{tr('Eksport CSV', 'Export CSV')}</a>}
    </div></div>
    <form className="card filters" onSubmit={e => { e.preventDefault(); apply(); }}>
      <div className="chips">{Object.keys(categories).map(c => <button type="button" key={c} aria-pressed={cats.includes(c)} className={'chip' + (cats.includes(c) ? ' on' : '')} onClick={() => { const x = cats.includes(c) ? cats.filter(y => y !== c) : [...cats, c]; put({ category: x.join(','), action: null }); }}><i className="dot" style={{ background: catColor(c) }} />{categories[c]}</button>)}</div>
      {cats.length > 0 && <div className="chips">{[...new Set(cats.flatMap(c => actionsByCategory[c] ?? []))].map(a => <button type="button" key={a} aria-pressed={acts.includes(a)} className={'chip' + (acts.includes(a) ? ' on' : '')} onClick={() => put({ action: (acts.includes(a) ? acts.filter(y => y !== a) : [...acts, a]).join(',') })}>{actions[a]}</button>)}</div>}
      <div className="frow">{(wide ? text : text.slice(0, 3)).map(([k, l, ph]) => <label key={k} className="field">{l}<input value={draft[k] ?? ''} placeholder={ph} onChange={e => setDraft({ ...draft, [k]: e.target.value })} /></label>)}
        <label className="field">{tr('Wynik', 'Result')}<select value={sp.get('success') ?? ''} onChange={e => put({ success: e.target.value || null })}><option value="">{tr('każdy', 'any')}</option><option value="true">{tr('udane', 'successful')}</option><option value="false">{tr('nieudane', 'failed')}</option></select></label>
        {wide && <label className="field">{tr('Typ logowania', 'Logon type')}<select value={sp.get('logonType') ?? ''} onChange={e => put({ logonType: e.target.value || null })}><option value="">{tr('każdy', 'any')}</option>{Object.entries(logonTypes).map(([k, v]) => <option key={k} value={k}>{k}: {v}</option>)}</select></label>}
        <div className="chips"><button className="btn primary">{tr('Szukaj', 'Search')}</button><button type="button" className="btn ghost" onClick={() => setWide(!wide)}>{wide ? tr('Mniej filtrów', 'Fewer filters') : tr('Więcej filtrów', 'More filters')}</button></div></div>
      <div className="chips"><label className="check"><input type="checkbox" checked={sp.get('noMachines') === 'true'} onChange={e => put({ noMachines: e.target.checked ? 'true' : null })} />{tr('Pomiń konta komputerów i systemu', 'Skip computer and system accounts')}</label><label className="check"><input type="checkbox" checked={sp.get('privileged') === 'true'} onChange={e => put({ privileged: e.target.checked ? 'true' : null })} />{tr('Tylko grupy uprzywilejowane', 'Privileged groups only')}</label><label className="check"><input type="checkbox" checked={arch} onChange={e => setArch(e.target.checked)} />{tr('Szukaj też w archiwum', 'Search the archive too')}</label>
        {Object.keys(f).filter(k => hidden[k] || (names[k] && f[k])).map(k => <button type="button" key={k} className="chip on" title={tr('Usuń filtr', 'Remove filter')} onClick={() => put({ [k]: null })}>{names[k]}: {String(f[k]).slice(0, 48)} ✕</button>)}{Object.keys(f).length > 0 && <button type="button" className="btn link" onClick={() => put(Object.fromEntries(all.map(k => [k, null])))}>{tr('Wyczyść wszystko', 'Clear all')}</button>}</div>
    </form>
    <div className="card"><div className="chead"><h2>{total === undefined ? tr('Zliczanie…', 'Counting…') : `${tr('Znaleziono', 'Found')}: ${n(total)}`}</h2></div><State {...tl} empty={tl.data && !tl.data.length}>{tl.data && <TimeBars data={tl.data} series={series} height={130} />}</State></div>
    <div className="card flush"><EventTable filter={{ ...f, archive: arch || undefined }} limit={100} none={tr('Nic nie pasuje do filtrów w wybranym zakresie czasu i domen.', 'Nothing matches the filters in the selected time range and domains.')} /></div>
  </>;
}
