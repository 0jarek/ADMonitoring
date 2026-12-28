import { StrictMode, useCallback, useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter, Route, Routes, useLocation } from 'react-router-dom';
import { api, ApiError, qs, setSignedOut, useApi, type AlertCount, type DirRow, type Domain, type Me } from './api';
import { dateFormat, dateFormats, lang, setPref, timeFormat, timeFormats, tr } from './i18n';
import { types } from './labels';
import { MeContext, useMe } from './me';
import { L, NL, ranges, ScopeProvider, useGo, useScope } from './scope';
import { Drawer, fmt, Popover } from './ui';
import { Overview } from './pages/Overview';
import { Events } from './pages/Events';
import { Alerts } from './pages/Alerts';
import { Identities, IdentityPage } from './pages/Identities';
import { Gpos, GpoPage } from './pages/Gpos';
import { Certificates } from './pages/Certificates';
import { Files } from './pages/Files';
import { Logons } from './pages/Logons';
import { Reports } from './pages/Reports';
import { Collection } from './pages/Collection';
import { Admin } from './pages/Admin';
import './styles.css';

function Login({ onDone }: { onDone: () => void }) {
  const [u, setU] = useState(''); const [p, setP] = useState(''); const [err, setErr] = useState(''); const [busy, setBusy] = useState(false);
  const run = async (f: () => Promise<unknown>) => { setBusy(true); setErr(''); try { await f(); try { localStorage.setItem('sso', '1'); } catch { /* */ } onDone(); } catch (e) { setErr(e instanceof ApiError && e.status === 401 && !(e.message.includes('hasło') || e.message.includes('password')) ? tr('Logowanie Windows nie powiodło się. Użyj formularza.', 'Windows sign-in failed. Use the form.') : (e as Error).message); } finally { setBusy(false); } };
  return <div className="login"><form onSubmit={e => { e.preventDefault(); void run(async () => { await api('/auth/login', 'POST', { user: u, password: p }); try { localStorage.setItem('sso', '0'); } catch { /* */ } }); }}>
    <div className="brand" style={{ padding: 0 }}><img src="/icon.svg" alt="" />ADMonitoring</div>
    {err && <div className="err" role="alert">{err}</div>}
    <button type="button" className="btn primary" disabled={busy} onClick={() => void run(() => api('/auth/sso'))}>{tr('Zaloguj kontem Windows', 'Sign in with Windows account')}</button>
    <div className="or">{tr('albo', 'or')}</div>
    <label className="field">{tr('Użytkownik', 'User')}<input autoComplete="username" value={u} onChange={e => setU(e.target.value)} placeholder={tr('nazwa lub nazwa@domena', 'name or name@domain')} /></label>
    <label className="field">{tr('Hasło', 'Password')}<input type="password" autoComplete="current-password" value={p} onChange={e => setP(e.target.value)} /></label>
    <button className="btn" disabled={busy || !u || !p}>{tr('Zaloguj hasłem', 'Sign in with password')}</button>
    <button type="button" className="btn link small" style={{ justifySelf: 'center' }} onClick={() => setPref('lang', lang === 'pl' ? 'en' : 'pl')}>{lang === 'pl' ? 'English' : 'Polski'}</button>
  </form></div>;
}

function Find() {
  const { files } = useMe();
  const [q, setQ] = useState(''); const [d, setD] = useState(''); const [open, setOpen] = useState(false); const [on, setOn] = useState(0); const go = useGo(); const ref = useRef<HTMLDivElement>(null);
  useEffect(() => { const t = setTimeout(() => setD(q.trim()), 200); return () => clearTimeout(t); }, [q]);
  const { data } = useApi<DirRow[]>(d.length > 1 ? '/find' + qs({ q: d }) : null);
  const sid = /^S-1-[\d-]+$/i.test(d), ip = /^[\d.]{7,15}$|:/.test(d);
  const items = [...(data ?? []).map(r => ({ to: r.type === 'gpo' ? `/gpo/${r.domain}/${/\{.*?\}/.exec(r.dn)?.[0].toUpperCase()}` : r.type === 'cert_template' ? `/certyfikaty?szablon=${encodeURIComponent(r.guid)}` : r.type === 'cert_ca' || r.type === 'pki' ? '/certyfikaty' : `/tozsamosc/${r.sid ?? r.guid}`, a: r.samName ?? r.name, b: `${types[r.type] ?? r.type}, ${r.domain}${r.deletedAt ? tr(', usunięte', ', deleted') : ''}` })),
    ...(sid ? [{ to: `/tozsamosc/${d.toUpperCase()}`, a: d, b: tr('Historia tego SID', 'History of this SID') }] : []), ...(ip ? [{ to: '/zdarzenia' + qs({ ip: d }), a: d, b: tr('Zdarzenia z tego adresu', 'Events from this address') }] : []), ...(d.length > 1 && files ? [{ to: '/pliki' + qs({ path: d }), a: d, b: tr('Szukaj w ścieżkach plików', 'Search in file paths') }] : []), ...(d.length > 1 ? [{ to: '/zdarzenia' + qs({ text: d }), a: d, b: tr('Szukaj w zdarzeniach', 'Search in events') }] : [])];
  useEffect(() => { const c = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); }; addEventListener('mousedown', c); return () => removeEventListener('mousedown', c); }, []);
  const pick = (i: number) => { if (items[i]) { go(items[i].to); setOpen(false); setQ(''); } };
  return <div className="find" ref={ref}><input type="search" aria-label={tr('Szukaj', 'Search')} placeholder={tr('Użytkownik, SID, grupa, komputer, IP…', 'User, SID, group, computer, IP…')} value={q} onFocus={() => setOpen(true)} onChange={e => { setQ(e.target.value); setOpen(true); setOn(0); }}
    onKeyDown={e => { if (e.key === 'ArrowDown') { setOn(Math.min(on + 1, items.length - 1)); e.preventDefault(); } else if (e.key === 'ArrowUp') { setOn(Math.max(on - 1, 0)); e.preventDefault(); } else if (e.key === 'Enter') pick(on); else if (e.key === 'Escape') setOpen(false); }} />
    {open && d.length > 1 && <div className="pop">{items.map((x, i) => <button key={x.to} className={'item' + (i === on ? ' on' : '')} onMouseEnter={() => setOn(i)} onClick={() => pick(i)}><b>{x.a}</b><span className="muted small">{x.b}</span></button>)}</div>}</div>;
}

const local = (d: Date) => new Date(d.getTime() - d.getTimezoneOffset() * 60e3).toISOString().slice(0, 16);
function ScopeBar({ domains }: { domains: string[] }) {
  const s = useScope(); const [a, setA] = useState(''); const [b, setB] = useState('');
  const label = s.t === 'c' && s.to ? `${fmt(s.from, false)} – ${fmt(s.to, false)}` : ranges.find(r => r[0] === s.t)?.[1] ?? ranges[2][1];
  return <div className="scope">
    <Popover right label={s.domains.length === 0 ? tr('Wszystkie domeny', 'All domains') : s.domains.length === 1 ? s.domains[0] : `${tr('Domeny', 'Domains')}: ${s.domains.length}`}>{() => <div style={{ padding: '4px 10px', display: 'grid' }}>
      <label className="check"><input type="checkbox" checked={s.domains.length === 0} onChange={() => s.set({ domains: [] })} />{tr('Wszystkie', 'All')}</label>
      {domains.map(d => <label key={d} className="check nowrap"><input type="checkbox" checked={s.domains.includes(d)} onChange={() => s.set({ domains: s.domains.includes(d) ? s.domains.filter(x => x !== d) : [...s.domains, d] })} />{d}</label>)}</div>}</Popover>
    <Popover right label={label}>{close => <><div>{ranges.map(r => <button key={r[0]} className={'item' + (s.t === r[0] ? ' on' : '')} onClick={() => { s.set({ t: r[0] }); close(); }}>{r[1]}</button>)}</div>
      <form style={{ padding: 10, display: 'grid', gap: 8, borderTop: '1px solid var(--line)' }} onSubmit={e => { e.preventDefault(); if (a && b && a < b) { s.set({ from: new Date(a), to: new Date(b) }); close(); } }}>
        <label className="field">{tr('Od', 'From')}<input type="datetime-local" value={a || local(s.from)} onChange={e => { setA(e.target.value); if (!b) setB(local(s.to ?? new Date())); }} /></label><label className="field">{tr('Do', 'To')}<input type="datetime-local" value={b || local(s.to ?? new Date())} onChange={e => { setB(e.target.value); if (!a) setA(local(s.from)); }} /></label><button className="btn primary" disabled={!a || !b || a >= b}>{tr('Ustaw zakres', 'Apply range')}</button></form></>}</Popover>
    <button className="btn" onClick={s.refresh}>{tr('Odśwież', 'Refresh')}</button>
  </div>;
}

const themeNames = () => ({ auto: tr('systemowy', 'system'), dark: tr('ciemny', 'dark'), light: tr('jasny', 'light') }) as Record<string, string>;
/** Język, format daty i godziny, motyw. Zapisane w tej przeglądarce. */
function Settings({ onClose }: { onClose: () => void }) {
  const [theme, setTheme] = useState(() => document.documentElement.dataset.theme ?? 'auto'); const sample = new Date(2026, 11, 31, 14, 5, 9);
  const applyTheme = (t: string) => { if (t === 'auto') delete document.documentElement.dataset.theme; else document.documentElement.dataset.theme = t; try { if (t === 'auto') localStorage.removeItem('theme'); else localStorage.setItem('theme', t); } catch { /* */ } setTheme(t); };
  const example = (f: string, p: Record<string, string>) => f.replace(/YYYY|MM|DD|HH|hh|mm|ss|A/g, k => p[k]);
  return <Drawer onClose={onClose} title={<h2>{tr('Ustawienia', 'Settings')}</h2>}><div style={{ display: 'grid', gap: 16, maxWidth: 420 }}>
    <label className="field">{tr('Język', 'Language')}<select value={lang} onChange={e => setPref('lang', e.target.value)}><option value="pl">Polski</option><option value="en">English</option></select></label>
    <label className="field">{tr('Format daty', 'Date format')}<select value={dateFormat} onChange={e => setPref('dateFormat', e.target.value)}>{dateFormats.map(f => <option key={f} value={f}>{f}  ({example(f, { YYYY: '2026', MM: '12', DD: '31' })})</option>)}</select></label>
    <label className="field">{tr('Format godziny', 'Time format')}<select value={timeFormat} onChange={e => setPref('timeFormat', e.target.value)}>{timeFormats.map(f => <option key={f} value={f}>{f.includes('A') ? tr('12-godzinny', '12-hour') : tr('24-godzinny', '24-hour')}{f.includes('ss') ? '' : tr(', bez sekund', ', no seconds')}  ({example(f, { HH: '14', hh: '02', mm: '05', ss: '09', A: 'PM' })})</option>)}</select></label>
    <label className="field">{tr('Motyw', 'Theme')}<select value={theme} onChange={e => applyTheme(e.target.value)}>{Object.entries(themeNames()).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label>
    <p className="muted small">{tr('Przykład', 'Example')}: {fmt(sample)}. {tr('Ustawienia dotyczą tej przeglądarki. Czas jest lokalny, w podpowiedzi przy dacie widać UTC.', 'Settings apply to this browser. Times are local; hovering a date shows UTC.')}</p>
  </div></Drawer>;
}

function Shell({ me, onOut }: { me: Me; onOut: () => void }) {
  const [settings, setSettings] = useState(false); const { data: counts } = useApi<AlertCount[]>('/alerts/counts?status=open', 60); const fresh = counts?.reduce((m, c) => m + c.count, 0) ?? 0; const { data: domains } = useApi<Domain[]>('/domains'); const loc = useLocation();
  useEffect(() => { scrollTo(0, 0); }, [loc.pathname]);
  return <MeContext.Provider value={me}><div className="app">
    <div className="side"><L className="brand" to="/"><img src="/icon.svg" alt="" />ADMonitoring</L>
      <nav><NL to="/" end>{tr('Przegląd', 'Overview')}</NL><NL to="/alerty">{tr('Alerty', 'Alerts')}{fresh > 0 && <span className="count">{fresh}</span>}</NL><NL to="/zdarzenia">{tr('Zdarzenia', 'Events')}</NL><NL to="/logowania">{tr('Logowania', 'Logons')}</NL><div className="sep" />
        <NL to="/tozsamosci">{tr('Konta i grupy', 'Accounts and groups')}</NL><NL to="/gpo">{tr('Zasady grupy', 'Group Policy')}</NL><NL to="/certyfikaty">{tr('Certyfikaty', 'Certificates')}</NL><NL to="/pliki">{tr('Pliki', 'Files')}</NL><NL to="/raporty">{tr('Raporty', 'Reports')}</NL><div className="sep" /><NL to="/zbieranie">{tr('Zbieranie danych', 'Data collection')}</NL>{me.isAdmin && <NL to="/administracja">{tr('Administracja', 'Administration')}</NL>}</nav>
      <div className="who"><b title={me.sid}>{me.displayName}</b><button className="btn link small" style={{ justifySelf: 'start' }} onClick={() => setSettings(true)}>{tr('Ustawienia', 'Settings')}</button><button className="btn link small" style={{ justifySelf: 'start' }} onClick={() => void api('/auth/logout', 'POST').finally(() => { try { localStorage.setItem('sso', '0'); } catch { /* */ } onOut(); })}>{tr('Wyloguj', 'Sign out')}</button><span className="muted small">{tr('wersja alfa', 'alpha version')} {me.version}</span></div></div>
    <div><div className="top"><Find /><ScopeBar domains={domains?.map(d => d.domain) ?? []} /></div>
      <main>{Object.keys(me.levels).length === 0 ? <div className="note">{tr('Konto ma wejście do panelu, ale żadna z jego grup nie ma przydzielonej roli. Zgłoś się do administratora ADMonitoring.', 'This account can open the panel, but none of its groups has a role assigned. Contact the ADMonitoring administrator.')}</div> : <Routes>
        <Route path="/" element={<Overview />} /><Route path="/zdarzenia" element={<Events />} /><Route path="/alerty" element={<Alerts />} /><Route path="/logowania" element={<Logons />} />
        <Route path="/tozsamosci" element={<Identities />} /><Route path="/tozsamosc/:id" element={<IdentityPage />} /><Route path="/gpo" element={<Gpos />} /><Route path="/gpo/:domain/:id" element={<GpoPage />} />
        <Route path="/certyfikaty" element={<Certificates />} /><Route path="/pliki" element={<Files />} /><Route path="/raporty" element={<Reports />} /><Route path="/zbieranie" element={<Collection />} /><Route path="/administracja/:tab?" element={<Admin />} /><Route path="*" element={<div className="empty">{tr('Nie ma takiej strony.', 'No such page.')}</div>} />
      </Routes>}</main></div>
    {settings && <Settings onClose={() => setSettings(false)} />}
  </div></MeContext.Provider>;
}

function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  const load = useCallback(() => { api<Me>('/me').then(setMe, async () => {
    // po pierwszym udanym logowaniu Windows kolejne wejścia logują się same
    try { if (localStorage.getItem('sso') === '1') { await api('/auth/sso'); setMe(await api<Me>('/me')); return; } } catch { /* formularz */ }
    setMe(null);
  }); }, []);
  useEffect(() => { setSignedOut(() => setMe(null)); load(); }, [load]);
  if (me === undefined) return null;
  return me ? <ScopeProvider><Shell me={me} onOut={() => setMe(null)} /></ScopeProvider> : <Login onDone={load} />;
}

createRoot(document.getElementById('root')!).render(<StrictMode><BrowserRouter><App /></BrowserRouter></StrictMode>);
