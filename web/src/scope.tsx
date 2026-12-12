import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react';
import { Link, NavLink, useNavigate, useSearchParams, type LinkProps, type NavLinkProps } from 'react-router-dom';
import { tr } from './i18n';

/** Wspólny zakres czasu i domen. Jest w adresie, więc link pokazuje innym to samo. */
export interface Scope { t: string; from: Date; to: Date | null; domains: string[]; params: { from: string; to?: string; domain: string[] } }
interface Ctx extends Scope { set: (p: { t?: string; from?: Date; to?: Date; domains?: string[] }) => void; refresh: () => void; keep: (to: string) => string }
const C = createContext<Ctx>(null!);
export const useScope = () => useContext(C);
export const ranges: [string, string, number][] = [['1h', tr('Ostatnia godzina', 'Last hour'), 1], ['24h', tr('Ostatnie 24 godziny', 'Last 24 hours'), 24], ['7d', tr('Ostatnie 7 dni', 'Last 7 days'), 168], ['30d', tr('Ostatnie 30 dni', 'Last 30 days'), 720], ['90d', tr('Ostatnie 90 dni', 'Last 90 days'), 2160], ['365d', tr('Ostatni rok', 'Last year'), 8760]];
const KEYS = ['t', 'f', 'u', 'd'];
const saved = (k: string) => { try { return sessionStorage.getItem('scope.' + k) ?? undefined; } catch { return undefined; } };

export function ScopeProvider({ children }: { children: ReactNode }) {
  const [sp, setSp] = useSearchParams(); const [now, setNow] = useState(() => new Date());
  const get = (k: string) => sp.get(k) ?? (KEYS.some(x => sp.has(x)) ? undefined : saved(k));
  const t = get('t') ?? '7d', f = get('f'), u = get('u'), d = get('d') ?? '';
  const scope = useMemo<Scope>(() => {
    const custom = t === 'c' && f && u; const domains = d ? d.split(',') : [];
    const from = custom ? new Date(f) : new Date(now.getTime() - (ranges.find(r => r[0] === t)?.[2] ?? 168) * 3600e3); const to = custom ? new Date(u) : null;
    try { for (const [k, v] of [['t', t], ['f', f], ['u', u], ['d', d]] as const) if (v) sessionStorage.setItem('scope.' + k, v); else sessionStorage.removeItem('scope.' + k); } catch { /* bez pamięci sesji */ }
    return { t, from, to, domains, params: { from: from.toISOString(), to: to?.toISOString(), domain: domains } };
  }, [t, f, u, d, now]);
  const keep = useCallback((to: string) => {
    const [path, q = ''] = to.split('?'); const p = new URLSearchParams(q);
    if (!p.has('t')) { p.set('t', t); if (t === 'c' && f && u) { p.set('f', f); p.set('u', u); } }
    if (!p.has('d') && d) p.set('d', d);
    return `${path}?${p}`;
  }, [t, f, u, d]);
  const set = useCallback((p: { t?: string; from?: Date; to?: Date; domains?: string[] }) => {
    const n = new URLSearchParams(sp); n.set('t', p.from && p.to ? 'c' : p.t ?? t);
    if (p.from && p.to) { n.set('f', p.from.toISOString()); n.set('u', p.to.toISOString()); } else if (p.t) { n.delete('f'); n.delete('u'); } else if (t === 'c' && f && u) { n.set('f', f); n.set('u', u); }
    const dd = p.domains ? p.domains.join(',') : d; if (dd) n.set('d', dd); else n.delete('d');
    setNow(new Date()); setSp(n);
  }, [sp, setSp, t, f, u, d]);
  return <C.Provider value={{ ...scope, set, refresh: () => setNow(new Date()), keep }}>{children}</C.Provider>;
}

export const L = ({ to, ...p }: LinkProps & { to: string }) => <Link to={useScope().keep(to)} {...p} />;
export const NL = ({ to, ...p }: NavLinkProps & { to: string }) => <NavLink to={useScope().keep(to)} {...p} />;
export function useGo() { const n = useNavigate(); const { keep } = useScope(); return (to: string) => n(keep(to)); }
