import { useEffect, useRef, useState, type ReactNode } from 'react';
import type { Names } from './api';
import { categories, changeCategories, severities } from './labels';
import { fmtDate, fmtTime, lang, locale, tr } from './i18n';
import { L } from './scope';

const nf = new Intl.NumberFormat(locale);
/** Data i godzina w formacie z ustawień (domyślnie DD.MM.YYYY HH:mm:ss). */
export const fmt = (t: string | Date, seconds?: boolean) => { const d = new Date(t); return `${fmtDate(d)} ${fmtTime(d, seconds)}`; };
export const fmtDay = (t: string | Date) => fmtDate(new Date(t));
export const n = (x: number) => nf.format(x);
export function ago(t: string) {
  const s = (Date.now() - new Date(t).getTime()) / 1000; const r = new Intl.RelativeTimeFormat(lang, { numeric: 'auto' });
  return s < 60 ? tr('przed chwilą', 'just now') : s < 3600 ? r.format(-Math.round(s / 60), 'minute') : s < 86400 ? r.format(-Math.round(s / 3600), 'hour') : r.format(-Math.round(s / 86400), 'day');
}
/** Czas lokalny przeglądarki, UTC w podpowiedzi. */
export const Time = ({ t }: { t: string }) => <time className="nowrap num" dateTime={t} title={`${t.replace('T', ' ').slice(0, 23)} UTC`}>{fmt(t)}</time>;

export const catColor = (c: string) => (c === 'logon' ? 'var(--ink3)' : c === 'certificate' ? 'var(--s9)' : `var(--s${changeCategories.indexOf(c) + 1})`);
export const Cat = ({ c }: { c: string }) => <span className="sev"><i className="dot" style={{ background: catColor(c) }} />{categories[c] ?? c}</span>;

const sevShape: Record<string, [string, ReactNode]> = {
  critical: ['var(--critical)', <path d="M8 1l7 14H1z" />], high: ['var(--serious)', <path d="M8 1l7 7-7 7-7-7z" />], medium: ['var(--warning)', <circle cx="8" cy="8" r="6.5" />], low: ['var(--ink3)', <rect x="2" y="6" width="12" height="4" rx="1" />],
};
export const Sev = ({ s, label = true }: { s: string; label?: boolean }) => <span className="sev" title={severities[s]}><svg width="13" height="13" viewBox="0 0 16 16" fill={sevShape[s]?.[0]} aria-hidden>{sevShape[s]?.[1]}</svg>{label && severities[s]}</span>;

/** Nazwa z katalogu prowadząca do strony tożsamości. SID w podpowiedzi. */
export function Ident({ sid, name, domain, names }: { sid: string | null; name: string | null; domain?: string | null; names: Names }) {
  const i = sid ? names[sid] : undefined; const text = i?.name ?? name ?? sid;
  if (!text) return <span className="muted">-</span>;
  const dom = i?.domain ?? domain; const label = <>{text}{i?.deleted && <span className="muted"> ({tr('usunięte', 'deleted')})</span>}</>;
  const title = [i && name && i.name.toLowerCase() !== name.toLowerCase().split('@')[0] ? `${tr('w evencie', 'in event')}: ${name}` : '', dom, sid].filter(Boolean).join('\n');
  return sid?.startsWith('S-1-5-21') ? <L to={`/tozsamosc/${sid}`} title={title} onClick={e => e.stopPropagation()}>{label}</L> : <span title={title}>{label}</span>;
}

export function State({ loading, error, empty, children, none = tr('Brak danych w wybranym zakresie.', 'No data in the selected range.') }: { loading: boolean; error?: string; empty?: boolean; children?: ReactNode; none?: string }) {
  if (error) return <div className="err" role="alert">{error}</div>;
  if (empty === undefined && loading) return <div className="empty">{tr('Wczytywanie…', 'Loading…')}</div>;
  if (empty) return <div className={'empty' + (loading ? ' load' : '')}>{none}</div>;
  return <div className={loading ? 'load' : undefined}>{children}</div>;
}
export const Err = ({ e }: { e?: string }) => (e ? <div className="err" role="alert">{e}</div> : null);

/** Otwarte panele od spodu do wierzchu: Esc zamyka tylko wierzchni. */
const drawers: symbol[] = [];
export function Drawer({ title, onClose, children, footer }: { title: ReactNode; onClose: () => void; children: ReactNode; footer?: ReactNode }) {
  const ref = useRef<HTMLElement>(null); const close = useRef(onClose); close.current = onClose;
  useEffect(() => {
    const prev = document.activeElement as HTMLElement | null; ref.current?.focus(); const me = Symbol(); drawers.push(me);
    const k = (e: KeyboardEvent) => { if (e.key === 'Escape' && drawers.at(-1) === me) close.current(); }; addEventListener('keydown', k);
    return () => { drawers.splice(drawers.indexOf(me), 1); removeEventListener('keydown', k); prev?.focus?.(); };
  }, []);
  return <aside className="drawer" role="dialog" aria-modal="false" tabIndex={-1} ref={ref}><header><div>{title}</div><button className="btn ghost" onClick={onClose} aria-label={tr('Zamknij panel', 'Close panel')} title={tr('Zamknij panel (Esc)', 'Close panel (Esc)')}>✕</button></header><div>{children}</div>{footer && <footer>{footer}</footer>}</aside>;
}

export function Popover({ label, children, right }: { label: ReactNode; children: (close: () => void) => ReactNode; right?: boolean }) {
  const [open, set] = useState(false); const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return; const c = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) set(false); }; const k = (e: KeyboardEvent) => { if (e.key === 'Escape') set(false); };
    addEventListener('mousedown', c); addEventListener('keydown', k); return () => { removeEventListener('mousedown', c); removeEventListener('keydown', k); };
  }, [open]);
  return <div style={{ position: 'relative' }} ref={ref}><button className="btn" aria-expanded={open} onClick={() => set(!open)}>{label}<span aria-hidden>▾</span></button>{open && <div className={'pop' + (right ? ' right' : '')}>{children(() => set(false))}</div>}</div>;
}

export function Copy({ text, get, label, title }: { text?: string; get?: () => Promise<string>; label?: string; title?: string }) {
  const [state, set] = useState<'' | 'ok' | 'err'>('');
  const done = (s: 'ok' | 'err') => { set(s); setTimeout(() => set(''), 1500); };
  // ClipboardItem z obietnicą: przeglądarka uznaje kliknięcie, choć tekst przychodzi z serwera chwilę później
  const copy = () => (get && typeof ClipboardItem !== 'undefined'
    ? navigator.clipboard.write([new ClipboardItem({ 'text/plain': get().then(t => new Blob([t], { type: 'text/plain' })) })])
    : (get ? get() : Promise.resolve(text ?? '')).then(t => navigator.clipboard.writeText(t))).then(() => done('ok'), () => done('err'));
  return <button className="btn link small" title={title} onClick={copy}>{state === 'ok' ? tr('skopiowano', 'copied') : state === 'err' ? tr('nie udało się', 'failed') : label ?? tr('kopiuj', 'copy')}</button>;
}
