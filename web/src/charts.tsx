import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import type { Bucket } from './api';
import { L, useScope } from './scope';
import { fmtDayMonth, fmtHour, fmtMonthYear, tr } from './i18n';
import { n } from './ui';

type Unit = 'hour' | 'day' | 'month';
export interface Series { key: string; label: string; color: string }
const floor = (d: Date, u: Unit) => new Date(d.getFullYear(), u === 'month' ? d.getMonth() : d.getMonth(), u === 'month' ? 1 : d.getDate(), u === 'hour' ? d.getHours() : 0);
const next = (d: Date, u: Unit) => { const x = new Date(d); if (u === 'hour') x.setHours(x.getHours() + 1); else if (u === 'day') x.setDate(x.getDate() + 1); else x.setMonth(x.getMonth() + 1); return x; };
export const hours = (from: Date, to: Date | null) => ((to ?? new Date()).getTime() - from.getTime()) / 3600e3;
/** Do miesiąca pytamy o godziny i składamy dni w czasie lokalnym; dalej wystarczą dni. */
export const daily = (from: Date, to: Date | null) => hours(from, to) > 24 * 31;

function nice(max: number) { if (max <= 4) return { top: 4, step: 1 }; const p = 10 ** Math.floor(Math.log10(max / 4)); const s = [1, 2, 2.5, 5, 10].map(k => k * p).find(k => k * 4 >= max && Number.isInteger(k))!; return { top: s * 4, step: s }; }
function useWidth() { const ref = useRef<HTMLDivElement>(null); const [w, set] = useState(600); useEffect(() => { const o = new ResizeObserver(e => set(Math.max(240, e[0].contentRect.width))); if (ref.current) o.observe(ref.current); return () => o.disconnect(); }, []); return [ref, w] as const; }

/** Słupki skumulowane w czasie. Kliknięcie słupka zawęża zakres do jego okresu. */
export function TimeBars({ data, series, height = 190 }: { data: Bucket[]; series: Series[]; height?: number }) {
  const { from, to, set } = useScope(); const [ref, w] = useWidth(); const [hot, setHot] = useState<number | null>(null); const [table, setTable] = useState(false);
  const h = hours(from, to); const unit: Unit = h <= 72 ? 'hour' : h <= 24 * 130 ? 'day' : 'month';
  const cols = useMemo(() => {
    const end = to ?? new Date(); const r: { t: Date; v: Record<string, number>; sum: number }[] = []; const idx = new Map<number, number>();
    for (let d = floor(from, unit); d < end && r.length < 400; d = next(d, unit)) { idx.set(d.getTime(), r.length); r.push({ t: d, v: {}, sum: 0 }); }
    for (const b of data) { const i = idx.get(floor(new Date(b.time), unit).getTime()); if (i !== undefined) { r[i].v[b.key] = (r[i].v[b.key] ?? 0) + b.count; r[i].sum += b.count; } }
    return r;
  }, [data, from, to, unit]);
  const used = series.filter(s => cols.some(c => c.v[s.key])); const { top, step } = nice(Math.max(...cols.map(c => c.sum), 0));
  const left = Math.max(30, n(top).length * 7 + 8), bottom = 20, iw = w - left, ih = height - bottom - 6; const slot = iw / Math.max(1, cols.length); const bw = Math.max(1, Math.min(24, slot - 2)); const y = (v: number) => 6 + ih - (v / top) * ih;
  const label = (d: Date) => (unit === 'hour' ? `${fmtDayMonth(d)} ${fmtHour(d.getHours())}` : unit === 'day' ? fmtDayMonth(d) : fmtMonthYear(d));
  const every = Math.max(1, Math.ceil((unit === 'hour' ? 84 : 52) / slot));
  return <div className="chart" ref={ref}>
    <div className="chead" style={{ marginBottom: 8 }}>{used.length > 1 ? <div className="legend">{used.map(s => <span key={s.key}><i className="dot" style={{ background: s.color }} />{s.label}</span>)}</div> : <span />}<button className="btn link small" onClick={() => setTable(!table)}>{table ? tr('wykres', 'chart') : tr('tabela', 'table')}</button></div>
    {table ? <div className="tw" style={{ maxHeight: height + 60, overflow: 'auto' }}><table><thead><tr><th>{tr('Okres', 'Period')}</th>{used.map(s => <th key={s.key} className="num">{s.label}</th>)}<th className="num">{tr('Razem', 'Total')}</th></tr></thead><tbody>{cols.filter(c => c.sum).map(c => <tr key={+c.t}><td>{label(c.t)}</td>{used.map(s => <td key={s.key} className="num">{n(c.v[s.key] ?? 0)}</td>)}<td className="num">{n(c.sum)}</td></tr>)}</tbody></table></div>
      : <svg height={height} role="img" aria-label={tr('Liczba eventów w czasie', 'Events over time')} onMouseLeave={() => setHot(null)}>
        {Array.from({ length: Math.round(top / step) + 1 }, (_, i) => i * step).map(v => <g key={v}><line x1={left} x2={w} y1={y(v)} y2={y(v)} stroke="var(--grid)" /><text x={left - 6} y={y(v) + 4} textAnchor="end">{n(v)}</text></g>)}
        {cols.map((c, i) => {
          let acc = 0; const x = left + i * slot + (slot - bw) / 2; const parts = used.filter(s => c.v[s.key]);
          return <g key={+c.t}>
            {parts.map((s, k) => { const y1 = y(acc + c.v[s.key]), y0 = y(acc); acc += c.v[s.key]; const last = k === parts.length - 1; const hh = Math.max(1, y0 - y1 - (last ? 0 : Math.min(2, (y0 - y1) / 3))); const r = last ? Math.min(4, bw / 2, hh) : 0; const yy = y0 - hh;
              return <path key={s.key} d={`M${x},${y0}V${yy + r}Q${x},${yy} ${x + r},${yy}H${x + bw - r}Q${x + bw},${yy} ${x + bw},${yy + r}V${y0}Z`} fill={s.color} opacity={hot === null || hot === i ? 1 : .45} />; })}
            <rect x={left + i * slot} y={0} width={slot} height={height - bottom} fill="transparent" style={{ cursor: c.sum && unit !== 'hour' ? 'zoom-in' : undefined }} onMouseEnter={() => setHot(i)} onClick={() => { if (c.sum && unit !== 'hour') set({ from: c.t, to: next(c.t, unit) }); }} />
            {i % every === 0 && left + i * slot + 30 < w && <text x={left + i * slot + slot / 2} y={height - 4} textAnchor="middle">{label(c.t)}</text>}
          </g>;
        })}
      </svg>}
    {!table && hot !== null && cols[hot] && <div className="tip" style={{ top: 34, ...(hot > cols.length / 2 ? { right: w - (left + hot * slot) + 8 } : { left: left + (hot + 1) * slot + 8 }) }}><b>{label(cols[hot].t)}</b>{used.filter(s => cols[hot].v[s.key]).reverse().map(s => <div key={s.key}><span><i className="dot" style={{ background: s.color }} />{s.label}</span><b>{n(cols[hot].v[s.key])}</b></div>)}{(used.length > 1 || !cols[hot].sum) && <div><span>{tr('Razem', 'Total')}</span><b>{n(cols[hot].sum)}</b></div>}</div>}
  </div>;
}

export function Bars({ rows, color = 'var(--s1)' }: { rows: { key: string; label: ReactNode; title?: string; count: number; to?: string }[]; color?: string }) {
  const max = Math.max(...rows.map(r => r.count), 1);
  return <div className="bars">{rows.map(r => { const c = <><span title={r.title}>{r.label}</span><span className="num">{n(r.count)}</span><span className="t"><i style={{ width: `${(r.count / max) * 100}%`, background: color }} /></span></>; return r.to ? <L key={r.key} className="b" to={r.to}>{c}</L> : <div key={r.key} className="b">{c}</div>; })}</div>;
}

const days = tr('pon.|wt.|śr.|czw.|pt.|sob.|niedz.', 'Mon|Tue|Wed|Thu|Fri|Sat|Sun').split('|');
/** Dzień tygodnia × godzina, w czasie lokalnym. Pokazuje pracę poza godzinami. */
export function Heat({ data }: { data: Bucket[] }) {
  const g = useMemo(() => { const m = Array.from({ length: 7 }, () => new Array<number>(24).fill(0)); for (const b of data) { const d = new Date(b.time); m[(d.getDay() + 6) % 7][d.getHours()] += b.count; } return m; }, [data]);
  const max = Math.max(...g.flat(), 1);
  return <div><div className="heat" role="img" aria-label={tr('Liczba eventów według dnia tygodnia i godziny', 'Events by weekday and hour')}>{g.map((r, i) => [<span key={'d' + i} className="d">{days[i]}</span>, ...r.map((v, h) => <span key={h} className="c" title={`${days[i]} ${fmtHour(h)}–${fmtHour((h + 1) % 24)}: ${n(v)}`} style={v ? { background: `rgb(var(--heat) / ${.14 + .86 * Math.sqrt(v / max)})` } : undefined} />)])}<span />{Array.from({ length: 24 }, (_, h) => <span key={h} className="h">{h % 3 === 0 ? h : ''}</span>)}</div>
    <div className="legend" style={{ marginTop: 8 }}><span>{tr('mniej', 'fewer')}</span>{[.14, .4, .7, 1].map(a => <i key={a} className="dot" style={{ background: `rgb(var(--heat) / ${a})` }} />)}<span>{tr('więcej', 'more')} ({tr('maks.', 'max')} {n(max)} {tr('na godzinę', 'per hour')})</span></div></div>;
}
