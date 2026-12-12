/** Ustawienia wyglądu w przeglądarce: język, format daty i godziny. Zmiana przeładowuje stronę, więc wszystkie teksty mogą być stałymi modułów. */
export type Lang = 'pl' | 'en';

const read = (k: string) => { try { return localStorage.getItem(k) ?? undefined; } catch { return undefined; } };
export function setPref(k: 'lang' | 'dateFormat' | 'timeFormat', v: string) { try { localStorage.setItem(k, v); } catch { /* bez pamięci przeglądarki */ } location.reload(); }

export const lang: Lang = read('lang') === 'en' ? 'en' : 'pl';
/** Tekst w języku panelu. */
export const tr = (pl: string, en: string) => (lang === 'en' ? en : pl);
export const locale = lang === 'en' ? 'en-GB' : 'pl-PL';
document.documentElement.lang = lang;

/** Kolejność części daty i separator. Pierwszy jest domyślny. */
export const dateFormats = ['DD.MM.YYYY', 'YYYY-MM-DD', 'DD/MM/YYYY', 'MM/DD/YYYY', 'DD-MM-YYYY', 'YYYY.MM.DD'] as const;
export const timeFormats = ['HH:mm:ss', 'HH:mm', 'hh:mm:ss A', 'hh:mm A'] as const;
const pick = <T extends readonly string[]>(all: T, v: string | undefined): T[number] => (all.includes(v ?? '') ? v! : all[0]);
export const dateFormat = pick(dateFormats, read('dateFormat'));
export const timeFormat = pick(timeFormats, read('timeFormat'));

const p2 = (x: number) => String(x).padStart(2, '0');
const order = dateFormat.split(/[^A-Z]+/); const sep = dateFormat.match(/[^A-Z]/)![0];
const part = (d: Date, k: string) => (k === 'DD' ? p2(d.getDate()) : k === 'MM' ? p2(d.getMonth() + 1) : String(d.getFullYear()));
const h12 = timeFormat.includes('A'), secs = timeFormat.includes('ss');

export const fmtDate = (d: Date) => order.map(k => part(d, k)).join(sep);
/** Dzień i miesiąc bez roku, w kolejności z formatu. */
export const fmtDayMonth = (d: Date) => order.filter(k => k !== 'YYYY').map(k => part(d, k)).join(sep);
/** Miesiąc i rok, w kolejności z formatu. */
export const fmtMonthYear = (d: Date) => order.filter(k => k !== 'DD').map(k => part(d, k)).join(sep);
export function fmtTime(d: Date, seconds = secs) {
  const h = d.getHours(); const hh = h12 ? p2(h % 12 || 12) : p2(h);
  return `${hh}:${p2(d.getMinutes())}${seconds ? ':' + p2(d.getSeconds()) : ''}${h12 ? (h < 12 ? ' AM' : ' PM') : ''}`;
}
/** Pełna godzina do osi wykresu: 14:00 albo 2 PM. */
export const fmtHour = (h: number) => (h12 ? `${h % 12 || 12} ${h < 12 ? 'AM' : 'PM'}` : `${p2(h)}:00`);
