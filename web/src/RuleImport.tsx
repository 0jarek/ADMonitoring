import { useEffect, useState } from 'react';
import { api, type ApiError } from './api';
import { tr } from './i18n';
import { describe, Sentence, type CustomRule, type KnownMap } from './rules';
import { Drawer, Err, n, Sev } from './ui';

interface Item { file: string; name: string; state: 'new' | 'same' | 'differs' | 'error'; action: 'add' | 'replace' | 'copy' | 'skip'; rule: CustomRule | null; existing: string | null; error: string | null; warnings: string[] }
const modes: [string, string][] = [['skip', tr('zostaw obecne, pomiń te z pliku', 'keep the current ones, skip those in the file')], ['replace', tr('zastąp regułami z pliku', 'replace with the rules in the file')], ['copy', tr('dodaj jako osobne kopie', 'add as separate copies')]];
const label = (i: Item) => i.state === 'error' ? tr('błąd, pominięta', 'error, skipped') : i.state === 'same' ? tr('bez zmian', 'unchanged') : { add: tr('nowa', 'new'), replace: tr('zastąpi obecną', 'replaces current'), copy: tr('dodana jako kopia', 'added as a copy'), skip: tr('jest już inna wersja, pominięta', 'a different version exists, skipped') }[i.action];

const base64 = (f: File) => new Promise<string>((ok, no) => { const r = new FileReader(); r.onload = () => ok((r.result as string).split(',')[1] ?? ''); r.onerror = no; r.readAsDataURL(f); });

/** Import reguł własnych: najpierw pokazuje, co się stanie, zapis dopiero po potwierdzeniu. */
export function RuleImport({ names, onClose, onSaved }: { names: KnownMap; onClose: () => void; onSaved: (text: string) => void }) {
  const [files, setFiles] = useState<{ name: string; data: string }[]>(); const [mode, setMode] = useState('skip'); const [disabled, setDisabled] = useState(false); const [plan, setPlan] = useState<{ token: string; items: Item[] }>(); const [again, setAgain] = useState(0); const items = plan?.items; const [err, setErr] = useState<string>(); const [busy, setBusy] = useState(false);
  const read = async (l: File[]) => { setErr(undefined); setPlan(undefined); setFiles(undefined); if (!l.length) return; if (l.reduce((m, f) => m + f.size, 0) > 48 * 1024 * 1024) { setErr(tr('Pliki są za duże (najwyżej 48 MB razem).', 'The files are too large (48 MB in total at most).')); return; }
    try { setFiles(await Promise.all(l.map(async f => ({ name: f.name, data: await base64(f) })))); } catch { setErr(tr('Nie udało się odczytać pliku.', 'The file could not be read.')); } };
  const send = (token?: string, signal?: AbortSignal) => api<{ token: string; items: Item[] }>('/admin/rules/import', 'POST', { files, mode, disabled, token }, signal);
  useEffect(() => { if (!files) return; const c = new AbortController(); setPlan(undefined); send(undefined, c.signal).then(setPlan, e => { if (!c.signal.aborted) setErr((e as Error).message); }); return () => c.abort(); }, [files, mode, disabled, again]); // eslint-disable-line react-hooks/exhaustive-deps
  const todo = items?.filter(i => i.action !== 'skip').length ?? 0;
  const save = () => { setBusy(true); setErr(undefined); send(plan!.token).then(({ items: l }) => { const k = l.filter(i => i.action !== 'skip').length; onSaved(tr(`Zaimportowane reguły: ${k}, pominięte: ${l.length - k}. Działają od teraz, dla nowych zdarzeń.`, `Rules imported: ${k}, skipped: ${l.length - k}. They work from now on, for new events.`)); }, e => { setBusy(false); setErr((e as Error).message); if ((e as ApiError).status === 409) setAgain(x => x + 1); }); };
  return <Drawer onClose={onClose} title={<h2>{tr('Import reguł własnych', 'Import custom rules')}</h2>} footer={<><button className="btn primary" disabled={!todo || busy} onClick={save}>{tr('Importuj', 'Import')} ({todo})</button><button className="btn" onClick={onClose}>{tr('Anuluj', 'Cancel')}</button></>}><div style={{ display: 'grid', gap: 16 }}>
    <label className="field">{tr('ZIP z eksportu albo pliki JSON (można zaznaczyć kilka)', 'Exported ZIP or JSON files (you can select several)')}<input type="file" multiple accept=".zip,.json,application/zip,application/json" onChange={e => void read([...(e.target.files ?? [])])} /></label>
    <label className="field">{tr('Gdy reguła już jest (to samo id albo nazwa), ale ma inną treść', 'When a rule already exists (same id or name) but differs')}<select value={mode} onChange={e => { setErr(undefined); setMode(e.target.value); }}>{modes.map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label>
    <label className="chips"><input type="checkbox" checked={disabled} onChange={e => { setErr(undefined); setDisabled(e.target.checked); }} />{tr('Wczytaj jako wyłączone, włączę je po sprawdzeniu', 'Import as disabled, I will enable them after a check')}</label>
    <Err e={err} />
    {items && <section><h3>{tr('Co się stanie', 'What will happen')} ({tr('reguł', 'rules')}: {n(items.length)})</h3><div className="tw"><table><tbody>
      {items.map((i, k) => <tr key={k}><td className="wrap"><b>{i.name}</b>{i.file !== i.name && <span className="muted small"> {i.file}</span>}{i.rule && <div className="small"><Sentence x={describe(i.rule.match, i.rule.threshold, names, i.rule.domains)} /></div>}{i.error && <div className="small" style={{ color: 'var(--bad-ink)' }}>{i.error}</div>}{i.warnings.map(w => <div key={w} className="small muted">⚠ {w}</div>)}{i.rule && !i.rule.enabled && <div className="small muted">{tr('Będzie wyłączona.', 'It will be disabled.')}</div>}</td><td>{i.rule && <Sev s={i.rule.severity} />}</td><td><span className={'tag' + (i.state === 'error' ? ' bad' : i.action === 'skip' ? ' off' : ' ok')}>{label(i)}</span></td></tr>)}
    </tbody></table></div></section>}
  </div></Drawer>;
}
