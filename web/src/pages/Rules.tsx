import { useState } from 'react';
import { api, useApi } from '../api';
import { tr } from '../i18n';
import { AddAlert, copyOf, RuleEditor, type Start } from '../RuleEditor';
import { RuleImport } from '../RuleImport';
import { describe, Lines, Sentence, type Builtin, type Config, type CustomRule, type RulesData } from '../rules';
import { Drawer, Err, Sev, State, Time } from '../ui';

export function Rules() {
  const r = useApi<RulesData>('/admin/rules'); const [err, setErr] = useState<string>(); const [saved, setSaved] = useState(''); const [show, setShow] = useState<Builtin | null>(null); const [edit, setEdit] = useState<Start | null>(null); const [add, setAdd] = useState(false); const [imp, setImp] = useState(false);
  const save = (x: Builtin, c: Partial<Config>) => { setErr(undefined); api(`/admin/rules/${x.rule.id}`, 'PUT', { ...x.config, ...c }).then(r.reload, e => { setErr(e.message); r.reload(); }); };
  const toggle = (c: CustomRule) => { setErr(undefined); api('/admin/rules/custom', 'POST', { ...c, enabled: !c.enabled }).then(r.reload, e => setErr(e.message)); };
  const done = (text: string) => () => { setEdit(null); setAdd(false); setSaved(text); r.reload(); }; const names = r.data?.names ?? {};
  return <><Err e={err} />{saved && <p className="note" role="status" style={{ marginBottom: 16 }}>{saved}</p>}<State {...r} empty={r.data ? false : undefined}>{r.data && <>
    <div className="card flush" style={{ marginBottom: 16 }}><div className="chead"><h2>{tr('Reguły własne', 'Custom rules')}</h2><div className="chips">{r.data.custom.length > 0 && <a className="btn" href="/api/admin/rules/export" download>{tr('Eksportuj wszystkie (ZIP)', 'Export all (ZIP)')}</a>}<button className="btn" onClick={() => { setSaved(''); setImp(true); }}>{tr('Importuj', 'Import')}</button><button className="btn primary" onClick={() => { setSaved(''); setAdd(true); }}>+ {tr('Dodaj alert', 'Add alert')}</button></div></div>
      {r.data.custom.length ? <div className="tw"><table><thead><tr><th>{tr('Włączona', 'Enabled')}</th><th>{tr('Reguła', 'Rule')}</th><th>{tr('Ważność', 'Severity')}</th><th /></tr></thead><tbody>
        {r.data.custom.map(c => <tr key={c.id}><td><input type="checkbox" aria-label={c.name} checked={c.enabled} onChange={() => toggle(c)} /></td><td className="wrap"><b>{c.name}</b>{c.description && <div className="muted small">{c.description}</div>}<div className="small"><Sentence x={describe(c.match, c.threshold, names, c.domains)} /></div>
          <div className="muted small">{c.basedOn && <>{tr('Kopia reguły: ', 'Copy of: ')}{r.data!.builtin.find(b => b.rule.id === c.basedOn)?.rule.title ?? c.basedOn}. </>}{c.updatedBy && <>{tr('Zmienił: ', 'Changed by: ')}{c.updatedBy}, {c.updatedAt && <Time t={c.updatedAt} />}</>}</div></td>
          <td><Sev s={c.severity} /></td><td className="nowrap"><button className="btn" onClick={() => { setSaved(''); setEdit({ rule: c }); }}>{tr('Edytuj', 'Edit')}</button> <a className="btn" href={`/api/admin/rules/export?id=${c.id}`} download aria-label={`${tr('Eksportuj', 'Export')}: ${c.name}`}>{tr('Eksportuj', 'Export')}</a></td></tr>)}</tbody></table></div>
        : <p className="muted" style={{ padding: '12px 16px' }}>{tr('Nie masz jeszcze własnych alertów. Reguły wbudowane poniżej działają bez nich; własne przydają się, gdy chcesz pilnować konkretnej grupy, konta albo OU.', 'You have no alerts of your own yet. The built-in rules below work without them; your own are useful to watch a specific group, account or OU.')}</p>}
    </div>
    <div className="card flush"><div className="chead"><h2>{tr('Reguły wbudowane', 'Built-in rules')}</h2></div><div className="tw"><table><thead><tr><th>{tr('Włączona', 'Enabled')}</th><th>{tr('Reguła', 'Rule')}</th><th>{tr('Ważność', 'Severity')}</th><th>{tr('Próg', 'Threshold')}</th><th>{tr('Okno (min)', 'Window (min)')}</th><th /></tr></thead><tbody>
      {r.data.builtin.map(x => <tr key={x.rule.id}><td><input type="checkbox" aria-label={x.rule.title} checked={x.config.enabled} onChange={e => save(x, { enabled: e.target.checked })} /></td><td><b>{x.rule.title}</b><div className="muted small">{x.rule.description}</div></td><td><Sev s={x.rule.severity} /></td>
        {(['threshold', 'minutes'] as const).map(k => <td key={k}>{(k === 'threshold' ? x.rule.defaultThreshold : x.rule.defaultMinutes) > 0 && <label className="field small" style={{ width: 120 }}><input type="number" min={1} defaultValue={x.config[k]} key={x.config[k]} onBlur={e => { const v = +e.target.value; if (v !== x.config[k]) save(x, { [k]: v }); }} />{k === 'threshold' && x.rule.thresholdLabel}</label>}</td>)}
        <td><button className="btn" onClick={() => setShow(x)}>{tr('Szczegóły', 'Details')}</button></td></tr>)}</tbody></table></div></div>
    {show && <Drawer onClose={() => setShow(null)} title={<><h2>{show.rule.title}</h2><div className="chips small muted" style={{ marginTop: 4 }}><Sev s={show.rule.severity} /></div></>}><div style={{ display: 'grid', gap: 14 }}>
      <p>{show.rule.description}</p>
      <section><h3>{tr('Z czego się składa', 'What it consists of')}</h3>{show.match ? <Lines x={describe(show.match, show.threshold, names)} /> : <p className="muted">{tr('Ta reguła nie jest prostym filtrem eventów:', 'This rule is not a simple event filter:')}</p>}{show.notes.length > 0 && <Lines x={show.notes} />}</section>
      {show.match ? <div className="note">{tr('Reguły wbudowanej nie zmienia się wprost, żeby zawsze było wiadomo, jak działa. Kopia jest zwykłą regułą własną: zmienisz w niej każdy warunek. Działa obok oryginału, więc jeśli ma go zastąpić, wyłącz oryginał.', 'Built-in rules are not edited directly, so their behaviour is always known. A copy is an ordinary custom rule where every condition can be changed. It runs next to the original, so turn the original off if the copy replaces it.')}<div style={{ marginTop: 10 }}><button className="btn primary" onClick={() => { setEdit(copyOf(show)); setShow(null); }}>{tr('Utwórz kopię', 'Create a copy')}</button></div></div>
        : <p className="muted">{tr('Takiej logiki nie da się zapisać jako reguły własnej, więc nie ma kopii. Możesz zmienić próg i okno w tabeli albo wyłączyć regułę.', 'Such logic cannot be written as a custom rule, so there is no copy. You can change the threshold and window in the table or turn the rule off.')}</p>}
    </div></Drawer>}
    {imp && <RuleImport names={names} onClose={() => setImp(false)} onSaved={t => { setImp(false); setSaved(t); r.reload(); }} />}
    {add && <AddAlert data={r.data} onClose={() => setAdd(false)} onSaved={done(tr('Alert zapisany. Działa od teraz, dla nowych zdarzeń.', 'Alert saved. It works from now on, for new events.'))} />}
    {edit && <RuleEditor key={edit.rule.id || edit.rule.basedOn} start={edit} data={r.data} onClose={() => setEdit(null)} onSaved={done(tr('Zmiany zapisane.', 'Changes saved.'))} />}
  </>}</State></>;
}
