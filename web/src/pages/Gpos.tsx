import { useState } from 'react';
import { useParams } from 'react-router-dom';
import { qs, useApi, type DirRow, type Top } from '../api';
import { tr } from '../i18n';
import { Bars } from '../charts';
import { EventTable } from '../events';
import { gpoId, value } from '../labels';
import { L, useScope } from '../scope';
import { fmtDay, State, Time } from '../ui';

interface G { gpo: DirRow; links: { dn: string; name: string; isDomain: boolean; options: number }[] }
const Links = ({ l }: { l: G['links'] }) => l.length ? <div className="chips">{l.map(x => <span key={x.dn} className={'tag' + (x.options & 1 ? ' off' : '')} title={x.dn}>{x.isDomain ? tr('cała domena', 'whole domain') : x.name}{x.options & 2 ? tr(', wymuszony', ', enforced') : ''}{x.options & 1 ? tr(', wyłączony', ', disabled') : ''}</span>)}</div> : <span className="muted">{tr('niepodlinkowane', 'not linked')}</span>;
const version = (d: string) => value('versionNumber', (JSON.parse(d) as Record<string, string>).versionNumber ?? '0');

interface Diff { kind: 'added' | 'removed' | 'changed'; scope: string; area: string; name: string; before: string | null; after: string | null; sensitive: boolean }
interface ContentData { last: string | null; settings: { scope: string; area: string; name: string; value: string; sensitive: boolean }[]; changes: { id: string; time: string; since: string | null; reason: string; bypass: boolean; total: number; who: { sid: string | null; name: string; domain: string | null; time: string }[]; diffs: Diff[] }[] }
const areas: Record<string, string> = { registry: tr('Rejestr', 'Registry'), security: tr('Zabezpieczenia', 'Security'), preferences: tr('Preferencje', 'Preferences'), scripts: tr('Skrypty', 'Scripts'), audit: tr('Audyt', 'Audit'), software: tr('Instalacja programów', 'Software installation'), files: tr('Pliki', 'Files'), gpo: tr('Zasada', 'Policy') };
const scopes: Record<string, string> = { machine: tr('komputer', 'computer'), user: tr('użytkownik', 'user') };
const Where = ({ x }: { x: { scope: string; area: string } }) => <span className="muted small">{areas[x.area] ?? x.area}{x.scope && `, ${scopes[x.scope]}`}</span>;

function Content({ domain, id }: { domain: string; id: string }) {
  const r = useApi<ContentData>(`/gpos/${domain}/${id}/content`); const d = r.data; const [all, setAll] = useState(false); const [q, setQ] = useState('');
  const shown = d?.settings.filter(s => !q || `${s.name} ${s.value}`.toLowerCase().includes(q.toLowerCase())) ?? [];
  if (d && !d.last) return <div className="note">{tr('Treści ustawień tego GPO jeszcze nie ma. Zdarzenia AD mówią tylko, kto i kiedy zmienił zasadę. Żeby widzieć same ustawienia, uruchom na kontrolerach domeny skrypt gpo-tresc.ps1 (opis we Wdrożeniu).', 'The settings of this GPO have not been recorded yet. AD events only tell who changed the policy and when. To see the settings themselves, run gpo-tresc.ps1 on the domain controllers (see the deployment guide).')}</div>;
  return <>
    <div className="card flush"><div className="chead"><h2>{tr('Co się zmieniło w ustawieniach', 'What changed in the settings')}</h2></div><State {...r} empty={d && !d.changes.length} none={tr('Od początku zbierania ustawienia się nie zmieniły.', 'The settings have not changed since recording started.')}>{d?.changes.map(c => <section key={c.id} className="gchg">
      <div><b><Time t={c.time} /></b> {c.reason === 'new' && <span className="tag">{tr('nowe GPO', 'new GPO')}</span>}{c.reason === 'deleted' && <span className="tag bad">{tr('usunięte GPO', 'GPO deleted')}</span>}{c.bypass && <span className="tag bad" title={tr('Pliki się zmieniły, a numer wersji nie. Edytor zasad zawsze go podnosi.', 'The files changed but the version number did not. The policy editor always raises it.')}>{tr('z pominięciem edytora', 'outside the editor')}</span>} <span className="muted">{c.who.length ? tr('wersję podnosił:', 'version raised by:') : tr('w AD nie ma zdarzenia, które wskazuje kto', 'no AD event tells who')}</span> {c.who.map((w, i) => <span key={w.sid ?? w.name}>{i > 0 && ', '}{w.sid ? <L to={`/tozsamosc/${w.sid}`}>{w.name}</L> : w.name}</span>)}</div>
      <div className="tw"><table><thead><tr><th>{tr('Ustawienie', 'Setting')}</th><th>{tr('Przed', 'Before')}</th><th>{tr('Po', 'After')}</th></tr></thead><tbody>{c.diffs.map((x, i) => <tr key={i}><td className="wrap">{x.name}<div><Where x={x} />{x.sensitive && <> <span className="tag bad">{tr('ważne dla bezpieczeństwa', 'security relevant')}</span></>}</div></td><td className="wrap">{x.before === null ? <span className="muted">{tr('nie było', 'not set')}</span> : <span className="del">{x.before || '""'}</span>}</td><td className="wrap">{x.after === null ? <span className="muted">{tr('usunięte', 'removed')}</span> : <span className="ins">{x.after || '""'}</span>}</td></tr>)}</tbody></table></div>
      {c.total > c.diffs.length && <p className="muted small">{tr(`i ${c.total - c.diffs.length} kolejnych`, `and ${c.total - c.diffs.length} more`)}</p>}</section>)}</State></div>
    {d?.last && <div className="card flush"><div className="chead"><h2>{tr('Obecne ustawienia', 'Current settings')} ({d.settings.length})</h2><button className="btn small" onClick={() => setAll(!all)}>{all ? tr('Zwiń', 'Hide') : tr('Pokaż', 'Show')}</button></div>{all && <><div style={{ padding: '0 16px 10px' }}><input value={q} onChange={e => setQ(e.target.value)} placeholder={tr('Szukaj w ustawieniach', 'Search settings')} aria-label={tr('Szukaj w ustawieniach', 'Search settings')} /> <span className="muted small">{tr('zapisane', 'recorded')} <Time t={d.last} /></span></div><div className="tw"><table><tbody>{shown.map((x, i) => <tr key={i}><td className="wrap">{x.name}<div><Where x={x} /></div></td><td className="wrap">{x.value}</td></tr>)}</tbody></table></div></>}</div>}
  </>;
}

export function Gpos() {
  const s = useScope(); const r = useApi<G[]>('/gpos' + qs({ domain: s.domains, deleted: true })); const rows = r.data && [...r.data].sort((a, b) => +!!a.gpo.deletedAt - +!!b.gpo.deletedAt || (b.gpo.changedAt ?? '').localeCompare(a.gpo.changedAt ?? ''));
  return <>
    <div className="head"><h1>{tr('Zasady grupy', 'Group Policy')}</h1></div>
    <div className="card flush"><div className="chead"><h2>{tr('Ostatnie zmiany GPO i linków', 'Recent GPO and link changes')}</h2><L to={'/zdarzenia' + qs({ category: 'gpo' })}>{tr('wszystkie', 'all')}</L></div><EventTable filter={{ category: 'gpo', attribute: 'versionNumber,gPLink,displayName,flags,nTSecurityDescriptor' }} limit={10} none={tr('Brak zmian GPO w wybranym zakresie.', 'No GPO changes in the selected range.')} /></div>
    <div className="card flush"><div className="chead"><h2>{tr('Wszystkie GPO', 'All GPOs')}{rows && ` (${rows.length})`}</h2></div><State {...r} empty={rows && !rows.length}><div className="tw"><table><thead><tr><th>{tr('Nazwa', 'Name')}</th><th>{tr('Domena', 'Domain')}</th><th>{tr('Podlinkowane do', 'Linked to')}</th><th>{tr('Wersje', 'Versions')}</th><th>{tr('Zmienione', 'Changed')}</th></tr></thead><tbody>{rows?.map(({ gpo: g, links }) => <tr key={g.guid}><td><L to={`/gpo/${g.domain}/${gpoId(g.dn)}`}>{g.name}</L>{g.deletedAt && <> <span className="tag bad">{tr('usunięte', 'deleted')} {fmtDay(g.deletedAt)}</span></>}</td><td className="nowrap">{g.domain}</td><td><Links l={links} /></td><td className="nowrap small">{version(g.data)}</td><td>{g.changedAt && <Time t={g.changedAt} />}</td></tr>)}</tbody></table></div></State></div>
  </>;
}

export function GpoPage() {
  const { id = '', domain = '' } = useParams(); const s = useScope(); const r = useApi<G[]>('/gpos' + qs({ domain, deleted: true })); const g = r.data?.find(x => gpoId(x.gpo.dn) === id.toUpperCase()); const who = useApi<Top>('/top' + qs({ ...s.params, domain, category: 'gpo', text: id, by: 'actor', limit: 8 }));
  return <>
    <div className="head"><div><h1>{g?.gpo.name ?? id}</h1><div className="chips" style={{ marginTop: 6 }}><span className="muted">{tr('Zasada grupy', 'Group Policy object')}, {domain}</span>{g?.gpo.deletedAt && <span className="tag bad">{tr('usunięte', 'deleted')} {fmtDay(g.gpo.deletedAt)}</span>}</div></div></div>
    <div className="grid"><div className="card c8"><h2>{tr('Stan', 'State')}</h2><State loading={r.loading} error={r.error} empty={r.data ? !g : undefined} none={tr('Tego GPO nie ma w katalogu: usunięto je przed pierwszą synchronizacją. Historia poniżej pochodzi ze zdarzeń.', 'This GPO is not in the directory: it was deleted before the first synchronization. The history below comes from events.')}>{g && <dl className="facts"><dt>{tr('Identyfikator', 'Identifier')}</dt><dd className="mono">{id}</dd><dt>{tr('Podlinkowane do', 'Linked to')}</dt><dd><Links l={g.links} /></dd><dt>{tr('Wersje', 'Versions')}</dt><dd>{version(g.gpo.data)}</dd><dt>{tr('Utworzone', 'Created')}</dt><dd>{g.gpo.createdAt && <Time t={g.gpo.createdAt} />}</dd><dt>{tr('Zmienione', 'Changed')}</dt><dd>{g.gpo.changedAt && <Time t={g.gpo.changedAt} />}</dd></dl>}</State></div>
      <div className="card c4"><h2>{tr('Kto zmieniał', 'Who changed it')}</h2><State {...who} empty={who.data && !who.data.rows.length}>{who.data && <Bars rows={who.data.rows.map(x => ({ key: x.key!, label: who.data!.names[x.key!]?.name ?? x.label, title: x.key!, count: x.count, to: `/tozsamosc/${x.key}` }))} />}</State></div></div>
    <Content domain={domain} id={id} />
    <div className="card flush"><div className="chead"><h2>{tr('Historia zmian i linków', 'Change and link history')}</h2></div><EventTable filter={{ text: id, category: 'gpo', domain, action: 'object_modified,object_created,object_deleted,object_moved' }} /></div>
  </>;
}
