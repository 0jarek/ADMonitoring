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
    <div className="note">{tr('Zdarzenia AD mówią, kto i kiedy zmienił GPO oraz której części dotyczyła zmiana (wersja komputera lub użytkownika). Samych ustawień w plikach SYSVOL w nich nie ma.', 'AD events tell who changed a GPO, when, and which part (computer or user version). The settings themselves, stored in SYSVOL files, are not in them.')}</div>
    <div className="card flush"><div className="chead"><h2>{tr('Historia zmian i linków', 'Change and link history')}</h2></div><EventTable filter={{ text: id, category: 'gpo', domain }} /></div>
  </>;
}
