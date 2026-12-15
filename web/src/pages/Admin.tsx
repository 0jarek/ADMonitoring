import { useState } from 'react';
import { useParams } from 'react-router-dom';
import { api, qs, useApi, type Domain } from '../api';
import { lang, tr } from '../i18n';
import { auditActions, maintenanceOps, roleHelp, roles } from '../labels';
import { useMe } from '../me';
import { Rules } from './Rules';
import { NL } from '../scope';
import { Err, n, State, Time } from '../ui';

export function Admin() {
  const { tab = 'dostep' } = useParams(); const me = useMe(); if (!me.isAdmin) return <div className="err">{tr('Ta część jest dla administratorów panelu.', 'This part is for panel administrators.')}</div>;
  return <><div className="head"><h1>{tr('Administracja', 'Administration')}</h1></div>
    <div className="tabs">{[['dostep', tr('Dostęp', 'Access')], ['reguly', tr('Reguły alertów', 'Alert rules')], ['katalog', tr('Katalog AD', 'AD directory')], ['retencja', tr('Retencja i usuwanie', 'Retention and deletion')], ['dziennik', tr('Dziennik panelu', 'Panel log')]].map(([k, l]) => <NL key={k} to={`/administracja/${k}`} className={tab === k ? 'on' : ''}>{l}</NL>)}</div>
    {tab === 'reguly' ? <Rules /> : tab === 'katalog' ? <Directory /> : tab === 'retencja' ? <Retention /> : tab === 'dziennik' ? <Audit /> : <Access />}</>;
}

interface Assignment { id: string; groupSid: string; groupName: string; role: string; domains: string; createdBy: string; createdAt: string }
interface Assignments { items: Assignment[]; adminGroup: string; userGroup: string }
function Access() {
  const r = useApi<Assignments>('/admin/assignments'); const dom = useApi<Domain[]>('/domains'); const [q, setQ] = useState(''); const groups = useApi<{ sid: string; name: string; dn: string }[]>(q.trim().length > 1 ? '/admin/groups' + qs({ q }) : null);
  const [g, setG] = useState<{ sid: string; name: string } | null>(null); const [role, setRole] = useState('viewer'); const [d, setD] = useState<string[]>([]); const [err, setErr] = useState<string>();
  const add = () => { setErr(undefined); api('/admin/assignments', 'POST', { groupSid: g!.sid, role, domains: d }).then(() => { setG(null); setQ(''); setD([]); r.reload(); }, e => setErr(e.message)); };
  const x = r.data;
  return <div className="grid">
    <div className="card flush c8"><div className="chead"><h2>{tr('Kto co może', 'Who can do what')}</h2></div><State {...r} empty={x ? false : undefined}>{x && <div className="tw"><table><thead><tr><th>{tr('Grupa AD', 'AD group')}</th><th>{tr('Rola', 'Role')}</th><th>{tr('Domeny', 'Domains')}</th><th>{tr('Nadane', 'Granted')}</th><th /></tr></thead><tbody>
      <tr><td><b>{x.adminGroup}</b></td><td>{roles.admin}</td><td>{tr('wszystkie', 'all')}</td><td className="small muted">{tr('wbudowane: pełne prawa wynikają z członkostwa w tej grupie AD', 'built in: full rights come from membership in this AD group')}</td><td className="num"><span className="tag off" title={tr('Odebrać można tylko w AD, usuwając konto z grupy.', 'It can only be revoked in AD, by removing the account from the group.')}>{tr('stałe', 'fixed')}</span></td></tr>
      {x.items.map(a => <tr key={a.id}><td title={a.groupSid}>{a.groupName}</td><td>{roles[a.role]}</td><td>{a.domains === '*' ? tr('wszystkie', 'all') : a.domains.split(',').join(', ')}</td><td className="small"><Time t={a.createdAt} /> <span className="muted">{a.createdBy === 'instalacja' ? tr('instalacja', 'installation') : a.createdBy}</span></td><td className="num"><button className="btn ghost danger" onClick={() => { if (confirm(tr(`Odebrać grupie ${a.groupName} rolę ${roles[a.role]}?`, `Revoke role ${roles[a.role]} from group ${a.groupName}?`))) void api(`/admin/assignments/${a.id}`, 'DELETE').then(r.reload, e => setErr(e.message)); }}>{tr('Odbierz', 'Revoke')}</button></td></tr>)}
    </tbody></table></div>}</State></div>
    <form className="card c4" onSubmit={e => { e.preventDefault(); add(); }}><h2>{tr('Nadaj rolę grupie', 'Grant a role to a group')}</h2><Err e={err} />
      <label className="field">{tr('Grupa z domeny logowania', 'Group from the sign-in domain')}<input value={g ? g.name : q} placeholder={tr('zacznij pisać nazwę', 'start typing a name')} onChange={e => { setG(null); setQ(e.target.value); }} /></label>{!g && groups.data && q.trim().length > 1 && <div className="plist">{groups.data.map(y => <button type="button" key={y.sid} className="item" onClick={() => setG(y)}>{y.name}<div className="muted small wrap">{y.dn}</div></button>)}{!groups.data.length && <p className="muted small" style={{ padding: '0 10px' }}>{tr('Nie ma takiej grupy w zsynchronizowanym katalogu.', 'There is no such group in the synchronized directory.')}</p>}</div>}
      <label className="field">{tr('Rola', 'Role')}<select value={role} onChange={e => setRole(e.target.value)}>{Object.entries(roles).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select><span className="muted small">{roleHelp[role]}</span></label>
      {role !== 'admin' && <fieldset style={{ border: 0, padding: 0, margin: 0 }}><legend className="small muted">{tr('Domeny (bez zaznaczenia: wszystkie)', 'Domains (none selected: all)')}</legend>{dom.data?.map(y => <label key={y.domain} className="check" style={{ marginRight: 14 }}><input type="checkbox" checked={d.includes(y.domain)} onChange={() => setD(d.includes(y.domain) ? d.filter(z => z !== y.domain) : [...d, y.domain])} />{y.domain}</label>)}</fieldset>}
      <div><button className="btn primary" disabled={!g}>{tr('Nadaj', 'Grant')}</button></div></form>
    {x && <div className="note c12">{lang === 'en'
      ? <>Members of <b>{x.userGroup}</b> or <b>{x.adminGroup}</b> can open the panel. <b>{x.adminGroup}</b> always has full rights in all domains, and only its members submit and approve retention requests; this cannot be changed here, only by group membership in AD. For <b>{x.userGroup}</b> and any other group, the table decides what they see and may do, per domain. With several groups, the highest role in a domain counts.</>
      : <>Do panelu wchodzą członkowie grupy <b>{x.userGroup}</b> albo <b>{x.adminGroup}</b>. <b>{x.adminGroup}</b> ma zawsze pełne prawa we wszystkich domenach i tylko jej członkowie składają i zatwierdzają wnioski o retencję; tego nie zmienia się tutaj, tylko członkostwem w AD. Dla <b>{x.userGroup}</b> i innych grup tabela decyduje, co widzą i mogą, osobno dla domen. Przy kilku grupach liczy się najwyższa rola w danej domenie.</>}</div>}
  </div>;
}

interface Cert { subject: string; thumbprint: string; issuer: string; notAfter: string; keyReadable: boolean; keyStore: string }
const storeName = (p: string) => (/Platform/i.test(p) ? 'TPM' : /Smart Card/i.test(p) ? tr('karta inteligentna', 'smart card') : tr('programowy magazyn kluczy Windows', 'Windows software key store'));
interface DomIn { name: string; server: string; transport: string; auth: string; certificateSubject: string | null; user: string | null; password?: string; hasPassword?: boolean; passwordStale?: boolean }
interface Dir { configured: boolean; config: { enabled: boolean; intervalMinutes: number; agent: string | null; domains: DomIn[] } | null; agents: { agent: string; hasCertificate: boolean; certificates: Cert[] }[]; status: Domain[] }
const transports: Record<string, string> = { ldaps: 'LDAPS (636)', starttls: tr('StartTLS (389)', 'StartTLS (389)'), ldap: tr('LDAP 389 + podpis', 'LDAP 389 + signing') };
const auths: Record<string, string> = { certificate: tr('Certyfikat', 'Certificate'), password: tr('Login i hasło', 'User name and password'), service: tr('Konto usługi agenta (Kerberos)', 'Agent service account (Kerberos)') };
const authHelp: Record<string, string> = {
  certificate: tr('Wybierasz tylko, którego certyfikatu użyć. Klucz prywatny nie trafia do panelu ani bazy: powstał na komputerze agenta, nie da się go wyeksportować i czyta go tylko konto agenta. Wymaga LDAPS albo StartTLS i CA w NTAuth tej domeny.', 'You only choose which certificate to use. The private key never reaches the panel or the database: it was created on the agent computer, cannot be exported and only the agent account can read it. Requires LDAPS or StartTLS and the CA in NTAuth of that domain.'),
  password: tr('Zwykłe konto tylko do odczytu w tej domenie. Hasło jest szyfrowane certyfikatem agenta, nie wraca do przeglądarki i odczyta je tylko agent.', 'A regular read-only account in that domain. The password is encrypted with the agent certificate, never returns to the browser and only the agent can read it.'),
  service: tr('Konto gMSA, na którym działa agent. Działa tylko w domenach, które ufają domenie agenta (ten sam las albo relacja zaufania).', 'The gMSA the agent runs as. Works only in domains that trust the agent domain (same forest or a trust).'),
};
function CertPick({ value, certs, onChange }: { value: string; certs: Cert[]; onChange: (v: string) => void }) {
  const m = certs.filter(c => c.subject.toLowerCase() === value.toLowerCase()).sort((a, b) => b.notAfter.localeCompare(a.notAfter))[0];
  return <div style={{ marginTop: 4 }}>
    <select aria-label={tr('Certyfikat', 'Certificate')} value={m ? m.subject : value} onChange={e => onChange(e.target.value)}>
      {!m && <option value={value}>{value || tr('wybierz certyfikat', 'choose a certificate')}{value ? tr(' (agent go nie ma)', ' (not on the agent)') : ''}</option>}
      {[...new Map(certs.map(c => [c.subject, c])).values()].map(c => <option key={c.thumbprint} value={c.subject}>{c.subject}</option>)}
    </select>
    {m ? <div className="small muted">{tr('ważny do', 'valid until')} <Time t={m.notAfter} />, {tr('klucz', 'key')}: {storeName(m.keyStore)}{!m.keyReadable && <span className="err"> — {tr('konto agenta nie może użyć klucza', 'the agent account cannot use the key')}</span>}</div>
      : <div className="err small">{tr('Na komputerze agenta nie ma ważnego certyfikatu o tym temacie z kluczem prywatnym.', 'The agent computer has no valid certificate with this subject and a private key.')}</div>}
  </div>;
}
function Directory() {
  const me = useMe(); const r = useApi<Dir>('/admin/directory'); const [f, setF] = useState<NonNullable<Dir['config']> | null>(null); const [err, setErr] = useState<string>(); const [ok, setOk] = useState(false);
  const x = r.data; const cfg = f ?? x?.config ?? { enabled: true, intervalMinutes: 60, agent: null, domains: [] };
  const edit = (c: Partial<typeof cfg>) => { setOk(false); setF({ ...cfg, ...c }); };
  const dom = (i: number, c: Partial<DomIn>) => edit({ domains: cfg.domains.map((d, j) => (j === i ? { ...d, ...c } : d)) });
  const save = () => { setErr(undefined); api('/admin/directory', 'PUT', { ...cfg, domains: cfg.domains.map(d => ({ ...d, password: d.password || null })) }).then(() => { setF(null); setOk(true); r.reload(); }, e => setErr(e.message)); };
  const certs = (x?.agents.find(a => a.agent === cfg.agent) ?? x?.agents[0])?.certificates ?? []; const ro = !me.isRootAdmin; const st = (n: string) => x?.status.find(s => s.domain === n);
  return <div className="grid">
    <div className="card c12"><h2>{tr('Synchronizacja katalogu AD', 'AD directory synchronization')}</h2><Err e={err} />{ok && <div className="note">{tr('Zapisano. Agent pobierze zmiany przy następnym przebiegu (najpóźniej po 5 minutach, gdy synchronizacja była wyłączona).', 'Saved. The agent picks up the change on its next run (at most 5 minutes when synchronization was off).')}</div>}
      <State {...r} empty={x ? false : undefined}>{x && <>
        {!x.configured && <div className="note">{tr('Panel nie ma jeszcze tej konfiguracji: agent używa ustawień ze swojego pliku appsettings.json. Po zapisaniu tutaj liczą się ustawienia z panelu.', 'The panel has no configuration yet: the agent uses its appsettings.json. Once saved here, the panel settings apply.')}</div>}
        <fieldset disabled={ro} style={{ border: 0, padding: 0, margin: 0 }}>
          <label className="check"><input type="checkbox" checked={cfg.enabled} onChange={e => edit({ enabled: e.target.checked })} />{tr('Włączona', 'Enabled')}</label>
          <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap', marginTop: 8 }}>
            <label className="field" style={{ width: 160 }}>{tr('Co ile minut', 'Every (minutes)')}<input type="number" min={5} max={1440} value={cfg.intervalMinutes} onChange={e => edit({ intervalMinutes: +e.target.value })} /></label>
            <label className="field" style={{ width: 280 }}>{tr('Agent wykonujący', 'Agent that runs it')}<select value={cfg.agent ?? ''} onChange={e => edit({ agent: e.target.value || null })}><option value="">{tr('każdy agent', 'any agent')}</option>{x.agents.map(a => <option key={a.agent} value={a.agent}>{a.agent}</option>)}</select></label>
          </div>
          <div className="tw"><table><thead><tr><th>{tr('Domena', 'Domain')}</th><th>{tr('Kontroler domeny', 'Domain controller')}</th><th title={tr('LDAP 389 + podpis: Kerberos lub NTLM podpisuje i szyfruje ruch, bez certyfikatu kontrolera.', 'LDAP 389 + signing: Kerberos or NTLM signs and encrypts the traffic, no DC certificate needed.')}>{tr('Połączenie', 'Connection')}</th><th>{tr('Logowanie', 'Sign-in')}</th><th>{tr('Ostatnio', 'Last sync')}</th><th /></tr></thead><tbody>
            {cfg.domains.map((d, i) => <tr key={i}>
              <td><input aria-label={tr('Domena', 'Domain')} value={d.name} placeholder="corp.example" onChange={e => dom(i, { name: e.target.value })} /></td>
              <td><input aria-label={tr('Kontroler domeny', 'Domain controller')} value={d.server} placeholder="dc01.corp.example" onChange={e => dom(i, { server: e.target.value })} /></td>
              <td><select style={{ minWidth: 175 }} value={d.transport} onChange={e => dom(i, { transport: e.target.value })}>{Object.entries(transports).map(([k, v]) => <option key={k} value={k} disabled={k === 'ldap' && d.auth === 'certificate'}>{v}</option>)}</select></td>
              <td><select value={d.auth} onChange={e => dom(i, { auth: e.target.value, transport: e.target.value === 'certificate' && d.transport === 'ldap' ? 'ldaps' : d.transport })}>{Object.entries(auths).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
                {d.auth === 'certificate' && <CertPick value={d.certificateSubject ?? ''} certs={certs} onChange={v => dom(i, { certificateSubject: v })} />}
                {d.auth === 'password' && <><input aria-label={tr('Konto', 'Account')} style={{ marginTop: 4 }} value={d.user ?? ''} placeholder="DOMENA\svc-admonitor" onChange={e => dom(i, { user: e.target.value })} />
                  <input aria-label={tr('Hasło', 'Password')} type="password" autoComplete="new-password" style={{ marginTop: 4 }} value={d.password ?? ''} placeholder={d.hasPassword ? tr('zapisane; wpisz, aby zmienić', 'saved; type to change') : tr('hasło', 'password')} onChange={e => dom(i, { password: e.target.value })} />
                  {d.passwordStale && <div className="err small">{tr('Certyfikat agenta się zmienił: wpisz hasło ponownie.', 'The agent certificate changed: enter the password again.')}</div>}</>}
                <div className="muted small" style={{ maxWidth: 320 }}>{authHelp[d.auth]}</div></td>
              <td className="small">{st(d.name) ? <><Time t={st(d.name)!.syncedAt} /><div className="muted">{n(st(d.name)!.objectCount)} {tr('obiektów', 'objects')}</div></> : <span className="muted">{tr('jeszcze nie', 'not yet')}</span>}</td>
              <td className="num"><button type="button" className="btn ghost danger" onClick={() => edit({ domains: cfg.domains.filter((_, j) => j !== i) })}>{tr('Usuń', 'Remove')}</button></td></tr>)}
          </tbody></table></div>
          <div style={{ display: 'flex', gap: 8, marginTop: 8 }}><button type="button" className="btn" onClick={() => edit({ domains: [...cfg.domains, { name: '', server: '', transport: 'ldaps', auth: 'certificate', certificateSubject: 'CN=ADMonitoring-Sync', user: null }] })}>{tr('Dodaj domenę', 'Add domain')}</button>
            <button type="button" className="btn primary" disabled={!f} onClick={save}>{tr('Zapisz', 'Save')}</button>{f && <button type="button" className="btn ghost" onClick={() => setF(null)}>{tr('Anuluj', 'Cancel')}</button>}</div>
        </fieldset>
        {ro && <p className="muted small">{tr('Zmieniać może tylko grupa administratorów z AD.', 'Only the AD administrators group can change this.')}</p>}</>}</State></div>
    <div className="note c12">{lang === 'en'
      ? <>Synchronization is <b>optional</b>. Without it events are still collected, searched and alerted on. You lose: the <b>Accounts and groups</b> page, group search when granting roles (groups synchronized earlier remain) and account reports (inactive, password never expires, Kerberoastable…), GPO names instead of GUIDs, names of accounts that appear only as a SID, and the list of domain controllers used by the rules “New service on a domain controller”, “Scheduled task on a domain controller” and “Server stopped sending events”. Data synchronized before stays in the database.</>
      : <>Synchronizacja jest <b>opcjonalna</b>. Bez niej eventy są dalej zbierane, przeszukiwane i dają alerty. Tracisz: stronę <b>Konta i grupy</b>, wyszukiwanie grup przy nadawaniu ról (wcześniej zsynchronizowane grupy zostają) i raporty kont (nieaktywne, hasło bez wygasania, podatne na Kerberoasting…), nazwy GPO zamiast GUID-ów, nazwy kont widocznych w eventach tylko jako SID oraz listę kontrolerów domeny, z której korzystają reguły „Nowa usługa na kontrolerze domeny”, „Zadanie harmonogramu na kontrolerze domeny” i „Serwer przestał przesyłać eventy”. Dane zsynchronizowane wcześniej zostają w bazie.</>}</div>
  </div>;
}


interface Req { id: string; kind: string; parameters: string; reason: string; requestedBySid: string; requestedBy: string; requestedAt: string; expiresAt: string; decidedBy: string | null; decidedAt: string | null; status: string; result: string | null }
interface Ret { policy: { archiveAfterMonths: number | null; deleteAfterMonths: number | null } | null; fourEyes: boolean; requests: Req[]; log: { id: number; time: string; operation: string; details: string }[]; logIntact: boolean; canRequest: boolean; mySid: string }
const never = () => tr('nigdy', 'never');
const months = (m: number | null | undefined) => (!m ? never() : lang === 'en' ? (m % 12 === 0 ? `after ${m / 12} ${m === 12 ? 'year' : 'years'}` : `after ${m} months`) : m % 12 === 0 ? `po ${m / 12} ${m === 12 ? 'roku' : 'latach'}` : `po ${m} mies.`);
const describe = (q: Req) => { const p = JSON.parse(q.parameters); return q.kind === 'purge' ? tr(`Usunięcie wszystkich eventów sprzed ${p.before}`, `Delete all events before ${p.before}`) : tr(`Zmiana polityki: archiwum ${months(p.archiveAfterMonths)}, usunięcie ${months(p.deleteAfterMonths)}`, `Policy change: archive ${months(p.archiveAfterMonths)}, delete ${months(p.deleteAfterMonths)}`); };
const reqStatus: Record<string, string> = lang === 'en' ? { pending: 'waiting for a second administrator', approved: 'approved, waiting to run', rejected: 'rejected', executed: 'executed', failed: 'not executed', expired: 'expired' } : { pending: 'czeka na drugiego administratora', approved: 'zatwierdzony, czeka na wykonanie', rejected: 'odrzucony', executed: 'wykonany', failed: 'niewykonany', expired: 'wygasł' };

function Retention() {
  const r = useApi<Ret>('/admin/retention', 30); const d = r.data; const [kind, setKind] = useState('change_retention'); const [a, setA] = useState('12'); const [x, setX] = useState('24'); const [before, setBefore] = useState(''); const [why, setWhy] = useState(''); const [err, setErr] = useState<string>();
  const act = (p: Promise<unknown>) => { setErr(undefined); p.then(() => { setWhy(''); r.reload(); }, e => setErr(e.message)); };
  return <State loading={r.loading} error={r.error} empty={d ? false : undefined}>{d && <div className="grid">
    <div className="card c5"><h2>{tr('Obowiązująca polityka', 'Current policy')}</h2><dl className="facts"><dt>{tr('Do archiwum', 'To archive')}</dt><dd>{months(d.policy?.archiveAfterMonths)}</dd><dt>{tr('Usunięcie na stałe', 'Permanent deletion')}</dt><dd>{months(d.policy?.deleteAfterMonths)}</dd><dt>{tr('Dwóch administratorów', 'Two administrators')}</dt><dd>{d.fourEyes ? tr('wymagane, ustalone przy instalacji na stałe', 'required, fixed at installation') : tr('wyłączone przy instalacji na stałe', 'disabled at installation, permanently')}</dd><dt>{tr('Dziennik utrzymania', 'Maintenance log')}</dt><dd>{d.logIntact ? <span className="tag ok">{tr('łańcuch wpisów nienaruszony', 'entry chain intact')}</span> : <span className="tag bad">{tr('łańcuch wpisów przerwany', 'entry chain broken')}</span>}</dd></dl><p className="muted small">{tr('Dane odchodzą całymi miesiącami. Pojedynczego eventu nikt nie może zmienić ani usunąć.', 'Data leaves in whole months. Nobody can change or delete a single event.')}</p></div>
    <form className="card c7" onSubmit={e => { e.preventDefault(); act(api('/admin/requests', 'POST', kind === 'purge' ? { kind, before, reason: why } : { kind, archiveAfterMonths: a ? +a : null, deleteAfterMonths: x ? +x : null, reason: why })); }}><h2>{tr('Nowy wniosek', 'New request')}</h2><Err e={err} />{d.canRequest ? <>
      <div className="chips"><label className="check"><input type="radio" checked={kind === 'change_retention'} onChange={() => setKind('change_retention')} />{tr('Zmiana polityki', 'Policy change')}</label><label className="check"><input type="radio" checked={kind === 'purge'} onChange={() => setKind('purge')} />{tr('Natychmiastowe usunięcie', 'Immediate deletion')}</label></div>
      <div className="frow">{kind === 'purge' ? <label className="field">{tr('Usuń wszystko sprzed miesiąca', 'Delete everything before month')}<input type="month" value={before} onChange={e => setBefore(e.target.value)} required /></label> : <><label className="field">{tr('Archiwum po miesiącach (puste: nigdy)', 'Archive after months (empty: never)')}<input type="number" min={1} value={a} onChange={e => setA(e.target.value)} /></label><label className="field">{tr('Usunięcie po miesiącach (puste: nigdy)', 'Delete after months (empty: never)')}<input type="number" min={1} value={x} onChange={e => setX(e.target.value)} /></label></>}</div>
      <label className="field">{tr('Uzasadnienie', 'Reason')}<input value={why} minLength={5} maxLength={500} required onChange={e => setWhy(e.target.value)} /></label><div><button className={'btn ' + (kind === 'purge' ? 'danger' : 'primary')}>{tr('Złóż wniosek', 'Submit request')}</button></div></> : <p className="muted">{tr('Wnioski składają tylko członkowie grupy ADMonitoring-Admins.', 'Only members of ADMonitoring-Admins submit requests.')}</p>}</form>
    <div className="card flush c12"><div className="chead"><h2>{tr('Wnioski', 'Requests')}</h2></div>{d.requests.length ? <div className="tw"><table><thead><tr><th>{tr('Wniosek', 'Request')}</th><th>{tr('Złożył', 'Submitted by')}</th><th>{tr('Decyzja', 'Decision')}</th><th>{tr('Stan', 'State')}</th><th /></tr></thead><tbody>{d.requests.map(q => <tr key={q.id}><td><b>{describe(q)}</b><div className="muted small wrap">{q.reason}</div></td><td>{q.requestedBy}<div className="small muted"><Time t={q.requestedAt} /></div></td><td>{q.decidedBy}{q.decidedAt && <div className="small muted"><Time t={q.decidedAt} /></div>}</td><td>{reqStatus[q.status] ?? q.status}{q.result && <div className="muted small wrap">{q.result}</div>}</td><td className="num">{q.status === 'pending' && d.canRequest && <span className="chips" style={{ justifyContent: 'flex-end' }}>{q.requestedBySid !== d.mySid && <button className="btn primary" onClick={() => act(api(`/admin/requests/${q.id}`, 'POST', { approve: true }))}>{tr('Zatwierdź', 'Approve')}</button>}<button className="btn" onClick={() => act(api(`/admin/requests/${q.id}`, 'POST', { approve: false }))}>{q.requestedBySid === d.mySid ? tr('Wycofaj', 'Withdraw') : tr('Odrzuć', 'Reject')}</button></span>}</td></tr>)}</tbody></table></div> : <div className="empty">{tr('Nie było żadnych wniosków.', 'There have been no requests.')}</div>}</div>
    <div className="card flush c12"><div className="chead"><h2>{tr('Dziennik utrzymania', 'Maintenance log')}</h2><span className="muted small">{tr('tylko dopisywanie, kopia w dzienniku Windows tego serwera', 'append only, copied to the Windows event log of this server')}</span></div><div className="tw"><table><thead><tr><th className="num">{tr('Nr', 'No.')}</th><th>{tr('Czas', 'Time')}</th><th>{tr('Operacja', 'Operation')}</th><th>{tr('Szczegóły', 'Details')}</th></tr></thead><tbody>{d.log.map(l => <tr key={l.id}><td className="num">{n(l.id)}</td><td><Time t={l.time} /></td><td className="nowrap">{maintenanceOps[l.operation] ?? l.operation}</td><td className="wrap">{l.details}</td></tr>)}</tbody></table></div></div>
  </div>}</State>;
}

function Audit() {
  const r = useApi<{ id: number; time: string; userSid: string | null; userName: string; ip: string | null; action: string; details: string }[]>('/admin/audit');
  return <div className="card flush"><State {...r} empty={r.data && !r.data.length}><div className="tw"><table><thead><tr><th>{tr('Czas', 'Time')}</th><th>{tr('Użytkownik', 'User')}</th><th>{tr('Adres', 'Address')}</th><th>{tr('Działanie', 'Action')}</th><th>{tr('Szczegóły', 'Details')}</th></tr></thead><tbody>{r.data?.map(a => <tr key={a.id}><td><Time t={a.time} /></td><td title={a.userSid ?? ''}>{a.userName}</td><td className="nowrap">{a.ip}</td><td className="nowrap">{auditActions[a.action] ?? a.action}</td><td className="wrap small">{a.details}</td></tr>)}</tbody></table></div></State></div>;
}
