import { useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { qs, useApi, type DirRow } from '../api';
import { tr } from '../i18n';
import { L, useScope } from '../scope';
import { State } from '../ui';
import { Audits } from './Audits';
import { dirLink, DirTable } from './Identities';

const dir: [string, string, string, string?][] = [
  ['kerberoastable', tr('SPN na kontach użytkowników', 'SPNs on user accounts'), tr('Hasło można łamać offline. Zamień na gMSA albo ustaw długie losowe hasło.', 'The password can be cracked offline. Switch to gMSA or set a long random password.')], ['no_preauth', tr('Konta bez preauth Kerberos', 'Accounts without Kerberos preauth'), tr('Podatne na AS-REP roasting.', 'Vulnerable to AS-REP roasting.')], ['unconstrained_delegation', tr('Nieograniczona delegacja', 'Unconstrained delegation'), tr('Bez kontrolerów domeny.', 'Excluding domain controllers.')], ['password_not_required', tr('Hasło niewymagane', 'Password not required'), tr('Konto może mieć puste hasło.', 'The account may have an empty password.')], ['password_never_expires', tr('Hasło nigdy nie wygasa', 'Password never expires'), tr('Poza polityką wieku hasła.', 'Outside the password age policy.')],
  ['old_password', tr('Stare hasła', 'Old passwords'), tr('Hasło niezmieniane od podanej liczby dni.', 'Password not changed for the given number of days.'), 'days'], ['inactive', tr('Nieaktywne konta', 'Inactive accounts'), tr('Włączone, bez logowania od podanej liczby dni.', 'Enabled, no logon for the given number of days.'), 'days'], ['never_logged_on', tr('Nigdy niezalogowane', 'Never logged on'), tr('Włączone konta bez żadnego logowania.', 'Enabled accounts that never logged on.')], ['admin_count', tr('Konta chronione (adminCount)', 'Protected accounts (adminCount)'), tr('Są lub były w grupach uprzywilejowanych.', 'Are or were in privileged groups.')], ['recently_created', tr('Nowo utworzone', 'Recently created'), tr('W podanej liczbie ostatnich dni.', 'Within the given number of recent days.'), 'days'], ['disabled', tr('Wyłączone', 'Disabled'), ''], ['expired', tr('Wygasłe', 'Expired'), ''], ['deleted', tr('Usunięte', 'Deleted'), tr('Zniknęły z AD po pierwszej synchronizacji.', 'Disappeared from AD after the first synchronization.')],
];
const ev: [string, string, Record<string, string | number | boolean>][] = [
  [tr('Zmiany haseł wykonane przez innych', 'Passwords changed by others'), tr('reset hasła', 'password reset'), { action: 'password_reset' }], [tr('Utworzone i usunięte konta', 'Created and deleted accounts'), tr('użytkownicy i komputery', 'users and computers'), { action: 'user_created,user_deleted,computer_created,computer_deleted' }], [tr('Włączone i wyłączone konta', 'Enabled and disabled accounts'), '', { action: 'user_enabled,user_disabled' }], [tr('Zmiany członkostwa w grupach', 'Group membership changes'), tr('wszystkie grupy', 'all groups'), { action: 'member_added,member_removed' }], [tr('Zmiany w grupach uprzywilejowanych', 'Privileged group changes'), '', { privileged: true, category: 'group' }],
  [tr('Zmiany uprawnień w AD', 'AD permission changes'), tr('ACL obiektów', 'object ACLs'), { category: 'permission' }], [tr('Zmiany GPO i linków', 'GPO and link changes'), '', { category: 'gpo' }], [tr('Zmiany polityk, audytu i zaufania', 'Policy, audit and trust changes'), '', { category: 'policy', noMachines: true }], [tr('Usunięte obiekty AD', 'Deleted AD objects'), '', { action: 'object_deleted' }], [tr('Przeniesione obiekty i zmienione nazwy', 'Moved and renamed objects'), '', { action: 'object_moved,account_renamed' }], [tr('Wyczyszczone dzienniki', 'Cleared logs'), '', { action: 'security_log_cleared,log_cleared' }], [tr('Usługi i zadania', 'Services and tasks'), '', { action: 'service_installed,task_created,task_deleted', noMachines: true }], [tr('Logowania RDP', 'RDP logons'), '', { eventId: 4624, logonType: 10 }], [tr('Użycie innych poświadczeń', 'Explicit credentials'), tr('runas i podobne', 'runas and similar'), { action: 'logon_explicit_credentials', noMachines: true }],
];
export const reportDir = dir;

export function Reports() {
  const [sp, setSp] = useSearchParams(); const r = sp.get('r'); const open = (x: string) => { const n = new URLSearchParams(sp); n.set('r', x); setSp(n); };
  if (r === 'privileged') return <Privileged />; const d = dir.find(x => x[0] === r); if (d) return <Dir d={d} />;
  const Item = ({ t, s, on }: { t: string; s: string; on: () => void }) => <button className="item" style={{ display: 'grid', gap: 0 }} onClick={on}><b>{t}</b>{s && <span className="muted small">{s}</span>}</button>;
  return <>
    <div className="head"><h1>{tr('Raporty', 'Reports')}</h1></div>
    <Audits />
    <div className="grid"><div className="card c6"><h2>{tr('Stan kont', 'Account state')}</h2><div className="plist"><Item t={tr('Kto ma uprawnienia administracyjne', 'Who has administrative rights')} s={tr('Członkowie grup uprzywilejowanych, także przez grupy zagnieżdżone.', 'Members of privileged groups, including through nested groups.')} on={() => open('privileged')} />{dir.map(x => <Item key={x[0]} t={x[1]} s={x[2]} on={() => open(x[0])} />)}</div></div>
      <div className="card c6"><h2>{tr('Historia zmian', 'Change history')}</h2><div className="plist">{ev.map(x => <L key={x[0]} className="item" style={{ display: 'grid', gap: 0 }} to={'/zdarzenia' + qs(x[2])}><b>{x[0]}</b>{x[1] && <span className="muted small">{x[1]}</span>}</L>)}</div></div></div>
  </>;
}

const csv = (name: string, rows: (string | null | undefined)[][]) => {
  const cell = (v: string | null | undefined) => { const s = v ?? ''; return `"${(/^[=+\-@\t\r]/.test(s) ? "'" : '') + s.replace(/"/g, '""')}"`; };
  const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob(['﻿' + rows.map(r => r.map(cell).join(';')).join('\r\n')], { type: 'text/csv' })); a.download = `${name}.csv`; a.click(); URL.revokeObjectURL(a.href);
};
const yes = tr('tak', 'yes'), no = tr('nie', 'no');
const Back = () => <L to="/raporty">← {tr('Raporty', 'Reports')}</L>;

function Dir({ d }: { d: (typeof dir)[0] }) {
  const s = useScope(); const [days, setDays] = useState(d[0] === 'recently_created' ? 30 : d[0] === 'old_password' ? 365 : 90); const person = !['deleted', 'recently_created'].includes(d[0]);
  const r = useApi<DirRow[]>('/directory' + qs({ domain: s.domains, preset: d[0], days: d[3] ? days : undefined, type: person ? 'user,computer,gmsa' : undefined, limit: 1000 }));
  return <><div className="head"><div><Back /><h1>{d[1]}</h1><p className="muted">{d[2]} {r.data && `${tr('Pozycji', 'Items')}: ${r.data.length}${r.data.length === 1000 ? tr(' (pierwsze 1000)', ' (first 1000)') : ''}.`}</p></div><div className="acts">{d[3] && <label className="chips">{tr('Dni', 'Days')} <input type="number" min={1} max={3650} style={{ width: 90 }} value={days} onChange={e => setDays(Math.max(1, +e.target.value || 1))} /></label>}<button className="btn" disabled={!r.data?.length} onClick={() => csv(d[0], [[tr('Nazwa', 'Name'), tr('Rodzaj', 'Type'), tr('Domena', 'Domain'), 'SID', 'DN', tr('Włączone', 'Enabled'), tr('Ostatnie logowanie', 'Last logon'), tr('Zmiana hasła', 'Password set'), tr('Utworzone', 'Created')], ...r.data!.map(x => [x.samName ?? x.name, x.type, x.domain, x.sid, x.dn, x.enabled === null ? '' : x.enabled ? yes : no, x.lastLogonAt, x.passwordSetAt, x.createdAt])])}>{tr('Eksport CSV', 'Export CSV')}</button></div></div>
    <div className="card flush"><State {...r} empty={r.data && !r.data.length} none={tr('Nie ma takich kont. To dobry wynik.', 'There are no such accounts. That is a good result.')}>{r.data && <DirTable rows={r.data} />}</State></div></>;
}

interface P { group: string; groupSid: string | null; groupGuid: string; domain: string; member: DirRow; via: string }
function Privileged() {
  const s = useScope(); const r = useApi<P[]>('/privileged' + qs({ domain: s.domains })); const by = Object.entries((r.data ?? []).reduce<Record<string, P[]>>((m, x) => { (m[`${x.domain}|${x.group}`] ??= []).push(x); return m; }, {})).sort();
  const people = new Set(r.data?.map(x => x.member.guid)).size;
  return <><div className="head"><div><Back /><h1>{tr('Kto ma uprawnienia administracyjne', 'Who has administrative rights')}</h1><p className="muted">{r.data && tr(`Kont: ${people}, w ${by.length} niepustych grupach.`, `Accounts: ${people}, in ${by.length} non-empty groups.`)}</p></div><div className="acts"><button className="btn" disabled={!r.data?.length} onClick={() => csv(tr('uprzywilejowani', 'privileged'), [[tr('Domena', 'Domain'), tr('Grupa', 'Group'), tr('Konto', 'Account'), 'SID', tr('Włączone', 'Enabled'), tr('Przez grupy', 'Through groups'), tr('Ostatnie logowanie', 'Last logon')], ...r.data!.map(x => [x.domain, x.group, x.member.samName ?? x.member.name, x.member.sid, x.member.enabled ? yes : no, x.via, x.member.lastLogonAt])])}>{tr('Eksport CSV', 'Export CSV')}</button></div></div>
    <State {...r} empty={r.data && !r.data.length}><div className="grid">{by.map(([k, l]) => <div key={k} className="card c4"><div className="chead"><h2><L to={`/tozsamosc/${l[0].groupSid ?? l[0].groupGuid}`}>{l[0].group}</L></h2><span className="muted small">{l[0].domain}, {l.length}</span></div><div className="bars">{l.map(x => <div key={x.member.guid + x.via} className="b"><span><L to={dirLink(x.member)}>{x.member.samName ?? x.member.name}</L>{x.via && <span className="muted small"> {tr('przez', 'through')} {x.via}</span>}</span><span>{x.member.enabled === false && <span className="tag off">{tr('wyłączone', 'disabled')}</span>}</span></div>)}</div></div>)}</div></State></>;
}
