import type { ReactNode } from 'react';
import type { EventDetail, EventRow, Rule } from './api';
import { tr } from './i18n';
import { actionName, actions, actionsByCategory, attr, categories, changeCategories, gpoId, rdn } from './labels';

export interface GroupRef { sid: string; name: string }
export interface Subject { is: string[]; isNot: string[]; inGroups: GroupRef[]; inOus: string[]; excludeMachines: boolean }
export interface FieldTest { field: string; op: string; value: string }
export interface Match { eventIds: number[]; categories: string[]; actions: string[]; success: boolean | null; computers: string[]; onDomainControllers: boolean; actor: Subject | null; target: Subject | null; member: Subject | null; attributes: string[]; fields: FieldTest[] }
export interface Threshold { count: number; minutes: number; groupBy: string; distinct: string | null }
export interface CustomRule { id: string; name: string; description: string; severity: string; enabled: boolean; basedOn: string | null; domains: string[]; match: Match; threshold: Threshold | null; updatedBy?: string | null; updatedAt?: string | null }
export interface Config { enabled: boolean; threshold: number; minutes: number }
export interface Builtin { rule: Rule; config: Config; match: Match | null; threshold: Threshold | null; notes: string[] }
/** Obiekt z katalogu pod swoim SID albo DN, żeby zamiast nich pokazać nazwę. */
export interface Known { name: string; dn?: string | null; domain?: string | null; type?: string | null }
export type KnownMap = Record<string, Known>;
export interface RulesData { builtin: Builtin[]; custom: CustomRule[]; directory: boolean; names: KnownMap }
export type Role = 'actor' | 'target' | 'member';

export const emptySubject = (): Subject => ({ is: [], isNot: [], inGroups: [], inOus: [], excludeMachines: false });
export const emptyMatch = (): Match => ({ eventIds: [], categories: [], actions: [], success: null, computers: [], onDomainControllers: false, actor: null, target: null, member: null, attributes: [], fields: [] });
export const freshRule = (): CustomRule => ({ id: '', name: '', description: '', severity: 'medium', enabled: true, basedOn: null, domains: [], match: emptyMatch(), threshold: null });

export const groupBys = (): Record<string, string> => ({ actor: tr('wykonawca', 'actor'), target: tr('obiekt, którego dotyczy', 'affected object'), member: tr('członek grupy', 'group member'), source: tr('źródło (adres IP lub komputer)', 'source (IP address or computer)'), computer: tr('komputer, na którym powstał event', 'computer that logged the event'), object: tr('obiekt AD', 'AD object'), domain: tr('domena', 'domain') });
export const perEach = (): Record<string, string> => ({ actor: tr('każdego wykonawcy', 'each actor'), target: tr('każdego obiektu', 'each object'), member: tr('każdego członka', 'each member'), source: tr('każdego źródła (adres IP lub komputer)', 'each source (IP address or computer)'), computer: tr('każdego komputera z eventem', 'each computer that logged events'), object: tr('każdego obiektu AD', 'each AD object'), domain: tr('każdej domeny', 'each domain') });
/** Dopełniacz: „dla jednego wykonawcy”, „5 różnych wykonawców”. */
const forOne = (): Record<string, string> => ({ actor: tr('jednego wykonawcy', 'one actor'), target: tr('jednego obiektu', 'one object'), member: tr('jednego członka', 'one member'), source: tr('jednego źródła', 'one source'), computer: tr('jednego komputera', 'one computer'), object: tr('jednego obiektu AD', 'one AD object'), domain: tr('jednej domeny', 'one domain') });
export const ops = (): Record<string, string> => ({ eq: '=', ne: '≠', like: tr('pasuje do wzorca (*)', 'matches pattern (*)'), notlike: tr('nie pasuje do wzorca', 'does not match pattern'), contains: tr('zawiera', 'contains'), notcontains: tr('nie zawiera', 'does not contain'), regex: tr('wyrażenie regularne', 'regular expression') });
export const columns = (): Record<string, string> => ({ computer: tr('komputer', 'computer'), channel: tr('dziennik', 'log'), actorName: tr('nazwa wykonawcy', 'actor name'), actorDomain: tr('domena wykonawcy', 'actor domain'), targetName: tr('nazwa celu', 'target name'), targetDomain: tr('domena celu', 'target domain'), memberName: tr('członek (DN)', 'member (DN)'), objectDn: tr('DN obiektu', 'object DN'), objectClass: tr('klasa obiektu', 'object class'), attribute: tr('atrybut', 'attribute'), attributeValue: tr('wartość atrybutu', 'attribute value'), valueChange: tr('zmiana wartości (added/deleted)', 'value change (added/deleted)'), sourceIp: tr('adres IP', 'IP address'), sourceHost: tr('komputer źródłowy', 'source computer'), logonType: tr('typ logowania', 'logon type'), status: tr('kod błędu', 'error code'), data: tr('całe dane eventu', 'whole event data') });

const wellKnown: Record<string, string> = { 'S-1-5-18': 'SYSTEM', 'S-1-5-32-544': 'Administrators', 'S-1-5-32-548': 'Account Operators', 'S-1-5-32-549': 'Server Operators', 'S-1-5-32-550': 'Print Operators', 'S-1-5-32-551': 'Backup Operators', '*-512': 'Domain Admins', '*-517': 'Cert Publishers', '*-518': 'Schema Admins', '*-519': 'Enterprise Admins', '*-520': 'Group Policy Creator Owners', '*-526': 'Key Admins', '*-527': 'Enterprise Key Admins' };
export interface Token { label: string; title: string; values: string[]; known?: Known }
/** SID i DN tego samego obiektu to dla człowieka jedna pozycja z nazwą. */
export function tokens(values: string[], names: KnownMap): Token[] {
  const used = new Set<string>(); const out: Token[] = [];
  for (const v of values) if (names[v]?.dn && v !== names[v].dn) { const k = names[v]; const own = values.filter(x => x === v || x.toLowerCase() === k.dn!.toLowerCase()); own.forEach(x => used.add(x)); out.push({ label: k.name, title: own.length > 1 || !k.dn ? own.join('\n') : `${v}\n${k.dn}`, values: own, known: k }); }
  for (const v of values) if (!used.has(v)) { const k = names[v]; out.push({ label: k?.name ?? wellKnown[v] ?? (/^[A-Za-z]+=.*DC=/i.test(v) ? rdn(v) : v), title: v, values: [v], known: k }); }
  return out;
}

/** Zdarzenia reguły: pary kategoria-akcja, które przejdą przez warunek na kategorię ORAZ akcję. */
const pairKey = (c: string, a: string) => `${c}/${a}`;
export function decodeEvents(m: Pick<Match, 'categories' | 'actions'>): Set<string> {
  const out = new Set<string>(); if (!m.categories.length && !m.actions.length) return out;
  for (const [c, list] of Object.entries(actionsByCategory)) if (!m.categories.length || m.categories.includes(c)) for (const a of list) if (!m.actions.length || m.actions.includes(a)) out.add(pairKey(c, a));
  return out;
}
export function encodeEvents(pairs: Set<string>): Pick<Match, 'categories' | 'actions'> {
  const all = [...pairs].map(p => p.split('/') as [string, string]); const cats = Object.keys(actionsByCategory).filter(c => all.some(p => p[0] === c));
  if (cats.every(c => actionsByCategory[c].every(a => pairs.has(pairKey(c, a))))) return { categories: cats, actions: [] };
  const acts = [...new Set(all.map(p => p[1]))]; const others = Object.keys(actionsByCategory).some(c => !cats.includes(c) && actionsByCategory[c].some(a => acts.includes(a)));
  return { categories: others ? cats : [], actions: acts };
}
/** Wybrane zdarzenia do pokazania: cała kategoria jako jedna pozycja, inaczej pojedyncze akcje. */
export function eventTokens(m: Match): { label: string; pairs: string[] }[] {
  const on = decodeEvents(m); const out: { label: string; pairs: string[] }[] = []; const single = new Map<string, string[]>();
  for (const [c, list] of Object.entries(actionsByCategory)) {
    const mine = list.filter(a => on.has(pairKey(c, a))); if (!mine.length) continue;
    if (mine.length === list.length && !(m.actions.length && list.length === 1)) out.push({ label: tr(`${categories[c]}: wszystkie zdarzenia`, `${categories[c]}: all events`), pairs: list.map(a => pairKey(c, a)) });
    else for (const a of mine) single.set(a, [...(single.get(a) ?? []), pairKey(c, a)]);
  }
  for (const [a, pairs] of single) { const cats = pairs.map(p => p.split('/')[0]); out.push({ label: cats.every(c => c === 'gpo' || c === 'permission') && cats.length === 1 ? actionName({ action: a, category: cats[0] }) : actions[a] ?? a, pairs }); }
  return out;
}
export const isLogon = (m: Match) => { const on = [...decodeEvents(m)]; return on.length > 0 && on.every(p => p.startsWith('logon/')); };
const onlyGroups = (m: Match) => { const on = [...decodeEvents(m)]; return on.length > 0 && on.every(p => p.startsWith('group/')); };
export const roleLabel = (r: Role, m: Match) => (r === 'actor' ? (isLogon(m) ? tr('Kto się loguje', 'Who logs on') : tr('Kto to zrobił', 'Who did it')) : r === 'target' ? (onlyGroups(m) ? tr('Grupa', 'Group') : tr('Czego dotyczy', 'What it affects')) : tr('Kogo dodano lub usunięto', 'Who was added or removed'));

const joined = (x: string[], sep: string) => x.map((v, i) => <span key={i}>{i > 0 && sep}<b>{v}</b></span>);
/** Nazwa z domeną: grupa „Domain Admins” jest w każdej domenie. */
const full = (t: Token) => (t.known?.domain ? `${t.label} (${t.known.domain})` : t.label);
const or = () => tr(' lub ', ' or ');
export function when(t: Threshold | null): ReactNode {
  if (!t) return tr('Alert za każdym razem', 'Alert every time');
  const one = forOne()[t.groupBy] ?? t.groupBy;
  if (t.count === 1) return <>{tr('Jeden alert na ', 'One alert per ')}<b>{t.minutes} min</b>{tr(' dla ', ' for ')}{one}</>;
  return <>{tr('Alert od ', 'Alert from ')}<b>{t.count}</b> {t.distinct ? <>{tr('różnych wartości „', 'distinct values of “')}{groupBys()[t.distinct]}{tr('”', '”')}</> : tr('zdarzeń', 'events')}{tr(' w ciągu ', ' within ')}<b>{t.minutes} min</b>{tr(' dla ', ' for ')}{one}</>;
}
/** Reguła słowami: warunki, które muszą być spełnione wszystkie naraz, i na końcu kiedy powstaje alert. */
export function describe(m: Match, t: Threshold | null, names: KnownMap = {}, domains: string[] = []): ReactNode[] {
  const out: ReactNode[] = []; const ev = eventTokens(m).map(x => x.label);
  if (ev.length) out.push(<>{joined(ev, or())}</>);
  else if (m.categories.length || m.actions.length) out.push(<span className="err small">{tr('Wybrane kategorie i akcje wykluczają się', 'The chosen categories and actions exclude each other')}</span>);
  if (m.eventIds.length) out.push(<>{tr('numer eventu: ', 'event ID: ')}{joined(m.eventIds.map(String), or())}</>);
  if (m.success !== null) out.push(m.success ? tr('tylko udane', 'successful only') : tr('tylko nieudane', 'failed only'));
  if (m.attributes.length) out.push(<>{tr('atrybut: ', 'attribute: ')}{joined(m.attributes.map(a => attr(a)), or())}</>);
  for (const k of ['target', 'member', 'actor'] as const) {
    const s = m[k]; if (!s) continue; const l = roleLabel(k, m).toLowerCase(); const list = (v: string[]) => joined(tokens(v, names).map(full), or());
    if (s.is.length) out.push(<>{l}: {list(s.is)}</>);
    if (s.inGroups.length) out.push(<>{l}{tr(': grupa lub jej członek: ', ': a group or its member: ')}{joined(s.inGroups.map(g => (names[g.sid]?.domain ? `${g.name} (${names[g.sid].domain})` : g.name)), or())}</>);
    if (s.inOus.length) out.push(<>{l}{tr(': w OU ', ': in OU ')}{joined(s.inOus.map(o => rdn(o)), or())}</>);
    if (s.isNot.length) out.push(<>{l}{tr(': z wyjątkiem ', ': except ')}{joined(tokens(s.isNot, names).map(full), ', ')}</>);
    if (s.excludeMachines) out.push(<>{l}{tr(': bez kont komputerów i systemowych', ': no computer or system accounts')}</>);
  }
  if (m.computers.length) out.push(<>{tr('komputer: ', 'computer: ')}{joined(m.computers, or())}</>);
  if (m.onDomainControllers) out.push(tr('tylko na kontrolerach domeny', 'only on domain controllers'));
  if (domains.length) out.push(<>{tr('domena: ', 'domain: ')}{joined(domains, or())}</>);
  for (const f of m.fields) out.push(<>{columns()[f.field] ?? f.field} {ops()[f.op] ?? f.op} <b className="mono">{f.value}</b></>);
  out.push(when(t)); return out;
}
export const Sentence = ({ x }: { x: ReactNode[] }) => <>{x.map((l, i) => <span key={i}>{i > 0 && <span className="muted"> · </span>}{l}</span>)}</>;
export const Lines = ({ x }: { x: ReactNode[] }) => <ul style={{ margin: '4px 0', paddingLeft: 18 }}>{x.map((l, i) => <li key={i}>{l}</li>)}</ul>;

/** Nazwa z warunków, gdy użytkownik nie wpisze własnej. */
export function autoName(r: CustomRule, names: KnownMap, prefix?: string) {
  const m = r.match; const ev = eventTokens(m).map(x => x.label); const short = (x: string[]) => (x.length > 3 ? x.slice(0, 3).join(', ') + '…' : x.join(', '));
  const head = prefix ?? (ev.length === 0 ? (m.eventIds.length ? `Event ${short(m.eventIds.map(String))}` : tr('Zmiana', 'Change')) : ev.length <= 2 ? ev.join(' / ') : isLogon(m) ? tr('Logowanie', 'Logon') : tr('Zmiana', 'Change'));
  const who = [m.target, m.member, m.actor].map(s => (s ? [...tokens(s.is, names).map(x => x.label), ...s.inGroups.map(g => g.name), ...s.inOus.map(o => rdn(o))] : [])).find(x => x.length) ?? [];
  const what = [m.attributes.length ? short(m.attributes) : '', short(who)].filter(Boolean).join(', ');
  return (what ? `${head}: ${what}` : head).slice(0, 120);
}

const dnsOf = (dn: string) => [...dn.matchAll(/(?:^|,)DC=([^,]+)/gi)].map(x => x[1]).join('.');
export type Suggest = { label: string; add: (r: CustomRule) => CustomRule };
export interface Prefill { rule: CustomRule; names: KnownMap; suggest: Suggest[] }
/** Reguła na zdarzenia takie jak to: to samo działanie na tym samym obiekcie. Resztę proponujemy do dodania. */
export function fromEvent(e: EventRow, d: Pick<EventDetail, 'names' | 'gpos'>): Prefill {
  const names: KnownMap = {}; const know = (id: string | null, name: string | null | undefined, dn?: string | null) => { if (id && name) names[id] = { name, dn, domain: dn ? dnsOf(dn) : d.names[id]?.domain }; };
  const nameOf = (sid: string | null, name: string | null) => (sid && d.names[sid]?.name) || name;
  const r = freshRule(); const logon = e.category === 'logon'; const m: Match = { ...r.match, ...encodeEvents(new Set([pairKey(e.category, e.action)])) };
  const actorName = nameOf(e.actorSid, e.actorName); know(e.actorSid, actorName);
  const actor: string[] = e.actorSid ? [e.actorSid] : e.actorName ? [e.actorName] : [];
  const gpo = gpoId(e.objectDn); const targetName = (gpo && d.gpos[gpo]?.name) || (e.objectDn ? rdn(e.objectDn) : nameOf(e.targetSid, e.targetName));
  const target = [e.targetSid, e.objectDn].filter((v): v is string => !!v); if (!target.length && e.targetName) target.push(e.targetName);
  know(e.targetSid, targetName, e.objectDn); know(e.objectDn, targetName, e.objectDn);
  const member = e.memberSid ?? e.memberName; const memberName = nameOf(e.memberSid, rdn(e.memberName) || null); know(member, memberName);
  if (logon) { if (actor.length) m.actor = { ...emptySubject(), is: actor }; } else if (target.length) m.target = { ...emptySubject(), is: target };
  if (e.attribute) m.attributes = [e.attribute];
  if (!e.success) m.success = false;
  const on = (k: Role, v: string[]) => (x: CustomRule): CustomRule => ({ ...x, match: { ...x.match, [k]: { ...(x.match[k] ?? emptySubject()), is: v } } }); const suggest: Suggest[] = [];
  if (!logon && actor.length) suggest.push({ label: tr(`tylko gdy robi to ${actorName ?? actor[0]}`, `only when done by ${actorName ?? actor[0]}`), add: on('actor', actor) });
  if (member) suggest.push({ label: tr(`tylko gdy dotyczy ${memberName ?? member}`, `only when it concerns ${memberName ?? member}`), add: on('member', [member]) });
  if (logon && target.length && (e.action === 'kerberos_service_ticket' || e.action === 'logon_explicit_credentials')) suggest.push({ label: tr(`tylko do ${targetName}`, `only to ${targetName}`), add: on('target', target) });
  if (e.sourceIp && !['-', '::1', '127.0.0.1'].includes(e.sourceIp)) suggest.push({ label: tr(`tylko z adresu ${e.sourceIp}`, `only from ${e.sourceIp}`), add: x => ({ ...x, match: { ...x.match, fields: [...x.match.fields.filter(f => f.field !== 'sourceIp'), { field: 'sourceIp', op: 'eq', value: e.sourceIp! }] } }) });
  suggest.push({ label: tr(`tylko na komputerze ${e.computer.split('.')[0]}`, `only on computer ${e.computer.split('.')[0]}`), add: x => ({ ...x, match: { ...x.match, computers: [e.computer] } }) });
  return { rule: { ...r, match: m, threshold: { count: 1, minutes: 60, groupBy: logon || !target.length ? 'actor' : 'target', distinct: null } }, names, suggest };
}

export type Kind = 'group' | 'user' | 'computer' | 'ou';
export const kinds = (): Record<Kind, string> => ({ group: tr('Grupa', 'Group'), user: tr('Konto', 'Account'), computer: tr('Komputer', 'Computer'), ou: tr('Wszystko w OU', 'Everything in an OU') });
export const kindCategories: Record<Kind, string[]> = { group: ['group', 'directory'], user: ['account', 'directory'], computer: ['computer', 'directory'], ou: ['account', 'group', 'computer', 'directory'] };
/** Punkt startu: gotowe zdarzenia, widoczne wiersze i to, co trzeba uzupełnić. */
export interface Scenario { id: string; title: string; text: string; rows: string[]; need: string[]; needText: string; pick?: string; nested?: boolean; prefix?: string; make: () => Pick<CustomRule, 'severity' | 'match' | 'threshold'> }
const once = (minutes: number, groupBy: string): Threshold => ({ count: 1, minutes, groupBy, distinct: null });
export const scenarios = (): Scenario[] => [
  { id: 'change', title: tr('Zmiana grupy, konta, komputera lub OU', 'Change of a group, account, computer or OU'), text: tr('Każda zmiana wskazanego obiektu: atrybuty, członkowie, nazwa, przeniesienie, usunięcie.', 'Any change of the chosen object: attributes, members, name, move, deletion.'), rows: ['target.is'], need: ['target.is', 'target.inGroups', 'target.inOus'], needText: tr('Wskaż obiekt, który chcesz obserwować.', 'Choose the object to watch.'), nested: true, prefix: tr('Zmiana', 'Change'),
    make: () => ({ severity: 'high', match: { ...emptyMatch(), categories: kindCategories.group }, threshold: once(10, 'target') }) },
  { id: 'member', title: tr('Dodanie lub usunięcie członka grupy', 'Member added to or removed from a group'), text: tr('Na przykład ktoś trafia do grupy z dostępem do VPN albo do serwerów.', 'For example someone joins a group with VPN or server access.'), rows: ['target.is'], need: ['target.is', 'target.inGroups'], needText: tr('Wskaż grupę.', 'Choose a group.'), pick: 'group', nested: true, prefix: tr('Zmiana członków', 'Membership change'),
    make: () => ({ severity: 'high', match: { ...emptyMatch(), actions: ['member_added', 'member_removed'] }, threshold: null }) },
  { id: 'actor', title: tr('Działania wskazanej osoby lub konta', 'Actions of a chosen person or account'), text: tr('Zmiany w AD robione przez konkretne konto, np. dostawcy albo awaryjne.', 'AD changes made by a specific account, e.g. a vendor or break-glass account.'), rows: ['actor.is'], need: ['actor.is', 'actor.inGroups', 'actor.inOus'], needText: tr('Wskaż konto, którego działania chcesz widzieć.', 'Choose the account whose actions you want to see.'), pick: 'user,gmsa', prefix: tr('Zmiany robi', 'Changes made by'),
    make: () => ({ severity: 'medium', match: { ...emptyMatch(), categories: changeCategories }, threshold: once(60, 'actor') }) },
  { id: 'logon', title: tr('Logowanie wskazanego konta', 'Logon of a chosen account'), text: tr('Na przykład konto awaryjne albo usługi, które normalnie się nie loguje.', 'For example a break-glass or service account that normally does not log on.'), rows: ['actor.is'], need: ['actor.is', 'actor.inGroups', 'actor.inOus'], needText: tr('Wskaż konto.', 'Choose an account.'), pick: 'user,gmsa,computer', prefix: tr('Logowanie', 'Logon'),
    make: () => ({ severity: 'high', match: { ...emptyMatch(), actions: ['logon', 'kerberos_tgt', 'ntlm_validation'], success: true }, threshold: once(60, 'actor') }) },
  { id: 'failed', title: tr('Seria nieudanych logowań', 'Series of failed logons'), text: tr('Wiele błędów w krótkim czasie. Podobne reguły są wbudowane; tu ustawisz własny próg albo wskażesz konta.', 'Many failures in a short time. Similar rules are built in; here you set your own threshold or choose accounts.'), rows: ['actor.is'], need: [], needText: '', pick: 'user,gmsa,computer', prefix: tr('Nieudane logowania', 'Failed logons'),
    make: () => ({ severity: 'high', match: { ...emptyMatch(), actions: ['logon_failed', 'kerberos_preauth_failed', 'ntlm_validation', 'kerberos_tgt'], success: false }, threshold: { count: 10, minutes: 10, groupBy: 'actor', distinct: null } }) },
  { id: 'attribute', title: tr('Zmiana konkretnego atrybutu AD', 'Change of a specific AD attribute'), text: tr('Na przykład SPN, skrypt logowania, delegacja albo uprawnienia obiektu.', 'For example SPN, logon script, delegation or object permissions.'), rows: ['attributes'], need: ['attributes'], needText: tr('Wpisz atrybut.', 'Enter an attribute.'), prefix: tr('Zmiana atrybutu', 'Attribute change'),
    make: () => ({ severity: 'medium', match: { ...emptyMatch(), actions: ['object_modified'] }, threshold: once(10, 'target') }) },
];
