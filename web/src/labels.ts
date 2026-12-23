import type { EventRow, Names } from './api';
import { lang, tr } from './i18n';

/** Słownik w języku panelu: polski albo angielski. */
const pick = <T,>(pl: T, en: T): T => (lang === 'en' ? en : pl);
export const empty = tr('(puste)', '(empty)');

export const categories: Record<string, string> = pick(
  { logon: 'Logowania', account: 'Konta', group: 'Grupy', gpo: 'GPO', permission: 'Uprawnienia', policy: 'Polityki', computer: 'Komputery', directory: 'Obiekty AD', system: 'System' },
  { logon: 'Logons', account: 'Accounts', group: 'Groups', gpo: 'GPO', permission: 'Permissions', policy: 'Policies', computer: 'Computers', directory: 'AD objects', system: 'System' });
/** Stała kolejność = stały kolor kategorii na wszystkich wykresach. */
export const changeCategories = ['account', 'group', 'gpo', 'permission', 'policy', 'computer', 'directory', 'system'];

export const actions: Record<string, string> = pick({
  logon: 'Logowanie', logon_failed: 'Nieudane logowanie', logon_explicit_credentials: 'Użycie innych poświadczeń', kerberos_tgt: 'Bilet Kerberos (TGT)', kerberos_service_ticket: 'Bilet do usługi', kerberos_preauth_failed: 'Błędne hasło (Kerberos)', ntlm_validation: 'Weryfikacja NTLM', session_reconnected: 'Wznowienie sesji', session_disconnected: 'Rozłączenie sesji',
  user_created: 'Utworzenie konta', user_enabled: 'Włączenie konta', password_changed: 'Zmiana hasła', password_reset: 'Reset hasła', user_disabled: 'Wyłączenie konta', user_deleted: 'Usunięcie konta', user_changed: 'Zmiana konta', user_locked: 'Blokada konta', user_unlocked: 'Odblokowanie konta', sid_history_added: 'Dodanie historii SID', sid_history_failed: 'Próba dodania historii SID', admin_acl_set: 'Przywrócenie ACL konta administracyjnego', account_renamed: 'Zmiana nazwy konta', dsrm_password_set: 'Zmiana hasła DSRM',
  group_created: 'Utworzenie grupy', member_added: 'Dodanie do grupy', member_removed: 'Usunięcie z grupy', group_deleted: 'Usunięcie grupy', group_changed: 'Zmiana grupy', group_type_changed: 'Zmiana typu grupy',
  computer_created: 'Utworzenie komputera', computer_changed: 'Zmiana komputera', computer_deleted: 'Usunięcie komputera',
  object_modified: 'Zmiana obiektu', object_created: 'Utworzenie obiektu', object_undeleted: 'Przywrócenie obiektu', object_moved: 'Przeniesienie obiektu', object_deleted: 'Usunięcie obiektu',
  trust_created: 'Utworzenie zaufania', trust_removed: 'Usunięcie zaufania', trust_changed: 'Zmiana zaufania', kerberos_policy_changed: 'Zmiana polityki Kerberos', domain_policy_changed: 'Zmiana polityki domeny', audit_policy_changed: 'Zmiana polityki audytu', user_right_assigned: 'Nadanie prawa użytkownika', user_right_removed: 'Odebranie prawa użytkownika', system_access_granted: 'Nadanie prawa logowania', system_access_removed: 'Odebranie prawa logowania',
  security_log_cleared: 'Wyczyszczenie dziennika Security', log_cleared: 'Wyczyszczenie dziennika', service_installed: 'Instalacja usługi', task_created: 'Utworzenie zadania', task_deleted: 'Usunięcie zadania', task_enabled: 'Włączenie zadania', task_disabled: 'Wyłączenie zadania', task_changed: 'Zmiana zadania',
}, {
  logon: 'Logon', logon_failed: 'Failed logon', logon_explicit_credentials: 'Explicit credentials used', kerberos_tgt: 'Kerberos ticket (TGT)', kerberos_service_ticket: 'Service ticket', kerberos_preauth_failed: 'Wrong password (Kerberos)', ntlm_validation: 'NTLM validation', session_reconnected: 'Session reconnected', session_disconnected: 'Session disconnected',
  user_created: 'Account created', user_enabled: 'Account enabled', password_changed: 'Password changed', password_reset: 'Password reset', user_disabled: 'Account disabled', user_deleted: 'Account deleted', user_changed: 'Account changed', user_locked: 'Account locked', user_unlocked: 'Account unlocked', sid_history_added: 'SID history added', sid_history_failed: 'SID history attempt', admin_acl_set: 'Admin account ACL restored', account_renamed: 'Account renamed', dsrm_password_set: 'DSRM password changed',
  group_created: 'Group created', member_added: 'Member added', member_removed: 'Member removed', group_deleted: 'Group deleted', group_changed: 'Group changed', group_type_changed: 'Group type changed',
  computer_created: 'Computer created', computer_changed: 'Computer changed', computer_deleted: 'Computer deleted',
  object_modified: 'Object modified', object_created: 'Object created', object_undeleted: 'Object restored', object_moved: 'Object moved', object_deleted: 'Object deleted',
  trust_created: 'Trust created', trust_removed: 'Trust removed', trust_changed: 'Trust changed', kerberos_policy_changed: 'Kerberos policy changed', domain_policy_changed: 'Domain policy changed', audit_policy_changed: 'Audit policy changed', user_right_assigned: 'User right assigned', user_right_removed: 'User right removed', system_access_granted: 'Logon right granted', system_access_removed: 'Logon right removed',
  security_log_cleared: 'Security log cleared', log_cleared: 'Event log cleared', service_installed: 'Service installed', task_created: 'Task created', task_deleted: 'Task deleted', task_enabled: 'Task enabled', task_disabled: 'Task disabled', task_changed: 'Task changed',
});
export const actionsByCategory: Record<string, string[]> = {
  logon: ['logon', 'logon_failed', 'logon_explicit_credentials', 'kerberos_tgt', 'kerberos_service_ticket', 'kerberos_preauth_failed', 'ntlm_validation', 'session_reconnected', 'session_disconnected'],
  account: ['user_created', 'user_enabled', 'password_changed', 'password_reset', 'user_disabled', 'user_deleted', 'user_changed', 'user_locked', 'user_unlocked', 'sid_history_added', 'sid_history_failed', 'admin_acl_set', 'account_renamed', 'dsrm_password_set'],
  group: ['group_created', 'member_added', 'member_removed', 'group_deleted', 'group_changed', 'group_type_changed'], computer: ['computer_created', 'computer_changed', 'computer_deleted'],
  gpo: ['object_modified', 'object_created', 'object_deleted', 'object_moved', 'gpo_content'], permission: ['object_modified'], directory: ['object_modified', 'object_created', 'object_undeleted', 'object_moved', 'object_deleted'],
  policy: ['trust_created', 'trust_removed', 'trust_changed', 'kerberos_policy_changed', 'domain_policy_changed', 'audit_policy_changed', 'user_right_assigned', 'user_right_removed', 'system_access_granted', 'system_access_removed'],
  system: ['security_log_cleared', 'log_cleared', 'service_installed', 'task_created', 'task_deleted', 'task_enabled', 'task_disabled', 'task_changed'],
};

const gpoActions: Record<string, string> = pick({ object_modified: 'Zmiana GPO', object_created: 'Utworzenie GPO', object_deleted: 'Usunięcie GPO', object_moved: 'Przeniesienie GPO', gpo_content: 'Zapis treści GPO' }, { object_modified: 'GPO changed', object_created: 'GPO created', object_deleted: 'GPO deleted', object_moved: 'GPO moved', gpo_content: 'GPO content recorded' });
/** Nazwa zdarzenia; dla zmian obiektów zależy od tego, czym jest obiekt. */
export function actionName(e: { action: string; category: string; attribute?: string | null }) {
  if (e.category === 'permission') return tr('Zmiana uprawnień', 'Permissions changed');
  if (e.category === 'gpo') return e.attribute === 'gPLink' || e.attribute === 'gPOptions' ? tr('Zmiana linków GPO', 'GPO links changed') : gpoActions[e.action] ?? e.action;
  return actions[e.action] ?? e.action;
}

export const severities: Record<string, string> = pick({ critical: 'Krytyczny', high: 'Wysoki', medium: 'Średni', low: 'Niski' }, { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' });
export const alertStatuses: Record<string, string> = pick({ open: 'Nowy', in_progress: 'W toku', closed: 'Zamknięty', false_positive: 'Fałszywy alarm' }, { open: 'New', in_progress: 'In progress', closed: 'Closed', false_positive: 'False positive' });
export const roles: Record<string, string> = pick({ viewer: 'Odczyt', auditor: 'Audytor', operator: 'Operator', admin: 'Administrator' }, { viewer: 'Viewer', auditor: 'Auditor', operator: 'Operator', admin: 'Administrator' });
export const roleHelp: Record<string, string> = pick({ viewer: 'przeglądanie i wyszukiwanie', auditor: 'to co Odczyt oraz surowy XML i eksport', operator: 'to co Audytor oraz obsługa alertów', admin: 'wszystko, zawsze we wszystkich domenach' }, { viewer: 'browsing and searching', auditor: 'as Viewer, plus raw XML and export', operator: 'as Auditor, plus alert handling', admin: 'everything, always in all domains' });
export const types: Record<string, string> = pick({ user: 'Użytkownik', computer: 'Komputer', group: 'Grupa', gmsa: 'Konto usługi (gMSA)', gpo: 'GPO', ou: 'Jednostka organizacyjna', domain: 'Domena', builtin: 'Wbudowane' }, { user: 'User', computer: 'Computer', group: 'Group', gmsa: 'Service account (gMSA)', gpo: 'GPO', ou: 'Organizational unit', domain: 'Domain', builtin: 'Built-in' });
export const logonTypes: Record<number, string> = pick({ 0: 'systemowe', 2: 'lokalne (konsola)', 3: 'sieciowe', 4: 'wsadowe', 5: 'usługa', 7: 'odblokowanie', 8: 'sieciowe, hasło jawne', 9: 'inne poświadczenia', 10: 'RDP', 11: 'z pamięci podręcznej', 12: 'RDP z pamięci', 13: 'odblokowanie z pamięci' },
  { 0: 'system', 2: 'interactive (console)', 3: 'network', 4: 'batch', 5: 'service', 7: 'unlock', 8: 'network, cleartext', 9: 'new credentials', 10: 'RDP', 11: 'cached', 12: 'cached RDP', 13: 'cached unlock' });
export const statuses: Record<string, string> = pick({
  '0xc000006a': 'błędne hasło', '0xc0000064': 'nie ma takiego konta', '0xc0000234': 'konto zablokowane', '0xc0000072': 'konto wyłączone', '0xc0000071': 'hasło wygasło', '0xc0000193': 'konto wygasło', '0xc0000070': 'niedozwolona stacja', '0xc000006f': 'niedozwolona pora', '0xc0000224': 'wymagana zmiana hasła', '0xc000015b': 'brak prawa logowania', '0xc0000133': 'różnica czasu', '0xc000006d': 'błędna nazwa lub hasło', '0xc0000413': 'zapora uwierzytelniania', '0xc000006e': 'ograniczenie konta',
  '0x6': 'nie ma takiego konta', '0x12': 'konto wyłączone lub zablokowane', '0x17': 'hasło wygasło', '0x18': 'błędne hasło', '0x25': 'różnica czasu', '0xe': 'nieobsługiwane szyfrowanie', '0x7': 'nieznana usługa', '0x9': 'brak klucza', '0xc': 'ograniczenie logowania', '0x0': 'OK',
}, {
  '0xc000006a': 'wrong password', '0xc0000064': 'no such account', '0xc0000234': 'account locked', '0xc0000072': 'account disabled', '0xc0000071': 'password expired', '0xc0000193': 'account expired', '0xc0000070': 'workstation not allowed', '0xc000006f': 'outside logon hours', '0xc0000224': 'password change required', '0xc000015b': 'logon right missing', '0xc0000133': 'clock skew', '0xc000006d': 'wrong name or password', '0xc0000413': 'authentication firewall', '0xc000006e': 'account restriction',
  '0x6': 'no such account', '0x12': 'account disabled or locked', '0x17': 'password expired', '0x18': 'wrong password', '0x25': 'clock skew', '0xe': 'unsupported encryption', '0x7': 'unknown service', '0x9': 'no key', '0xc': 'logon restriction', '0x0': 'OK',
});
export const risks: Record<string, [string, string]> = pick({
  password_not_required: ['Hasło niewymagane', 'Konto może mieć puste hasło.'], no_preauth: ['Bez preauth Kerberos', 'Hasło można łamać bez logowania (AS-REP roasting).'], unconstrained_delegation: ['Nieograniczona delegacja', 'Komputer lub usługa może działać w imieniu każdego, kto się z nią połączy.'],
  kerberoastable: ['SPN na koncie użytkownika', 'Hasło można łamać offline (Kerberoasting).'], kerberoastable_privileged: ['SPN na koncie uprzywilejowanym', 'Kerberoasting konta z prawami administracyjnymi.'], password_never_expires: ['Hasło nie wygasa', 'Konto jest poza polityką wieku hasła.'],
  old_password: ['Hasło starsze niż rok', 'Dawno niezmieniane hasło.'], inactive: ['Nieaktywne od 90 dni', 'Konto włączone, ale nieużywane.'], sid_history: ['Ma historię SID', 'Konto może działać z uprawnieniami innego, dawnego konta.'], orphaned_admin_count: ['Dawny administrator', 'Konto było w grupie chronionej i nadal ma zablokowane dziedziczenie uprawnień.'],
} as Record<string, [string, string]>, {
  password_not_required: ['Password not required', 'The account may have an empty password.'], no_preauth: ['No Kerberos preauth', 'The password can be cracked without signing in (AS-REP roasting).'], unconstrained_delegation: ['Unconstrained delegation', 'The computer or service can act on behalf of anyone who connects to it.'],
  kerberoastable: ['SPN on a user account', 'The password can be cracked offline (Kerberoasting).'], kerberoastable_privileged: ['SPN on a privileged account', 'Kerberoasting of an account with admin rights.'], password_never_expires: ['Password never expires', 'The account is outside the password age policy.'],
  old_password: ['Password older than a year', 'Password not changed for a long time.'], inactive: ['Inactive for 90 days', 'Enabled but unused account.'], sid_history: ['Has SID history', 'The account may act with the permissions of another, former account.'], orphaned_admin_count: ['Former administrator', 'The account was in a protected group and still has permission inheritance blocked.'],
});
export const auditActions: Record<string, string> = pick({ report_run: 'Utworzenie raportu', report_open: 'Otwarcie raportu', report_sign: 'Podpis raportu', report_save: 'Zapis raportu cyklicznego', report_delete: 'Usunięcie raportu cyklicznego', notify_save: 'Zapis powiadomień', notify_delete: 'Usunięcie powiadomień', notify_test: 'Test powiadomień', login: 'Logowanie', logout: 'Wylogowanie', login_failed: 'Nieudane logowanie', login_denied: 'Odmowa dostępu', login_throttled: 'Zablokowane próby', export: 'Eksport', alert_update: 'Obsługa alertu', rule_custom_save: 'Zapis reguły własnej', rule_custom_delete: 'Usunięcie reguły własnej', assignment_add: 'Nadanie dostępu', assignment_delete: 'Odebranie dostępu', rule_change: 'Zmiana reguły', directory_config: 'Zmiana synchronizacji katalogu', request_create: 'Złożenie wniosku', request_approve: 'Zatwierdzenie wniosku', request_reject: 'Odrzucenie wniosku' },
  { report_run: 'Report created', report_open: 'Report opened', report_sign: 'Report signed', report_save: 'Recurring report saved', report_delete: 'Recurring report deleted', notify_save: 'Notifications saved', notify_delete: 'Notifications deleted', notify_test: 'Notification test', login: 'Sign-in', logout: 'Sign-out', login_failed: 'Failed sign-in', login_denied: 'Access denied', login_throttled: 'Attempts blocked', export: 'Export', alert_update: 'Alert handling', rule_custom_save: 'Custom rule saved', rule_custom_delete: 'Custom rule deleted', assignment_add: 'Access granted', assignment_delete: 'Access revoked', rule_change: 'Rule changed', directory_config: 'Directory synchronization changed', request_create: 'Request submitted', request_approve: 'Request approved', request_reject: 'Request rejected' });
export const maintenanceOps: Record<string, string> = pick({ install: 'Instalacja', migrate: 'Aktualizacja schematu', archive: 'Archiwizacja', retention: 'Polityka i retencja', purge: 'Usuwanie', request: 'Wniosek', expire: 'Wygaśnięcie wniosków' },
  { install: 'Installation', migrate: 'Schema update', archive: 'Archiving', retention: 'Policy and retention', purge: 'Deletion', request: 'Request', expire: 'Requests expired' });
export const attributes: Record<string, string> = pick({ nTSecurityDescriptor: 'Uprawnienia (ACL)', gPLink: 'Podlinkowane GPO', versionNumber: 'Wersja GPO', member: 'Członkowie', userAccountControl: 'Flagi konta', servicePrincipalName: 'SPN', displayName: 'Nazwa wyświetlana', description: 'Opis', sAMAccountName: 'Nazwa logowania', userPrincipalName: 'UPN', accountExpires: 'Wygaśnięcie konta', scriptPath: 'Skrypt logowania', mail: 'E-mail', manager: 'Przełożony', title: 'Stanowisko', department: 'Dział', pwdLastSet: 'Ostatnia zmiana hasła', adminCount: 'Konto chronione', gPCMachineExtensionNames: 'Rozszerzenia GPO (komputer)', gPCUserExtensionNames: 'Rozszerzenia GPO (użytkownik)', gPCFileSysPath: 'Ścieżka GPO w SYSVOL', flags: 'Stan GPO', gPOptions: 'Blokada dziedziczenia GPO' },
  { nTSecurityDescriptor: 'Permissions (ACL)', gPLink: 'Linked GPOs', versionNumber: 'GPO version', member: 'Members', userAccountControl: 'Account flags', servicePrincipalName: 'SPN', displayName: 'Display name', description: 'Description', sAMAccountName: 'Logon name', userPrincipalName: 'UPN', accountExpires: 'Account expires', scriptPath: 'Logon script', mail: 'E-mail', manager: 'Manager', title: 'Job title', department: 'Department', pwdLastSet: 'Password last set', adminCount: 'Protected account', gPCMachineExtensionNames: 'GPO extensions (computer)', gPCUserExtensionNames: 'GPO extensions (user)', gPCFileSysPath: 'GPO path in SYSVOL', flags: 'GPO status', gPOptions: 'GPO inheritance blocked' });
export const attr = (a: string | null) => (a && attributes[a]) || a || '';

const flags: [number, string][] = pick<[number, string][]>(
  [[2, 'wyłączone'], [16, 'zablokowane'], [32, 'hasło niewymagane'], [64, 'nie może zmienić hasła'], [512, 'zwykłe konto'], [4096, 'stacja lub serwer'], [8192, 'kontroler domeny'], [65536, 'hasło nie wygasa'], [262144, 'wymagana karta'], [524288, 'nieograniczona delegacja'], [1048576, 'bez delegacji'], [2097152, 'tylko DES'], [4194304, 'bez preauth'], [8388608, 'hasło wygasło'], [16777216, 'delegacja z przejściem protokołu'], [67108864, 'RODC']],
  [[2, 'disabled'], [16, 'locked'], [32, 'password not required'], [64, 'cannot change password'], [512, 'normal account'], [4096, 'workstation or server'], [8192, 'domain controller'], [65536, 'password never expires'], [262144, 'smart card required'], [524288, 'unconstrained delegation'], [1048576, 'not delegated'], [2097152, 'DES only'], [4194304, 'no preauth'], [8388608, 'password expired'], [16777216, 'protocol transition delegation'], [67108864, 'RODC']]);
export const uacText = (v: number) => flags.filter(([f]) => (v & f) !== 0).map(([, t]) => t).join(', ');
export function linkText(v: string, gpos: Names) {
  const l = [...v.matchAll(/(\{[0-9a-fA-F-]{36}\})[^;\]]*;(\d)/g)].map(m => (gpos[m[1].toUpperCase()]?.name ?? m[1]) + (m[2] === '0' ? '' : m[2] === '1' ? tr(' (wyłączony)', ' (disabled)') : m[2] === '2' ? tr(' (wymuszony)', ' (enforced)') : tr(' (wymuszony, wyłączony)', ' (enforced, disabled)')));
  return l.length ? l.join(', ') : tr('brak', 'none');
}
/** Wartość atrybutu w czytelnej postaci. */
export function value(attribute: string | null, v: string | null, gpos: Names = {}): string {
  if (v === null || v === undefined) return '';
  if (attribute === 'userAccountControl' && /^\d+$/.test(v)) return `${uacText(+v)} (${v})`;
  if (attribute === 'gPLink') return linkText(v, gpos);
  if (attribute === 'accountExpires' && (v === '0' || v.startsWith('92233720'))) return tr('nigdy', 'never');
  if (attribute === 'versionNumber' && /^\d+$/.test(v)) return tr(`komputer ${+v & 0xffff}, użytkownik ${+v >>> 16}`, `computer ${+v & 0xffff}, user ${+v >>> 16}`);
  return v;
}

export const rdn = (dn: string | null) => { if (!dn) return ''; const m = /^[A-Za-z]+=((?:\\.|[^,])*)/.exec(dn); return m ? m[1].replace(/\\(.)/g, '$1') : dn; };
export const gpoId = (dn: string | null) => (dn && /CN=Policies,/i.test(dn) ? /\{[0-9A-Fa-f-]{36}\}/.exec(dn)?.[0].toUpperCase() : undefined);
export const statusText = (s: string | null) => (s ? statuses[s.toLowerCase()] ?? s : '');

/** Czego dotyczy event: nazwa i, jeśli się da, SID lub GUID do przejścia dalej. */
export function subject(e: EventRow, names: Names, gpos: Names): { text: string; id?: string; gpo?: string } {
  const g = gpoId(e.objectDn);
  if (g) return { text: gpos[g]?.name ?? g, gpo: `${e.domain}/${g}` };
  if (e.objectDn) return { text: rdn(e.objectDn), id: e.objectGuid ?? undefined };
  if (e.category === 'logon') return { text: e.action === 'kerberos_service_ticket' || e.action === 'logon_explicit_credentials' ? e.targetName ?? '' : '' };
  if (e.targetSid && names[e.targetSid]) return { text: names[e.targetSid].name, id: e.targetSid };
  return { text: e.targetName ?? '', id: e.targetSid?.startsWith('S-1-5-21') ? e.targetSid : undefined };
}
/** Krótkie dopowiedzenie: co dokładnie się zmieniło. */
export function detail(e: EventRow, names: Names, gpos: Names): string {
  if (e.action === 'member_added' || e.action === 'member_removed') return (e.memberSid && names[e.memberSid]?.name) || rdn(e.memberName) || e.memberSid || '';
  if (e.attribute) return `${attr(e.attribute)}${e.attribute === 'nTSecurityDescriptor' ? '' : `${e.valueChange === 'deleted' ? ' − ' : e.valueChange === 'added' ? ' + ' : ': '}${(value(e.attribute, e.attributeValue, gpos) || empty).slice(0, 120)}`}`;
  if (e.category === 'logon') return e.logonType !== null ? logonTypes[e.logonType] ?? `${tr('typ', 'type')} ${e.logonType}` : '';
  return '';
}
