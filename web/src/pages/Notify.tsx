import { useState } from 'react';
import { api, useApi, type Domain, type Health } from '../api';
import { lang, tr } from '../i18n';
import { severities } from '../labels';
import { Drawer, Err, n, Sev, State, Time } from '../ui';

export interface Channel {
  id: string; name: string; type: 'email' | 'webhook' | 'syslog'; enabled: boolean; minSeverity: string; rules: string[]; domains: string[]; language: string; since: string;
  host: string; port: number; transport: string; auth: string; user: string | null; from: string | null; to: string[]; format: string;
}
interface Item { channel: Channel; hasPassword: boolean; hasKey: boolean; urlHint: string | null }
interface Data { channels: Item[]; state: { channel: string; status: string; count: number; last: string; error: string | null }[]; rules: { id: string; title: string }[]; canEdit: boolean }

const base = { id: '', name: '', enabled: true, minSeverity: 'high', rules: [], domains: [], language: lang, since: '0001-01-01T00:00:00Z', host: '', port: 0, transport: '', auth: 'none', user: null, from: null, to: [], format: '' };
const kinds: [Channel['type'], string, string, Partial<Channel>][] = [
  ['email', 'E-mail', tr('Przez Twój serwer poczty (SMTP).', 'Through your mail server (SMTP).'), { port: 587, transport: 'starttls' }],
  ['webhook', tr('Teams, Slack lub webhook', 'Teams, Slack or webhook'), tr('Wiadomość na kanał albo do własnego systemu, po HTTPS.', 'A message to a channel or your own system, over HTTPS.'), { format: 'teams' }],
  ['syslog', 'Syslog / SIEM', tr('Każdy alert jako wpis dla systemu SIEM.', 'Each alert as an entry for a SIEM.'), { port: 6514, transport: 'tls', format: 'rfc5424' }],
];
const formats: Record<string, string> = { generic: 'JSON', teams: 'Microsoft Teams', slack: 'Slack' };
const where = (i: Item) => (i.channel.type === 'webhook' ? `${formats[i.channel.format]} · ${i.urlHint ?? tr('adres do wpisania ponownie', 'address must be entered again')}` : i.channel.type === 'email' ? i.channel.to.join(', ') : `${i.channel.host}:${i.channel.port} · ${i.channel.transport.toUpperCase()} · ${i.channel.format === 'cef' ? 'CEF' : 'RFC 5424'}`);

export function Notify() {
  const r = useApi<Data>('/admin/notify', 30); const d = r.data; const [edit, setEdit] = useState<Item | null>(null); const [adding, setAdding] = useState(false);
  return <State loading={r.loading} error={r.error} empty={d ? false : undefined}>{d && <div style={{ display: 'grid', gap: 18 }}>
    <div className="head"><p className="muted" style={{ maxWidth: 720 }}>{tr('Nowe alerty wychodzą w ciągu minuty. Gdy odbiorca nie odpowiada, panel ponawia przez 24 godziny. Przy wielu alertach naraz e-mail i webhook dostają jedną wiadomość z listą.', 'New alerts go out within a minute. If the recipient does not respond, the panel retries for 24 hours. With many alerts at once, e-mail and webhooks get one message with a list.')}</p>{d.canEdit && <button className="btn primary" onClick={() => setAdding(true)}>{tr('+ Dodaj kanał', '+ Add channel')}</button>}</div>
    <div className="card flush"><State loading={false} empty={!d.channels.length} none={tr('Nie ma żadnego kanału. Alerty widać tylko w panelu.', 'There are no channels. Alerts are visible only in the panel.')}><div className="tw"><table><thead><tr><th>{tr('Kanał', 'Channel')}</th><th>{tr('Dokąd', 'Where')}</th><th>{tr('O czym', 'What')}</th><th>{tr('Stan', 'State')}</th></tr></thead><tbody>
      {d.channels.map(i => { const c = i.channel; const st = (k: string) => d.state.find(s => s.channel === c.id && s.status === k); const wait = st('pending'), sent = st('sent'), lost = st('failed');
        return <tr key={c.id} className="row" tabIndex={0} onClick={() => setEdit(i)} onKeyDown={e => { if (e.key === 'Enter') setEdit(i); }}><td><b>{c.name}</b>{!c.enabled && <> <span className="tag">{tr('wyłączony', 'disabled')}</span></>}</td><td className="wrap">{where(i)}</td>
          <td><Sev s={c.minSeverity} /> {c.minSeverity !== 'critical' && tr('i ważniejsze', 'and above')}<div className="muted small">{c.rules.length ? tr(`reguł: ${c.rules.length}`, `rules: ${c.rules.length}`) : tr('wszystkie reguły', 'all rules')} · {c.domains.length ? c.domains.join(', ') : tr('wszystkie domeny', 'all domains')}</div></td>
          <td>{wait ? <><span className="tag bad">{tr(`czeka: ${n(wait.count)}`, `waiting: ${n(wait.count)}`)}</span><div className="small wrap">{wait.error}</div></> : sent ? <span className="tag ok">{tr('działa', 'working')}</span> : <span className="muted">{tr('jeszcze nic nie wysłano', 'nothing sent yet')}</span>}{sent && <div className="muted small">{tr('wysłano', 'sent')} {n(sent.count)}, {tr('ostatnio', 'last')} <Time t={sent.last} /></div>}{lost && <div className="muted small">{tr(`nie dostarczono: ${n(lost.count)}`, `not delivered: ${n(lost.count)}`)}</div>}</td></tr>; })}
    </tbody></table></div></State></div>
    {!d.canEdit && <p className="muted small">{tr('Zmieniać może tylko grupa administratorów z AD.', 'Only the AD administrators group can change this.')}</p>}
    {adding && <Drawer title={<h2>{tr('Jak powiadamiać?', 'How to notify?')}</h2>} onClose={() => setAdding(false)}><div className="choices">{kinds.map(([type, name, help, def]) => <button key={type} className="choice" onClick={() => { setAdding(false); setEdit({ channel: { ...base, type, ...def }, hasPassword: false, hasKey: false, urlHint: null }); }}><b>{name}</b><span className="muted small">{help}</span></button>)}</div></Drawer>}
    {edit && <Editor key={edit.channel.id || 'new'} item={edit} rules={d.rules} ro={!d.canEdit} onClose={() => setEdit(null)} onDone={() => { setEdit(null); r.reload(); }} />}
  </div>}</State>;
}

function Editor({ item, rules, ro, onClose, onDone }: { item: Item; rules: Data['rules']; ro: boolean; onClose: () => void; onDone: () => void }) {
  const [c, setC] = useState(item.channel); const [to, setTo] = useState(item.channel.to.join(', ')); const [password, setPassword] = useState(''); const [url, setUrl] = useState(''); const [key, setKey] = useState('');
  const [err, setErr] = useState<string>(); const [ok, setOk] = useState(''); const [busy, setBusy] = useState(false); const health = useApi<Health>('/health'); const domains: Domain[] = health.data?.domains ?? [];
  const set = (p: Partial<Channel>) => { setC({ ...c, ...p }); setOk(''); };
  const body = () => ({ channel: { ...c, to: to.split(/[,;\s]+/).filter(Boolean) }, password: password || null, url: url || null, key: key || null });
  const run = (p: Promise<unknown>, done: () => void) => { setErr(undefined); setOk(''); setBusy(true); p.then(() => { setBusy(false); done(); }, e => { setBusy(false); setErr(e.message); }); };
  const flip = (l: string[], v: string) => (l.includes(v) ? l.filter(x => x !== v) : [...l, v]);
  const pick = <T extends string>(k: 'transport' | 'auth' | 'format' | 'language', o: Record<string, string>, label: string) => <label className="field">{label}<select value={c[k]} onChange={e => set({ [k]: e.target.value as T })}>{Object.entries(o).map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>;
  const server = <><label className="field">{tr('Serwer', 'Server')}<input value={c.host} required placeholder={c.type === 'email' ? 'smtp.firma.pl' : 'siem.firma.pl'} onChange={e => set({ host: e.target.value })} /></label><label className="field">Port<input type="number" min={1} max={65535} value={c.port} required onChange={e => set({ port: +e.target.value })} /></label></>;
  return <Drawer onClose={onClose} title={<h2>{item.channel.id ? item.channel.name : tr('Nowy kanał', 'New channel')}</h2>} footer={!ro && <>
    <button className="btn primary" form="notify" disabled={busy}>{tr('Zapisz', 'Save')}</button><button type="button" className="btn" disabled={busy} onClick={() => run(api('/admin/notify/test', 'POST', body()), () => setOk(tr('Wysłano wiadomość testową. Sprawdź, czy doszła.', 'Test message sent. Check that it arrived.')))}>{busy ? tr('Wysyłam…', 'Sending…') : tr('Wyślij próbę', 'Send a test')}</button>
    {item.channel.id && <button type="button" className="btn ghost danger" style={{ marginLeft: 'auto' }} onClick={() => { if (confirm(tr(`Usunąć kanał „${item.channel.name}”?`, `Delete channel “${item.channel.name}”?`))) run(api(`/admin/notify/${item.channel.id}`, 'DELETE'), onDone); }}>{tr('Usuń', 'Delete')}</button>}</>}>
    <form id="notify" onSubmit={e => { e.preventDefault(); run(api('/admin/notify', 'POST', body()), onDone); }}><fieldset disabled={ro} style={{ border: 0, padding: 0, margin: 0, display: 'grid', gap: 18, minWidth: 0 }}>
      <Err e={err} />{ok && <div className="note" role="status">{ok}</div>}
      <label className="field">{tr('Nazwa', 'Name')}<input value={c.name} required maxLength={100} placeholder={c.type === 'email' ? tr('Dyżur IT', 'IT on duty') : ''} onChange={e => set({ name: e.target.value })} /></label>
      <section><h3>{tr('Dokąd', 'Where')}</h3>
        {c.type === 'email' && <><label className="field">{tr('Odbiorcy (po przecinku)', 'Recipients (comma separated)')}<input value={to} required onChange={e => { setTo(e.target.value); setOk(''); }} /></label>
          <div className="frow"><label className="field">{tr('Nadawca', 'Sender')}<input type="email" value={c.from ?? ''} required placeholder="admonitoring@firma.pl" onChange={e => set({ from: e.target.value })} /></label>{server}</div>
          <div className="frow">{pick('transport', { starttls: 'STARTTLS', none: tr('bez szyfrowania', 'no encryption') }, tr('Szyfrowanie', 'Encryption'))}{pick('auth', { none: tr('bez logowania', 'no sign-in'), password: tr('login i hasło', 'user name and password'), service: tr('konto usługi panelu', 'panel service account') }, tr('Logowanie do serwera', 'Server sign-in'))}</div>
          {c.auth === 'password' && <div className="frow"><label className="field">Login<input value={c.user ?? ''} autoComplete="off" onChange={e => set({ user: e.target.value })} /></label><label className="field">{tr('Hasło', 'Password')}<input type="password" autoComplete="new-password" value={password} placeholder={item.hasPassword ? tr('zapisane, wpisz tylko aby zmienić', 'saved, type only to change') : ''} onChange={e => setPassword(e.target.value)} /></label></div>}
          {c.transport === 'none' && <p className="muted small">{tr('Treść alertów pójdzie siecią otwartym tekstem. Wybierz to tylko dla serwera w tej samej, zaufanej sieci.', 'Alert contents will travel over the network in clear text. Use this only for a server in the same trusted network.')}</p>}</>}
        {c.type === 'webhook' && <>{pick('format', { teams: 'Microsoft Teams', slack: 'Slack', generic: tr('własny system (JSON)', 'own system (JSON)') }, tr('Odbiorca', 'Recipient'))}
          <label className="field">{tr('Adres', 'Address')}<input type="password" autoComplete="off" value={url} placeholder={item.urlHint ? `${item.urlHint} (${tr('wpisz tylko aby zmienić', 'type only to change')})` : 'https://'} onChange={e => { setUrl(e.target.value); setOk(''); }} /></label>
          <p className="muted small">{c.format === 'teams' ? tr('W Teams: kanał > Przepływy pracy > „Publikuj na kanale po odebraniu żądania elementu webhook”. Skopiuj adres.', 'In Teams: channel > Workflows > “Post to a channel when a webhook request is received”. Copy the address.') : c.format === 'slack' ? tr('W Slacku: aplikacja z włączonym „Incoming Webhooks”. Skopiuj adres.', 'In Slack: an app with “Incoming Webhooks” enabled. Copy the address.') : tr('POST z listą alertów w JSON. Z kluczem podpis HMAC-SHA256 jest w nagłówku X-ADMonitoring-Signature.', 'POST with a JSON list of alerts. With a key, the HMAC-SHA256 signature is in the X-ADMonitoring-Signature header.')} {tr('Adres jest jak hasło, więc panel go szyfruje i nie pokazuje.', 'The address works like a password, so the panel encrypts and hides it.')}</p>
          {c.format === 'generic' && <label className="field">{tr('Klucz podpisu (nieobowiązkowy)', 'Signing key (optional)')}<input type="password" autoComplete="new-password" value={key} placeholder={item.hasKey ? tr('zapisany', 'saved') : ''} onChange={e => setKey(e.target.value)} /></label>}</>}
        {c.type === 'syslog' && <><div className="frow">{server}</div><div className="frow">{pick('transport', { tls: 'TLS', tcp: 'TCP', udp: 'UDP' }, tr('Transport', 'Transport'))}{pick('format', { rfc5424: 'RFC 5424', cef: 'CEF' }, 'Format')}</div>{c.transport !== 'tls' && <p className="muted small">{tr('Bez TLS treść idzie siecią otwartym tekstem.', 'Without TLS the contents travel in clear text.')}{c.transport === 'udp' && ' ' + tr('UDP nie zgłasza błędów, więc panel nie zauważy, że wpisy nie dochodzą.', 'UDP does not report errors, so the panel will not notice lost entries.')}</p>}</>}
      </section>
      <section><h3>{tr('O czym', 'What')}</h3>
        <label className="field">{tr('Ważność', 'Severity')}<select value={c.minSeverity} onChange={e => set({ minSeverity: e.target.value })}>{['critical', 'high', 'medium', 'low'].map(s => <option key={s} value={s}>{severities[s]}{s === 'critical' ? '' : tr(' i ważniejsze', ' and above')}</option>)}</select></label>
        {domains.length > 1 && <div className="field">{tr('Domeny (żadna zaznaczona: wszystkie)', 'Domains (none selected: all)')}<div className="chips">{domains.map(d => <label key={d.domain} className="check"><input type="checkbox" checked={c.domains.includes(d.domain)} onChange={() => set({ domains: flip(c.domains, d.domain) })} />{d.domain}</label>)}</div></div>}
        <details open={c.rules.length > 0}><summary>{tr('Tylko wybrane reguły', 'Only selected rules')}{c.rules.length > 0 && ` (${c.rules.length})`}</summary><div style={{ display: 'grid', gap: 4, marginTop: 8 }}>{rules.map(x => <label key={x.id} className="check"><input type="checkbox" checked={c.rules.includes(x.id)} onChange={() => set({ rules: flip(c.rules, x.id) })} />{x.title}</label>)}</div></details>
        {pick('language', { pl: 'polski', en: 'English' }, tr('Język wiadomości', 'Message language'))}
      </section>
      <label className="check"><input type="checkbox" checked={c.enabled} onChange={e => set({ enabled: e.target.checked })} />{tr('Kanał włączony', 'Channel enabled')}</label>
    </fieldset></form>
  </Drawer>;
}
