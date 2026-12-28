import { useCallback, useEffect, useRef, useState } from 'react';
import { lang, tr } from './i18n';

export interface Me { sid: string; name: string; displayName: string; isAdmin: boolean; isRootAdmin: boolean; files: boolean; levels: Record<string, number>; version: string }
export interface EventRow {
  id: number; time: string; computer: string; domain: string; channel: string; recordId: number; eventId: number; category: string; action: string; success: boolean;
  actorSid: string | null; actorSidSource: string | null; actorName: string | null; actorDomain: string | null; actorLogonId: string | null;
  targetSid: string | null; targetName: string | null; targetDomain: string | null; memberSid: string | null; memberName: string | null;
  objectDn: string | null; objectClass: string | null; objectGuid: string | null; attribute: string | null; attributeValue: string | null; valueChange: string | null; correlationId: string | null;
  sourceIp: string | null; sourceHost: string | null; logonType: number | null; status: string | null;
}
export interface EventFull extends EventRow { data: string; xml: string; receivedAt: string }
export interface NameInfo { name: string; domain: string | null; type: string | null; guid: string | null; deleted: boolean }
export type Names = Record<string, NameInfo>;
export interface Origin { eventId: number; ip: string | null; host: string | null; logonType: number | null; time: string; logonEventId: number }
export interface EventPage { rows: EventRow[]; next: string | null; names: Names; gpos: Names; origins: Origin[] }
export interface Change { attribute: string; objectDn: string | null; before: string[]; after: string[] }
export interface AceChange { added: boolean; allow: boolean; trustee: string; rights: string; inherited: boolean; critical: boolean }
export interface EventDetail { event: EventFull; canSeeRaw: boolean; message: string | null; related: EventRow[]; changes: Change[]; acl: AceChange[]; origin: Origin | null; names: Names; gpos: Names }
export interface Bucket { time: string; key: string; count: number }
export interface GroupCount { key: string | null; label: string | null; count: number; first: string; last: string }
export interface Top { rows: GroupCount[]; names: Names; gpos: Names }
export interface DirRow {
  guid: string; domain: string; type: string; sid: string | null; samName: string | null; name: string; upn: string | null; dn: string; enabled: boolean | null; uac: number | null; adminCount: boolean;
  createdAt: string | null; changedAt: string | null; passwordSetAt: string | null; lastLogonAt: string | null; expiresAt: string | null; firstSeen: string; deletedAt: string | null; data: string;
}
export interface Membership { guid: string; name: string; sid: string | null; domain: string; privileged: boolean; direct: boolean }
export interface Identity { object: DirRow | null; sid: string | null; wellKnown: string | null; names: { name: string; domain: string | null; first: string; last: string; count: number }[]; groups: Membership[]; members: DirRow[]; risks: string[]; privileged: boolean }
export interface Domain { domain: string; netbios: string; sid: string; syncedAt: string; objectCount: number; data: string }
export interface Alert {
  id: string; rule: string; severity: string; domain: string; title: string; details: string; subjectSid: string | null; subjectName: string | null;
  firstEvent: string; lastEvent: string; eventCount: number; query: string; status: string; assignedTo: string | null; createdAt: string; updatedAt: string;
}
export interface AlertCount { rule: string; severity: string; count: number }
export interface Rule { id: string; severity: string; title: string; description: string; thresholdLabel: string | null; defaultThreshold: number; defaultMinutes: number }
export interface Agent { agent: string; version: string; sentAt: string; position: number; lastEventTime: string | null; queuedBatches: number; queuedBytes: number; missingEvents: number; rejectedEvents: number; certificateExpires: string | null }
export interface Health { agents: Agent[]; sources: { computer: string; lastSeen: string; lastEventTime: string }[]; domains: Domain[] }

export type Params = Record<string, string | number | boolean | null | undefined | (string | number)[]>;
export function qs(p: Params): string {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(p)) if (v !== null && v !== undefined && v !== '' && !(Array.isArray(v) && v.length === 0)) u.set(k, Array.isArray(v) ? v.join(',') : String(v));
  const s = u.toString(); return s ? '?' + s : '';
}

export class ApiError extends Error { constructor(public status: number, message: string) { super(message); } }
let onSignedOut: () => void = () => {};
export const setSignedOut = (f: () => void) => { onSignedOut = f; };

export async function api<T>(path: string, method = 'GET', body?: unknown, signal?: AbortSignal): Promise<T> {
  const r = await fetch('/api' + path, { method, signal, credentials: 'same-origin', headers: { 'X-ADMonitoring': '1', 'X-Lang': lang, ...(body === undefined ? {} : { 'Content-Type': 'application/json' }) }, body: body === undefined ? undefined : JSON.stringify(body) });
  if (r.ok) return (r.status === 204 ? undefined : await r.json()) as T;
  let m = r.status === 403 ? tr('Brak uprawnień.', 'Access denied.') : r.status === 503 ? tr('Serwer uruchamia się albo baza jest niedostępna.', 'The server is starting or the database is unavailable.') : `${tr('Błąd serwera', 'Server error')} (${r.status}).`;
  try { const j = await r.json(); if (j.error) m = j.error; } catch { /* odpowiedź bez treści */ }
  if (r.status === 401 && !path.startsWith('/auth/')) onSignedOut();
  throw new ApiError(r.status, m);
}

/** Pobiera dane i odświeża je po zmianie adresu. Poprzednie dane zostają na ekranie do czasu nowych. */
export function useApi<T>(path: string | null, everySeconds = 0) {
  const [s, set] = useState<{ data?: T; error?: string; loading: boolean; path: string | null }>({ loading: !!path, path });
  const [n, setN] = useState(0); const first = useRef(true);
  useEffect(() => {
    if (!path) { set({ loading: false, path }); return; }
    const c = new AbortController();
    set(o => ({ ...o, loading: true }));
    api<T>(path, 'GET', undefined, c.signal).then(data => set({ data, loading: false, path }), e => { if (!c.signal.aborted) set(o => ({ ...o, error: (e as Error).message, loading: false, path })); });
    first.current = false;
    return () => c.abort();
  }, [path, n]);
  useEffect(() => { if (!everySeconds) return; const t = setInterval(() => { if (!document.hidden) setN(x => x + 1); }, everySeconds * 1000); return () => clearInterval(t); }, [everySeconds]);
  return { ...s, stale: s.path !== path, reload: useCallback(() => setN(x => x + 1), []) };
}
