import type { ImportSource, SaveSessionRequest, SessionProfile } from '../host/types';
import { formatEndpoint } from './connection-kinds';
import type { ShellXSettings } from '../settings/settings-store';

/** Names one session of the list for the checkboxes. */
export const importKey = (source: ImportSource, index: number): string => `${source.app}|${source.place}|${index}`;

type Target = Pick<SessionProfile, 'connectionType' | 'host' | 'port' | 'username'>;
const target = ({ connectionType, host, port, username }: Target): string =>
  [connectionType, host.toLowerCase(), port, username].join('|');

/** Why a session needs no import: ShellX has it, or a program further up the list does. */
export function presentSessions(sources: ImportSource[]): Map<string, string> {
  const earlier = new Map<string, string>();
  const present = new Map<string, string>();
  for (const source of sources) {
    source.sessions.forEach(({ profile, known }, index) => {
      const other = earlier.get(target(profile));
      if (known || other) {
        present.set(importKey(source, index), known ? 'Already in ShellX' : `Same server as in ${other}`);
      }
    });
    source.sessions.forEach(({ profile }) => earlier.set(target(profile), source.app));
  }
  return present;
}

const sessionKeys = (sources: ImportSource[]): string[] =>
  sources.flatMap((source) => source.sessions.map((_, index) => importKey(source, index)));

export function newSessionKeys(sources: ImportSource[]): string[] {
  const present = presentSessions(sources);
  return sessionKeys(sources).filter((key) => !present.has(key));
}

/** Puts the sessions of a file under the list. The choices made above it stay. */
export function addSources(
  sources: ImportSource[],
  chosen: ReadonlySet<string>,
  added: ImportSource[]
): { sources: ImportSource[]; chosen: Set<string> } {
  const others = sources.filter((source) => !added.some(({ place }) => place === source.place));
  const all = [...others, ...added];
  const kept = sessionKeys(others).filter((key) => chosen.has(key));
  const fresh = new Set(sessionKeys(added));
  return { sources: all, chosen: new Set([...kept, ...newSessionKeys(all).filter((key) => fresh.has(key))]) };
}

export function importRequests(
  sources: ImportSource[],
  chosen: ReadonlySet<string>,
  settings: Pick<ShellXSettings, 'keepaliveDefault' | 'keepaliveIntervalSeconds'>
): SaveSessionRequest[] {
  return sources.flatMap((source) =>
    source.sessions
      .filter((_, index) => chosen.has(importKey(source, index)))
      .map(({ profile: { keepAliveEnabled, ...profile }, credentials }) => ({
        profile: {
          ...profile,
          id: '',
          keepAliveEnabled: keepAliveEnabled ?? settings.keepaliveDefault,
          keepAliveIntervalSeconds:
            keepAliveEnabled === null ? settings.keepaliveIntervalSeconds : profile.keepAliveIntervalSeconds
        },
        credentials
      }))
  );
}

export const sessionAddress = (session: Target): string =>
  `${session.username ? `${session.username}@` : ''}${formatEndpoint(session)}`;
