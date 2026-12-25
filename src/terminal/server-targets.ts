import { isDesktop } from '../sessions/connection-kinds';
import type { TerminalTabState } from '../types';

export type ConnectedServerTab = Extract<TerminalTabState, { localProfile?: never }> & {
  connectionId: string;
  serverKey: string;
};

export function serverTargetKey(session: TerminalTabState['session']): string {
  return JSON.stringify([session.connectionType ?? 'ssh', session.host.trim().toLowerCase(), session.port]);
}

export function getConnectedServerTabs(tabs: readonly TerminalTabState[]): ConnectedServerTab[] {
  const servers = new Map<string, ConnectedServerTab>();
  for (const tab of tabs) {
    if (tab.localProfile || tab.status !== 'connected' || !tab.connectionId) continue;
    // Commands for servers must not end up in a device at the other end of a cable.
    if (tab.session.connectionType === 'serial' || isDesktop(tab.session.connectionType)) continue;
    const serverKey = serverTargetKey(tab.session);
    const current = servers.get(serverKey);
    // Keep production confirmation when profiles for the same endpoint disagree.
    if (!current || (tab.session.environment === 'prod' && current.session.environment !== 'prod')) {
      servers.set(serverKey, { ...tab, serverKey, connectionId: tab.connectionId });
    }
  }
  return [...servers.values()];
}
