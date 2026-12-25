import type { ConnectionType, SerialSettings, SessionProfile } from '../host/types';

type AnyType = ConnectionType | 'local';

const kinds: Record<ConnectionType, { label: string; port: number }> = {
  ssh: { label: 'SSH', port: 22 },
  telnet: { label: 'Telnet', port: 23 },
  raw: { label: 'Raw TCP', port: 23 },
  serial: { label: 'Serial', port: 0 },
  rdp: { label: 'RDP', port: 3389 },
  vnc: { label: 'VNC', port: 5900 }
};

export const connectionLabel = (type: AnyType = 'ssh'): string => (type === 'local' ? 'Local' : kinds[type].label);
export const defaultPort = (type: ConnectionType): number => kinds[type].port;

/** These show the screen of the other computer and not a terminal. */
export const isDesktop = (type: AnyType = 'ssh'): type is 'rdp' | 'vnc' => type === 'rdp' || type === 'vnc';

export const asksForUsername = (type: AnyType = 'ssh'): boolean => type === 'ssh' || type === 'rdp';

/** Whether a lost connection can be opened again without asking the user for anything. */
export const comesBack = ({ connectionType, hasStoredCredentials }: Pick<SessionProfile, 'connectionType' | 'hasStoredCredentials'>): boolean =>
  // A VNC server without a password needs none, and a serial port never does.
  Boolean(hasStoredCredentials) || connectionType === 'serial' || connectionType === 'vnc';

/** Where a session leads, without the port if it is the usual one. */
export function formatEndpoint(session: Pick<SessionProfile, 'host' | 'port'> & { connectionType?: AnyType }): string {
  const type = session.connectionType ?? 'ssh';
  if (type === 'serial' || type === 'local') return session.host;
  // Raw connections have no usual port.
  return type !== 'raw' && session.port === defaultPort(type) ? session.host : `${session.host}:${session.port}`;
}

export const defaultSerial: SerialSettings = {
  baudRate: 9600, dataBits: 8, stopBits: 1, parity: 'none', flowControl: 'none'
};

/** The usual short form, for example "115200 8N1". */
export function formatSerial(settings: SerialSettings = defaultSerial): string {
  const { baudRate, dataBits, stopBits, parity } = settings;
  return `${baudRate} ${dataBits}${parity[0].toUpperCase()}${stopBits}`;
}
