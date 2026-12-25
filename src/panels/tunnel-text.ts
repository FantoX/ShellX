import type { SshTunnel, TunnelStatus } from '../host/types';

const address = (host = '', port = 0): string => `${host.includes(':') ? `[${host}]` : host}:${port}`;

/** Only programs on the same computer can use a tunnel that listens here. */
export const isLoopback = (host: string): boolean =>
  /^(localhost|127(\.\d{1,3}){3}|::1)$/i.test(host.trim());

export const tunnelStart = (tunnel: SshTunnel): string => address(tunnel.listenHost, tunnel.listenPort);
export const tunnelEnd = (tunnel: SshTunnel): string =>
  tunnel.kind === 'dynamic' ? 'any address' : address(tunnel.targetHost, tunnel.targetPort);

/** One sentence that says what the tunnel does. */
export function describeTunnel({ kind }: Pick<SshTunnel, 'kind'>): string {
  switch (kind) {
    case 'local':
      return 'A port on this computer leads to an address that the server can reach.';
    case 'remote':
      return 'A port on the server leads to an address that this computer can reach.';
    case 'dynamic':
      return 'A SOCKS proxy on this computer. Programs that use it reach everything through the server.';
  }
}

export function formatBytes(bytes: number): string {
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let value = bytes;
  let unit = 0;
  while (value >= 1000 && unit < units.length - 1) {
    value /= 1000;
    unit += 1;
  }
  return `${unit === 0 || value >= 100 ? Math.round(value) : value.toFixed(1)} ${units[unit]}`;
}

export function describeTraffic({ connections, totalConnections, sentBytes, receivedBytes }: TunnelStatus): string {
  if (totalConnections === 0) return 'Waiting for connections';
  return `${connections} open, ${totalConnections} in total, ${formatBytes(sentBytes)} sent, ${formatBytes(receivedBytes)} received`;
}
