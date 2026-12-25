import type { CommandUsage, SnippetCommand } from '../types';

const ignoredCommandBases = new Set([
  'cd',
  'clear',
  'cp',
  'echo',
  'exit',
  'history',
  'logout',
  'ls',
  'mkdir',
  'mv',
  'nano',
  'pwd',
  'touch',
  'vi',
  'vim'
]);

const trackableCommandBases = new Set([
  'awk',
  'cat',
  'crontab',
  'curl',
  'df',
  'docker',
  'du',
  'find',
  'free',
  'grep',
  'hostnamectl',
  'ip',
  'journalctl',
  'kubectl',
  'last',
  'lsof',
  'netstat',
  'ps',
  'sed',
  'ss',
  'systemctl',
  'tail',
  'top',
  'uname',
  'uptime',
  'who'
]);

const sensitivePatterns = [
  /(^|\s)(passwd|su|sudo\s+passwd)(\s|$)/i,
  /\b(password|passwd|secret|token|api[_-]?key|authorization|bearer)\b/i,
  /\bsshpass\b/i,
  /\b(mysql|psql|redis-cli)\b.*\s-p\S+/i,
  /\b(private[_-]?key|id_rsa|id_ed25519)\b/i
];

const destructivePatterns = [
  /\brm\s+(-[^\s]*r[^\s]*f|-rf|-fr)\b/i,
  /\bmkfs\b/i,
  /\bdd\s+if=/i,
  /\b(shutdown|reboot|halt|poweroff)\b/i,
  /\bkubectl\s+delete\b/i,
  /\bdocker\s+(system\s+prune|rm|rmi)\b/i,
  /\bDROP\s+DATABASE\b/i
];

export const defaultSnippetCommands: SnippetCommand[] = [
  {
    id: 'disk-filesystems',
    scope: 'Monitoring',
    name: 'Disk usage by filesystem',
    command: 'df -hT',
    category: 'System'
  },
  {
    id: 'disk-var-heavy',
    scope: 'Monitoring',
    name: 'Largest /var folders',
    command: 'sudo du -xhd1 /var 2>/dev/null | sort -h',
    category: 'Disk'
  },
  {
    id: 'memory-uptime',
    scope: 'Monitoring',
    name: 'Memory and uptime',
    command: 'free -h && uptime',
    category: 'System'
  },
  {
    id: 'top-memory',
    scope: 'Monitoring',
    name: 'Top memory processes',
    command: 'ps aux --sort=-%mem | head -15',
    category: 'Process'
  },
  {
    id: 'top-cpu',
    scope: 'Monitoring',
    name: 'CPU snapshot',
    command: 'top -b -n 1 | head -40',
    category: 'Process'
  },
  {
    id: 'failed-services',
    scope: 'Audit',
    name: 'Failed systemd units',
    command: 'systemctl --failed --no-pager',
    category: 'Services'
  },
  {
    id: 'service-running',
    scope: 'Audit',
    name: 'Running services',
    command: 'systemctl list-units --type=service --state=running --no-pager | head -80',
    category: 'Services'
  },
  {
    id: 'recent-errors',
    scope: 'Logs',
    name: 'Recent priority errors',
    command: 'journalctl -p err..alert -n 120 --no-pager',
    category: 'Logs'
  },
  {
    id: 'journal-explain',
    scope: 'Logs',
    name: 'Latest journal context',
    command: 'journalctl -xe --no-pager | tail -120',
    category: 'Logs'
  },
  {
    id: 'listening-ports',
    scope: 'Network',
    name: 'Listening TCP/UDP ports',
    command: 'ss -tulpn',
    category: 'Network'
  },
  {
    id: 'network-addresses',
    scope: 'Network',
    name: 'IP address summary',
    command: 'ip -br addr',
    category: 'Network'
  },
  {
    id: 'login-history',
    scope: 'Audit',
    name: 'Recent login history',
    command: 'last -a | head -25',
    category: 'Audit'
  },
  {
    id: 'active-users',
    scope: 'Audit',
    name: 'Active users',
    command: 'who -a',
    category: 'Audit'
  },
  {
    id: 'auth-failures',
    scope: 'Audit',
    name: 'SSH auth failures',
    command: 'grep -R "Failed password\\|Accepted password\\|sudo:" /var/log/auth.log* 2>/dev/null | tail -80',
    category: 'Audit'
  },
  {
    id: 'docker-containers',
    scope: 'Containers',
    name: 'Container status table',
    command: 'docker ps --format "table {{.Names}}\\t{{.Status}}\\t{{.Ports}}"',
    category: 'Containers'
  },
  {
    id: 'docker-stats',
    scope: 'Containers',
    name: 'Container resource snapshot',
    command: 'docker stats --no-stream',
    category: 'Containers'
  },
  {
    id: 'cron-inventory',
    scope: 'Audit',
    name: 'Cron inventory',
    command: 'crontab -l; sudo ls -la /etc/cron.d /etc/cron.daily',
    category: 'Audit'
  },
  {
    id: 'kernel-os',
    scope: 'Inventory',
    name: 'Kernel and OS release',
    command: 'uname -a && cat /etc/os-release',
    category: 'System'
  }
];

export const snippetCategories = [
  'All',
  'System',
  'Disk',
  'Process',
  'Services',
  'Logs',
  'Network',
  'Audit',
  'Containers',
  'Custom'
] as const;

export function isTrackableFrequentCommand(command: string): boolean {
  const normalized = normalizeCommand(command);
  if (normalized.length < 8 || normalized.length > 260) {
    return false;
  }

  if (sensitivePatterns.some((pattern) => pattern.test(normalized))) {
    return false;
  }

  if (isPotentiallyDestructive(normalized)) {
    return false;
  }

  const base = commandBase(normalized);
  if (!base || ignoredCommandBases.has(base)) {
    return false;
  }

  if (!trackableCommandBases.has(base)) {
    return false;
  }

  return /[\s|&;/>-]/.test(normalized);
}

export function isPotentiallyDestructive(command: string): boolean {
  return destructivePatterns.some((pattern) => pattern.test(command));
}

export function normalizeCommand(command: string): string {
  return command.replace(/\s+/g, ' ').trim();
}

export function upsertCommandUsage(current: CommandUsage[], command: string): CommandUsage[] {
  const normalized = normalizeCommand(command);
  if (!isTrackableFrequentCommand(normalized)) {
    return current;
  }

  const now = new Date().toISOString();
  const existing = current.find((item) => item.command === normalized);
  const next = existing
    ? current.map((item) =>
        item.command === normalized
          ? { ...item, count: item.count + 1, lastUsedAt: now }
          : item
      )
    : [...current, { command: normalized, count: 1, lastUsedAt: now }];

  return next
    .sort((left, right) => right.count - left.count || right.lastUsedAt.localeCompare(left.lastUsedAt))
    .slice(0, 10);
}

function commandBase(command: string): string | undefined {
  const parts = command.split(/\s+/);
  if (parts[0] === 'sudo') {
    return parts[1];
  }

  return parts[0];
}
