const outputLineLimit = 10_000;
const replayLengthLimit = 260_000;

class ConnectionHistory {
  private raw = '';
  private completed: string[] = [];
  private partial = '';

  append(data: string): void {
    const plain = stripAnsi(data);
    const replay = this.raw + data;
    this.raw = replay.length > replayLengthLimit ? replay.slice(-replayLengthLimit) : replay;
    if (!plain.includes('\r') && !plain.includes('\n')) {
      this.partial += plain;
      return;
    }

    const pieces = plain.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
    this.partial += pieces.shift() ?? '';
    for (const piece of pieces) {
      this.completed.push(this.partial);
      this.partial = piece;
    }
    if (this.completed.length > outputLineLimit) {
      this.completed = this.completed.slice(-outputLineLimit);
    }
  }

  replay(): string {
    return this.raw;
  }

  lines(limit: number): string[] {
    if (limit === 0) return [];
    const take = limit - Number(Boolean(this.partial));
    const completed = this.completed.slice(Math.max(0, this.completed.length - take));
    if (this.partial) completed.push(this.partial);
    return completed;
  }
}

export class TerminalHistory {
  private readonly connections = new Map<string, {
    tabId: string;
    sessionId: string;
    history?: ConnectionHistory;
    lastDataAt?: number;
  }>();

  open(tabId: string, sessionId: string, connectionId: string): void {
    for (const [id, connection] of this.connections) {
      if (connection.tabId === tabId && id !== connectionId) this.close(id);
    }
    if (!this.connections.has(connectionId)) this.connections.set(connectionId, { tabId, sessionId });
  }

  append(connectionId: string, data: string): boolean {
    const connection = this.connections.get(connectionId);
    if (!connection) return false;
    connection.lastDataAt = Date.now();
    connection.history ??= new ConnectionHistory();
    connection.history.append(data);
    return true;
  }

  replay(connectionId: string): string {
    return this.connections.get(connectionId)?.history?.replay() ?? '';
  }

  lines(connectionId: string, limit = outputLineLimit + 1): string[] | undefined {
    return this.connections.get(connectionId)?.history?.lines(limit);
  }

  lastDataAt(connectionId: string): number {
    return this.connections.get(connectionId)?.lastDataAt ?? 0;
  }

  close(connectionId: string): void {
    this.connections.delete(connectionId);
  }

  closeSession(sessionId: string): void {
    for (const [id, connection] of this.connections) {
      if (connection.sessionId === sessionId) this.close(id);
    }
  }

  clear(): void {
    this.connections.clear();
  }
}

function stripAnsi(value: string): string {
  if (!value.includes('\u001b')) return value;
  return value
    .replace(/\u001b\[[0-?]*[ -/]*[@-~]/g, '')
    .replace(/\u001b\][^\u0007]*(?:\u0007|\u001b\\)/g, '')
    .replace(/\u001b[PX^_][\s\S]*?\u001b\\/g, '')
    .replace(/\u001b[@-_]/g, '');
}
