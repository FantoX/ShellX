import { useEffect, useRef, useState } from 'react';
import { ArrowDownToLine, Pause, Play, Upload, X } from 'lucide-react';

export interface LocalTransferDraft {
  connectionId: string;
  connectionLabel: string;
  type: 'upload' | 'download';
  filename: string;
  remotePath: string;
  localPath: string;
}

interface LocalTransfer extends LocalTransferDraft {
  id: string;
  status: 'pending' | 'active' | 'paused';
  progress: number;
  transferredBytes?: number;
  totalBytes?: number;
  speedBytesPerSecond?: number;
  pausedFrom?: 'pending' | 'active';
}

export function useLocalSftpTransfers(onTransferError: (message: string) => void) {
  const [queue, setQueue] = useState<LocalTransfer[]>([]);
  const runningConnections = useRef(new Set<string>());
  const cancelledIds = useRef(new Set<string>());

  useEffect(() => window.shellx.sftp.onProgress((event) => {
    if (event.type === 'relay' || event.status === 'completed' || event.status === 'error') return;
    const status = event.status === 'progress' ? 'active' : 'paused';
    setQueue((current) => current.map((item) => {
      if (item.id !== event.id) return item;
      return {
        ...item,
        status,
        pausedFrom: status === 'paused' ? 'active' : undefined,
        progress: event.totalBytes > 0
          ? Math.min(99, Math.round(event.transferredBytes / event.totalBytes * 100)) : item.progress,
        transferredBytes: event.transferredBytes,
        totalBytes: event.totalBytes,
        speedBytesPerSecond: event.bytesPerSecond
      };
    }));
  }), []);

  useEffect(() => {
    for (const item of queue) {
      if (item.status !== 'pending' || runningConnections.current.has(item.connectionId)) continue;
      runningConnections.current.add(item.connectionId);
      setQueue((current) => current.map((entry) => entry.id === item.id ? { ...entry, status: 'active' } : entry));
      const sftp = window.shellx.sftp;
      const promise = item.type === 'upload'
        ? sftp.upload(item.connectionId, item.localPath, item.remotePath, item.id)
        : sftp.download(item.connectionId, item.remotePath, item.localPath, item.id);
      const finish = (error?: string): void => {
        runningConnections.current.delete(item.connectionId);
        const cancelled = cancelledIds.current.delete(item.id);
        if (error && !cancelled) onTransferError(`SFTP ${item.type} failed for ${item.filename} (${item.connectionLabel}). ${error}`);
        setQueue((current) => current.filter((entry) => entry.id !== item.id));
      };
      void promise.then(() => finish(), (error: unknown) => finish(error instanceof Error ? error.message : 'SFTP transfer failed.'));
    }
  }, [onTransferError, queue]);

  const enqueue = (draft: LocalTransferDraft): void => {
    const id = crypto.randomUUID();
    setQueue((current) => [...current, { ...draft, id, status: 'pending', progress: 0 }]);
  };

  const pause = (transfer: LocalTransfer): void => {
    if (transfer.status === 'pending') {
      setQueue((current) => current.map((item) => item.id === transfer.id && item.status === 'pending'
        ? { ...item, status: 'paused', pausedFrom: 'pending' } : item));
    } else if (transfer.status === 'active') {
      void window.shellx.sftp.pauseTransfer(transfer.id).catch(() => undefined);
    }
  };

  const resume = (transfer: LocalTransfer): void => {
    if (transfer.pausedFrom === 'pending') {
      setQueue((current) => current.map((item) => item.id === transfer.id && item.status === 'paused'
        ? { ...item, status: 'pending', pausedFrom: undefined } : item));
    } else {
      void window.shellx.sftp.resumeTransfer(transfer.id).catch(() => undefined);
    }
  };

  const cancel = async (transfer: LocalTransfer): Promise<void> => {
    if (transfer.status === 'active' || transfer.pausedFrom === 'active') {
      cancelledIds.current.add(transfer.id);
      if (!(await window.shellx.sftp.cancelTransfer(transfer.id).catch(() => false))) {
        cancelledIds.current.delete(transfer.id);
        return;
      }
    }
    setQueue((current) => current.filter((item) => item.id !== transfer.id));
  };

  return { queue, enqueue, pause, resume, cancel };
}

export function LocalTransferRows({ transfers, formatBytes, formatEta }: {
  transfers: ReturnType<typeof useLocalSftpTransfers>;
  formatBytes: (bytes?: number) => string;
  formatEta: (total?: number, transferred?: number, speed?: number) => string;
}): JSX.Element {
  return (
    <>
      {transfers.queue.map((item) => {
        const uploading = item.type === 'upload';
        const route = uploading ? `Local → ${item.connectionLabel}` : `${item.connectionLabel} → Local`;
        const eta = item.status === 'active' ? formatEta(item.totalBytes, item.transferredBytes, item.speedBytesPerSecond) : '';
        return (
          <div key={item.id} className={`transfer-row is-${item.status}`}>
            <div className="transfer-row-main">
              <span className="transfer-row-icon">{uploading ? <Upload size={12} /> : <ArrowDownToLine size={12} />}</span>
              <span className="transfer-row-name" title={item.remotePath}>{item.filename}</span>
              <span className="transfer-row-percent">{item.progress}%</span>
              {(item.status === 'pending' || item.status === 'active') && (
                <button type="button" className="transfer-row-action" title="Pause transfer" aria-label={`Pause ${item.filename}`} onClick={() => transfers.pause(item)}><Pause size={12} /></button>
              )}
              {item.status === 'paused' && (
                <button type="button" className="transfer-row-action" title="Resume transfer" aria-label={`Resume ${item.filename}`} onClick={() => transfers.resume(item)}><Play size={12} /></button>
              )}
              <button type="button" className="transfer-row-action" title="Cancel transfer" aria-label={`Cancel ${item.filename}`} onClick={() => void transfers.cancel(item)}><X size={12} /></button>
            </div>
            <div className="transfer-row-meta">
              <span>{item.status}</span>
              <span>{route}</span>
              <span>{formatBytes(item.transferredBytes)}{item.totalBytes !== undefined ? ` / ${formatBytes(item.totalBytes)}` : ''}</span>
              {item.speedBytesPerSecond && item.status === 'active' ? <span>{formatBytes(item.speedBytesPerSecond)}/s</span> : null}
              {eta && <span>{eta}</span>}
            </div>
            <div className="transfer-progress-track" role="progressbar" aria-label={item.filename} aria-valuenow={item.progress}>
              <span style={{ width: `${item.progress}%` }} />
            </div>
          </div>
        );
      })}
    </>
  );
}
