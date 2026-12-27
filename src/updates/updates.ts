import { useCallback, useEffect, useRef, useState } from 'react';
import type { UpdateCheck } from '../host/types';

const DAY_MS = 24 * 60 * 60 * 1000;
// Asks the clock this often, because a timer of a whole day stops while the computer sleeps.
const TICK_MS = 10 * 60 * 1000;

export interface UpdateState {
  /** What the last check found out. */
  found?: UpdateCheck;
  step: 'idle' | 'checking' | 'downloading' | 'restarting';
  percent: number;
  error: string;
}

export interface Updates {
  state: UpdateState;
  /** Both say whether it worked. The reason is in the state otherwise. */
  check: () => Promise<boolean>;
  /** Does what the button says: downloads the new version, or restarts into it. */
  proceed: () => Promise<boolean>;
}

/** The words on the update button, or nothing while there is no newer version. */
export function updateLabel({ found, step, percent }: UpdateState): string {
  if (!found?.version) return '';
  if (step === 'downloading') return `Downloading ${percent}%`;
  if (step === 'restarting') return 'Restarting...';
  if (!found.installs) return 'Download Update';
  return found.ready ? 'Restart to Update' : 'Update';
}

export function updateStatus({ found, step, error }: UpdateState): string {
  if (step === 'checking') return 'Looking for a newer version...';
  if (error) return error;
  if (!found) return 'ShellX has not looked for a newer version yet.';
  if (!found.version) return `ShellX ${found.current} is the newest version.`;
  if (step === 'restarting') return `ShellX ${found.version} is being installed.`;
  if (step === 'downloading') return `ShellX ${found.version} is being downloaded.`;
  return found.ready
    ? `ShellX ${found.version} is downloaded and ready to install.`
    : `ShellX ${found.version} is available. You have ${found.current}.`;
}

/** Looks for a newer version at the start and once a day, if the settings allow it. */
export function useUpdates(automatic: boolean): Updates {
  const [state, setState] = useState<UpdateState>({ step: 'idle', percent: 0, error: '' });
  const busyRef = useRef(false);
  const checkedAtRef = useRef<number | undefined>(undefined);

  const perform = useCallback(async (step: UpdateState['step'], action: () => Promise<UpdateCheck | undefined>): Promise<boolean> => {
    if (busyRef.current) return true;
    busyRef.current = true;
    setState((current) => ({ ...current, step, percent: 0, error: '' }));
    try {
      const found = await action();
      setState((current) => ({ ...current, found: found ?? current.found, step: 'idle' }));
      return true;
    } catch (error) {
      setState((current) => ({
        ...current,
        // The host prepares a failed installation from the beginning.
        found: step === 'restarting' && current.found ? { ...current.found, ready: false } : current.found,
        step: 'idle',
        error: error instanceof Error ? error.message : String(error)
      }));
      return false;
    } finally {
      busyRef.current = false;
    }
  }, []);

  const check = useCallback(() => perform('checking', async () => {
    const found = await window.shellx.update.check();
    checkedAtRef.current = Date.now();
    return found;
  }), [perform]);

  const { found } = state;
  const proceed = useCallback(async (): Promise<boolean> => {
    if (!found?.version) return true;
    if (!found.installs) {
      return perform('idle', async () => {
        const address = `https://github.com/FantoX/ShellX/releases/tag/v${found.version}`;
        const result = await window.shellx.shell.openTrustedExternalUrl(address);
        if (!result.success) throw new Error(result.error ?? 'Could not open the download page.');
        return undefined;
      });
    }
    if (found.ready) {
      return perform('restarting', async () => {
        await window.shellx.update.install();
        return undefined;
      });
    }
    return perform('downloading', async () => {
      await window.shellx.update.download();
      return { ...found, ready: true };
    });
  }, [found, perform]);

  useEffect(() => window.shellx.update.onProgress((percent) => setState((current) => ({ ...current, percent }))), []);

  useEffect(() => {
    if (!automatic) return undefined;
    // A failed check is tried again at the next tick, for example after a start without internet.
    const look = (): void => {
      if (checkedAtRef.current === undefined || Math.abs(Date.now() - checkedAtRef.current) >= DAY_MS) void check();
    };
    look();
    const timer = window.setInterval(look, TICK_MS);
    return () => window.clearInterval(timer);
  }, [automatic, check]);

  return { state, check, proceed };
}
