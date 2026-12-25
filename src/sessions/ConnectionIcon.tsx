import { Cable, Monitor, TerminalSquare } from 'lucide-react';
import type { TerminalTabState } from '../types';
import { isDesktop } from './connection-kinds';

/** Shows at a glance whether a session is a terminal, a serial port or a remote desktop. */
export function ConnectionIcon({ type, size }: { type?: TerminalTabState['session']['connectionType']; size: number }): JSX.Element {
  const Icon = isDesktop(type) ? Monitor : type === 'serial' ? Cable : TerminalSquare;
  return <Icon size={size} aria-hidden="true" />;
}
