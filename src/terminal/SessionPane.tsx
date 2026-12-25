import { DesktopPane } from '../desktop/DesktopPane';
import { isDesktop } from '../sessions/connection-kinds';
import { TerminalPane, type TerminalPaneProps } from './TerminalPane';

/** One tab: a terminal, or the screen of another computer. */
export function SessionPane(props: TerminalPaneProps): JSX.Element {
  return isDesktop(props.tab.session.connectionType) ? <DesktopPane {...props} /> : <TerminalPane {...props} />;
}
