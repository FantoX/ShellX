import { useEffect, useId, useMemo, useState } from 'react';
import { ChevronDown, Edit2, Import, Plus, Search, Server, Star, TerminalSquare, Trash2, Wifi } from 'lucide-react';
import { ConnectionIcon } from './ConnectionIcon';
import type { SessionProfile } from '../host/types';
import type { MouseEvent as ReactMouseEvent } from 'react';
import type { SidebarGroup } from '../types';

type SessionListMode = 'sessions' | 'favorites' | 'recents';

interface SessionExplorerProps {
  sessions: SessionProfile[];
  activeSessionId?: string;
  recentSessionIds: string[];
  onOpenSession: (session: SessionProfile) => void;
  onEditSession: (session: SessionProfile) => void;
  onDeleteSession: (sessionId: string) => void;
  onToggleFavorite: (sessionId: string) => void;
  onNewSession: () => void;
  onImportSessions: () => void;
}

export function SessionExplorer({
  sessions,
  activeSessionId,
  recentSessionIds,
  onOpenSession,
  onEditSession,
  onDeleteSession,
  onToggleFavorite,
  onNewSession,
  onImportSessions
}: SessionExplorerProps): JSX.Element {
  const [listMode, setListMode] = useState<SessionListMode>('sessions');
  const [query, setQuery] = useState('');
  const [collapsedGroups, setCollapsedGroups] = useState(() => new Set<string>());
  const [collapsedSearchGroups, setCollapsedSearchGroups] = useState(() => new Set<string>());
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number; session: SessionProfile } | null>(null);
  const groupIdPrefix = useId();
  const normalizedQuery = query.trim().toLowerCase();
  const collapsedVisibleGroups = normalizedQuery ? collapsedSearchGroups : collapsedGroups;

  const toggleGroup = (name: string): void => {
    const update = normalizedQuery ? setCollapsedSearchGroups : setCollapsedGroups;
    update((current) => {
      const next = new Set(current);
      if (next.has(name)) {
        next.delete(name);
      } else {
        next.add(name);
      }
      return next;
    });
  };

  const orderedSessions = useMemo(() => {
    if (listMode === 'favorites') {
      return sessions.filter((session) => session.favorite);
    }

    if (listMode === 'recents') {
      const sessionsById = new Map(sessions.map((session) => [session.id, session]));
      return recentSessionIds
        .map((sessionId) => sessionsById.get(sessionId))
        .filter((session): session is SessionProfile => Boolean(session));
    }

    return sessions;
  }, [listMode, recentSessionIds, sessions]);

  const visibleSessions = useMemo(
    () =>
      normalizedQuery
        ? orderedSessions.filter((session) =>
            [
              session.name,
              session.host,
              session.username,
              session.groupName,
              session.environment,
              session.connectionType ?? 'ssh'
            ].some((value) => value.toLowerCase().includes(normalizedQuery))
          )
        : orderedSessions,
    [normalizedQuery, orderedSessions]
  );

  const groups = useMemo(
    () =>
      visibleSessions.reduce<SidebarGroup[]>((acc, session) => {
        const existing = acc.find((group) => group.name === session.groupName);
        if (existing) {
          existing.sessions.push(session);
          return acc;
        }
        return [...acc, { name: session.groupName, environment: session.environment, sessions: [session] }];
      }, []),
    [visibleSessions]
  );

  useEffect(() => {
    if (!contextMenu) {
      return undefined;
    }

    const closeMenu = (): void => setContextMenu(null);
    const closeOnEscape = (event: KeyboardEvent): void => {
      if (event.key === 'Escape') {
        closeMenu();
      }
    };

    window.addEventListener('click', closeMenu);
    window.addEventListener('contextmenu', closeMenu);
    window.addEventListener('keydown', closeOnEscape);
    return () => {
      window.removeEventListener('click', closeMenu);
      window.removeEventListener('contextmenu', closeMenu);
      window.removeEventListener('keydown', closeOnEscape);
    };
  }, [contextMenu]);

  const openContextMenu = (event: ReactMouseEvent<HTMLElement>, session: SessionProfile): void => {
    event.preventDefault();
    event.stopPropagation();
    setContextMenu({
      x: Math.max(8, Math.min(event.clientX, window.innerWidth - 240)),
      y: Math.max(8, Math.min(event.clientY, window.innerHeight - 170)),
      session
    });
  };

  return (
    <aside className="primary-sidebar">
      <div className="sidebar-header">
        <div>
          <p className="section-kicker">Explorer</p>
          <h2>Sessions</h2>
        </div>
        <div className="sidebar-header-actions">
          <button
            type="button"
            className="icon-button"
            title="Import from MobaXterm or PuTTY"
            aria-label="Import from MobaXterm or PuTTY"
            onClick={onImportSessions}
          >
            <Import size={16} aria-hidden="true" />
          </button>
          <button type="button" className="primary-small-button" onClick={onNewSession}>
            <Plus size={14} />
            New Session
          </button>
        </div>
      </div>
      <label className="sidebar-search">
        <Search size={14} />
        <input
          value={query}
          onChange={(event) => {
            setQuery(event.target.value);
            if (collapsedSearchGroups.size > 0) {
              setCollapsedSearchGroups(new Set());
            }
          }}
          placeholder="Search sessions..."
          aria-label="Search saved sessions"
        />
      </label>
      <div className="sidebar-tabs">
        <button className={listMode === 'sessions' ? 'is-active' : ''} onClick={() => setListMode('sessions')} type="button">
          <TerminalSquare size={14} />
          Sessions
        </button>
        <button className={listMode === 'favorites' ? 'is-active' : ''} onClick={() => setListMode('favorites')} type="button">
          <Star size={14} />
          Favorites
        </button>
        <button className={listMode === 'recents' ? 'is-active' : ''} onClick={() => setListMode('recents')} type="button">
          <Wifi size={14} />
          Recents
        </button>
      </div>
      <div className="session-tree">
        {sessions.length === 0 && (
          <div className="sidebar-empty-state">
            <TerminalSquare size={24} />
            <strong>No connections yet.</strong>
            <span>Create a profile, enter connection details, then use Save & Connect to open a real terminal.</span>
            <button type="button" className="primary-small-button" onClick={onNewSession}>
              <Plus size={14} />
              Create Session
            </button>
            <button type="button" className="secondary-button" onClick={onImportSessions}>
              <Import size={14} />
              Import from MobaXterm or PuTTY
            </button>
          </div>
        )}
        {sessions.length > 0 && visibleSessions.length === 0 && (
          <div className="sidebar-empty-state">
            {listMode === 'favorites' ? <Star size={24} /> : listMode === 'recents' ? <Wifi size={24} /> : <Search size={24} />}
            <strong>{emptyTitle(listMode, normalizedQuery)}</strong>
            <span>{emptyDescription(listMode, normalizedQuery)}</span>
          </div>
        )}
        {groups.map((group, index) => (
          <div className="session-group" key={group.name}>
            <button
              type="button"
              className="session-group-header"
              aria-expanded={!collapsedVisibleGroups.has(group.name)}
              aria-controls={`${groupIdPrefix}-${index}`}
              onClick={() => toggleGroup(group.name)}
            >
              <ChevronDown className="session-group-chevron" size={15} aria-hidden="true" />
              <Server size={15} aria-hidden="true" />
              <span className="session-group-name">{group.name}</span>
              {group.environment === 'prod' && <span className="env-chip danger">PROD</span>}
            </button>
            <div className="session-rows" id={`${groupIdPrefix}-${index}`} hidden={collapsedVisibleGroups.has(group.name)}>
              {group.sessions.map((session) => (
                <div
                  className={`session-row ${activeSessionId === session.id ? 'is-active' : ''}`}
                  key={session.id}
                  onContextMenu={(event) => openContextMenu(event, session)}
                >
                  <button
                    type="button"
                    className="session-row-open"
                    aria-label={`Open ${session.name}`}
                    onDoubleClick={() => onOpenSession(session)}
                    onKeyDown={(event) => {
                      if (event.key === 'Enter') {
                        onOpenSession(session);
                      }
                    }}
                  >
                    <ConnectionIcon type={session.connectionType} size={15} />
                    <span className="session-name">{session.name}</span>
                    {session.favorite && (
                      <span className="favorite-star" title="Favorite">
                        <Star size={13} />
                      </span>
                    )}
                    {session.keepAliveEnabled && <span className="keepalive-dot" title="Keepalive enabled" />}
                    <span className="saved-profile-dot" title="Saved profile" />
                  </button>
                  <button
                    type="button"
                    className="row-action"
                    title="Edit session"
                    aria-label={`Edit ${session.name}`}
                    onClick={(event) => {
                      event.stopPropagation();
                      onEditSession(session);
                    }}
                    onDoubleClick={(event) => event.stopPropagation()}
                  >
                    <Edit2 size={13} />
                  </button>
                  <button
                    type="button"
                    className="row-action danger-action"
                    title="Delete session profile"
                    aria-label={`Delete ${session.name}`}
                    onClick={(event) => {
                      event.stopPropagation();
                      onDeleteSession(session.id);
                    }}
                    onDoubleClick={(event) => event.stopPropagation()}
                  >
                    <Trash2 size={13} />
                  </button>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>
      {contextMenu && (
        <div
          className="terminal-tab-context-menu session-context-menu"
          style={{ left: contextMenu.x, top: contextMenu.y }}
          onClick={(event) => event.stopPropagation()}
          onContextMenu={(event) => event.stopPropagation()}
        >
          <div className="tab-menu-heading">
            <TerminalSquare size={14} />
            <span>{contextMenu.session.name}</span>
          </div>
          <button
            type="button"
            onClick={() => {
              onToggleFavorite(contextMenu.session.id);
              setContextMenu(null);
            }}
          >
            <Star size={14} />
            {contextMenu.session.favorite ? 'Remove from Favorites' : 'Add to Favorites'}
          </button>
          <button
            type="button"
            onClick={() => {
              onEditSession(contextMenu.session);
              setContextMenu(null);
            }}
          >
            <Edit2 size={14} />
            Edit Session
          </button>
          <button
            className="danger"
            type="button"
            onClick={() => {
              onDeleteSession(contextMenu.session.id);
              setContextMenu(null);
            }}
          >
            <Trash2 size={14} />
            Delete Session
          </button>
        </div>
      )}
    </aside>
  );
}

function emptyTitle(listMode: SessionListMode, query: string): string {
  if (query) {
    return 'No matching sessions.';
  }
  if (listMode === 'favorites') {
    return 'No favorite sessions.';
  }
  if (listMode === 'recents') {
    return 'No recent sessions.';
  }
  return 'No sessions found.';
}

function emptyDescription(listMode: SessionListMode, query: string): string {
  if (query) {
    return 'Try a different profile name, host, username, group, or environment.';
  }
  if (listMode === 'favorites') {
    return 'Right-click a saved session and choose Add to Favorites to keep it here.';
  }
  if (listMode === 'recents') {
    return 'Successfully connected sessions appear here in most-recent-first order.';
  }
  return 'Create a profile or clear the current filter.';
}
