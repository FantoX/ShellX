import { useState, type DragEvent, type KeyboardEvent } from 'react';
import {
  ActivitySquare,
  Bot,
  Braces,
  FolderTree,
  Gauge,
  ListChecks,
  ScrollText,
  Settings,
  ShieldAlert,
  SquareTerminal,
  Waypoints,
  type LucideIcon
} from 'lucide-react';
import type { ActivityId } from '../types';

type ActivityState = 'available' | 'coming_soon';

interface Activity {
  id: ActivityId;
  label: string;
  icon: LucideIcon;
  state: ActivityState;
  tooltip: string;
}

const activities: Activity[] = [
  { id: 'explorer', label: 'Sessions', icon: SquareTerminal, state: 'available', tooltip: 'Session Explorer - Manage SSH connections' },
  { id: 'sftp', label: 'SFTP', icon: FolderTree, state: 'available', tooltip: 'SFTP File Browser - Browse and transfer remote files' },
  { id: 'snippets', label: 'Snippets', icon: Braces, state: 'available', tooltip: 'Command Snippets - Save and run frequent commands' },
  { id: 'tasks', label: 'Tasks', icon: ActivitySquare, state: 'available', tooltip: 'Task Manager - Remote processes and resource usage' },
  { id: 'tunnels', label: 'Tunnels', icon: Waypoints, state: 'available', tooltip: 'SSH Tunnels - Forward ports through an SSH session' },
  { id: 'bulk', label: 'Bulk', icon: ListChecks, state: 'available', tooltip: 'Bulk Executor - Run commands on active SSH tabs' },
  { id: 'logs', label: 'Logs', icon: ScrollText, state: 'available', tooltip: 'Logs & Audit - Command history and activity review' },
  { id: 'scanner', label: 'Security', icon: ShieldAlert, state: 'available', tooltip: 'Security Scanner - Ports, exposure, and vulnerability checks' },
  { id: 'health', label: 'Health', icon: Gauge, state: 'available', tooltip: 'Server Health - Live SSH metrics' },
  { id: 'ai', label: 'AI', icon: Bot, state: 'available', tooltip: 'AI Assistant - Terminal-aware agent' }
];

const activityOrderStorageKey = 'shellx.activityOrder';
const activityDragType = 'application/x-shellx-activity';
const activitiesById = new Map<string, Activity>(activities.map((activity) => [activity.id, activity]));

type ActivityDropTarget = { id: ActivityId; position: 'before' | 'after' };

function loadActivityOrder(): Activity[] {
  try {
    const savedOrder: unknown = JSON.parse(localStorage.getItem(activityOrderStorageKey) ?? 'null');
    if (Array.isArray(savedOrder)) {
      const knownActivities = savedOrder.flatMap((id: unknown) => {
        const activity = typeof id === 'string' ? activitiesById.get(id) : undefined;
        return activity ? [activity] : [];
      });
      return [...new Set([...knownActivities, ...activities])];
    }
  } catch {
    // A missing or unreadable preference uses the default order.
  }
  return activities;
}

interface ActivityBarProps {
  activeActivity: ActivityId;
  visibleActivityIds: ReadonlySet<ActivityId>;
  onSelectActivity: (activity: ActivityId) => void;
}

export function ActivityBar({ activeActivity, visibleActivityIds, onSelectActivity }: ActivityBarProps): JSX.Element {
  const [activityOrder, setActivityOrder] = useState(loadActivityOrder);
  const [draggedId, setDraggedId] = useState<ActivityId>();
  const [dropTarget, setDropTarget] = useState<ActivityDropTarget>();
  const [announcement, setAnnouncement] = useState('');
  const visibleActivities = activityOrder.filter((activity) => visibleActivityIds.has(activity.id));

  const moveActivity = (sourceId: ActivityId, target: ActivityDropTarget): void => {
    const sourceIndex = visibleActivities.findIndex((activity) => activity.id === sourceId);
    const targetIndex = visibleActivities.findIndex((activity) => activity.id === target.id);
    if (sourceIndex < 0 || targetIndex < 0 || sourceIndex === targetIndex) {
      return;
    }

    const insertIndex = targetIndex + (target.position === 'after' ? 1 : 0) - (sourceIndex < targetIndex ? 1 : 0);
    if (insertIndex === sourceIndex) {
      return;
    }

    const reorderedActivities = [...visibleActivities];
    const [moved] = reorderedActivities.splice(sourceIndex, 1);
    reorderedActivities.splice(insertIndex, 0, moved);
    let visibleIndex = 0;
    // Keep hidden activities in their original slots if they are shown again later.
    const nextOrder = activityOrder.map((activity) =>
      visibleActivityIds.has(activity.id) ? reorderedActivities[visibleIndex++] : activity
    );
    setActivityOrder(nextOrder);
    setAnnouncement(`${moved.label} moved to position ${insertIndex + 1} of ${visibleActivities.length}`);
    try {
      localStorage.setItem(activityOrderStorageKey, JSON.stringify(nextOrder.map((activity) => activity.id)));
    } catch {
      // Keep the new order for the current window if storage is unavailable.
    }
  };

  const getDropTarget = (event: DragEvent<HTMLDivElement>): ActivityDropTarget | undefined => {
    const index = Array.from(event.currentTarget.children).findIndex((button) => {
      const { top, height } = button.getBoundingClientRect();
      return event.clientY < top + height / 2;
    });
    const activity = visibleActivities[index] ?? visibleActivities.at(-1);
    return activity && { id: activity.id, position: index < 0 ? 'after' : 'before' };
  };

  const clearDrag = (): void => {
    setDraggedId(undefined);
    setDropTarget(undefined);
  };

  const handleReorderKey = (event: KeyboardEvent<HTMLButtonElement>, activity: Activity, index: number): void => {
    if (!event.altKey || (event.key !== 'ArrowUp' && event.key !== 'ArrowDown')) {
      return;
    }
    event.preventDefault();
    const moveUp = event.key === 'ArrowUp';
    const neighbor = visibleActivities[index + (moveUp ? -1 : 1)];
    if (neighbor) {
      const button = event.currentTarget;
      moveActivity(activity.id, { id: neighbor.id, position: moveUp ? 'before' : 'after' });
      requestAnimationFrame(() => button.focus());
    }
  };

  return (
    <aside className="activity-bar" aria-label="Primary activity bar">
      <div
        className="activity-top"
        onDragOver={(event) => {
          if (!draggedId || !event.dataTransfer.types.includes(activityDragType)) {
            return;
          }
          event.preventDefault();
          event.dataTransfer.dropEffect = 'move';
          const target = getDropTarget(event);
          setDropTarget((current) => current?.id === target?.id && current?.position === target?.position ? current : target);
        }}
        onDragLeave={(event) => {
          if (!(event.relatedTarget instanceof Node) || !event.currentTarget.contains(event.relatedTarget)) {
            setDropTarget(undefined);
          }
        }}
        onDrop={(event) => {
          if (!draggedId || event.dataTransfer.getData(activityDragType) !== draggedId) {
            return;
          }
          event.preventDefault();
          const target = getDropTarget(event);
          if (target) {
            moveActivity(draggedId, target);
          }
          clearDrag();
        }}
      >
        {visibleActivities.map((activity, index) => {
          const Icon = activity.icon;
          const isDisabled = activity.state === 'coming_soon';
          const dropPosition = dropTarget?.id === activity.id ? dropTarget.position : undefined;
          return (
            <button
              key={activity.id}
              type="button"
              className={`activity-button ${activeActivity === activity.id ? 'is-active' : ''} ${isDisabled ? 'is-disabled' : ''} ${draggedId === activity.id ? 'is-drag-source' : ''} ${dropPosition ? `is-drop-${dropPosition}` : ''}`}
              title={isDisabled ? activity.tooltip : `${activity.tooltip}\nAlt+↑ / Alt+↓ to reorder`}
              aria-label={activity.label}
              aria-current={activeActivity === activity.id ? 'page' : undefined}
              aria-keyshortcuts={isDisabled ? undefined : 'Alt+ArrowUp Alt+ArrowDown'}
              disabled={isDisabled}
              draggable={!isDisabled}
              onClick={() => !isDisabled && onSelectActivity(activity.id)}
              onKeyDown={(event) => handleReorderKey(event, activity, index)}
              onDragStart={(event) => {
                event.dataTransfer.effectAllowed = 'move';
                event.dataTransfer.setData(activityDragType, activity.id);
                setDraggedId(activity.id);
              }}
              onDragEnd={clearDrag}
            >
              <Icon size={19} aria-hidden="true" />
              <span className="activity-label">{activity.label}</span>
            </button>
          );
        })}
      </div>
      <div className="activity-bottom">
        <button
          type="button"
          className={`activity-button ${activeActivity === 'settings' ? 'is-active' : ''}`}
          title="Settings - Configure ShellX preferences"
          aria-label="Settings"
          aria-current={activeActivity === 'settings' ? 'page' : undefined}
          onClick={() => onSelectActivity('settings')}
        >
          <Settings size={19} aria-hidden="true" />
          <span className="activity-label">Settings</span>
        </button>
      </div>
      <span className="activity-reorder-status" role="status">{announcement}</span>
    </aside>
  );
}
