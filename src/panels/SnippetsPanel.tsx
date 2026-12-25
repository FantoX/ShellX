import { useMemo, useState } from 'react';
import { Braces, Clipboard, CornerDownLeft, Play, Plus, Search, TerminalSquare } from 'lucide-react';
import {
  defaultSnippetCommands,
  isPotentiallyDestructive,
  snippetCategories
} from '../commands/command-library';
import type { CommandUsage, SnippetCommand } from '../types';

interface SnippetsPanelProps {
  activeSessionName?: string;
  activeConnectionReady: boolean;
  frequentCommands: CommandUsage[];
  customCommands: SnippetCommand[];
  onAddCustomCommand: (name: string, command: string) => void;
  onInsertCommand: (command: string) => void;
  onRunCommand: (command: string) => void;
  onCopyCommand: (command: string) => void;
}

export function SnippetsPanel({
  activeSessionName,
  activeConnectionReady,
  frequentCommands,
  customCommands,
  onAddCustomCommand,
  onInsertCommand,
  onRunCommand,
  onCopyCommand
}: SnippetsPanelProps): JSX.Element {
  const [query, setQuery] = useState('');
  const [category, setCategory] = useState<(typeof snippetCategories)[number]>('All');
  const [customName, setCustomName] = useState('');
  const [customCmd, setCustomCmd] = useState('');

  const allSnippets = useMemo(() => {
    return [...(customCommands || []), ...defaultSnippetCommands];
  }, [customCommands]);

  const frequentSnippets = useMemo<SnippetCommand[]>(
    () =>
      frequentCommands.map((item) => ({
        id: item.command,
        scope: `Used ${item.count}x`,
        name: 'Frequent command',
        command: item.command,
        category: 'Frequent'
      })),
    [frequentCommands]
  );

  const filteredSnippets = useMemo(() => {
    return allSnippets.filter((snippet) => snippetMatches(snippet, query, category));
  }, [category, query, allSnippets]);

  const filteredFrequentSnippets = useMemo(() => {
    return category === 'All'
      ? frequentSnippets.filter((snippet) => snippetMatches(snippet, query, category))
      : [];
  }, [category, frequentSnippets, query]);

  return (
    <aside className="primary-sidebar">
      <div className="sidebar-header">
        <div>
          <p className="section-kicker">Snippets</p>
          <h2>{activeSessionName ? `Target: ${activeSessionName}` : 'No active terminal'}</h2>
        </div>
        <span className={`sidebar-state ${activeConnectionReady ? 'connected' : ''}`}>
          <TerminalSquare size={14} />
          {activeConnectionReady ? 'Ready' : 'Idle'}
        </span>
      </div>
      <div className="snippet-controls">
        <label className="sidebar-search">
          <Search size={14} />
          <input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Search commands..."
            aria-label="Search command snippets"
          />
        </label>
        <div className="custom-command-form">
          <input
            value={customName}
            onChange={(e) => setCustomName(e.target.value)}
            placeholder="Name"
            aria-label="Custom command name"
          />
          <input
            className="command-input"
            value={customCmd}
            onChange={(e) => setCustomCmd(e.target.value)}
            placeholder="Command"
            aria-label="Custom command"
            onKeyDown={(e) => {
              if (e.key === 'Enter' && customName && customCmd) {
                onAddCustomCommand(customName, customCmd);
                setCustomName('');
                setCustomCmd('');
              }
            }}
          />
          <button
            type="button"
            className="custom-command-add"
            disabled={!customName || !customCmd}
            aria-label="Add custom command"
            onClick={() => {
              if (customName && customCmd) {
                onAddCustomCommand(customName, customCmd);
                setCustomName('');
                setCustomCmd('');
              }
            }}
          >
            <Plus size={13} />
          </button>
        </div>
        <div className="snippet-category-strip">
          {snippetCategories.map((item) => (
            <button
              key={item}
              type="button"
              className={category === item ? 'is-active' : ''}
              onClick={() => setCategory(item)}
            >
              {item}
            </button>
          ))}
        </div>
      </div>
      <div className="snippet-list">
        {filteredFrequentSnippets.length > 0 && (
          <section className="snippet-section">
            <div className="snippet-section-header">
              <span>Frequent</span>
              <small>{filteredFrequentSnippets.length} shown</small>
            </div>
            {filteredFrequentSnippets.map((snippet) => (
              <SnippetRow
                key={snippet.command}
                snippet={snippet}
                activeConnectionReady={activeConnectionReady}
                onInsertCommand={onInsertCommand}
                onRunCommand={onRunCommand}
                onCopyCommand={onCopyCommand}
              />
            ))}
          </section>
        )}
        <section className="snippet-section">
          <div className="snippet-section-header">
            <span>Command Library</span>
            <small>{filteredSnippets.length} shown</small>
          </div>
          {filteredSnippets.map((snippet) => (
            <SnippetRow
              key={snippet.id}
              snippet={snippet}
              activeConnectionReady={activeConnectionReady}
              onInsertCommand={onInsertCommand}
              onRunCommand={onRunCommand}
              onCopyCommand={onCopyCommand}
            />
          ))}
          {filteredSnippets.length === 0 && (
            <div className="snippet-empty">
              <Braces size={18} />
              <span>No matching commands.</span>
            </div>
          )}
        </section>
      </div>
      <div className="panel-note">
        <Braces size={15} />
        Commands run against the active SSH tab. High-risk commands are blocked from quick-run.
      </div>
    </aside>
  );
}

function snippetMatches(
  snippet: SnippetCommand,
  query: string,
  category: (typeof snippetCategories)[number]
): boolean {
  const normalizedQuery = query.trim().toLowerCase();
  const matchesCategory = category === 'All' || snippet.category === category;
  const matchesQuery =
    normalizedQuery.length === 0 ||
    `${snippet.scope} ${snippet.name} ${snippet.command} ${snippet.category}`.toLowerCase().includes(normalizedQuery);
  return matchesCategory && matchesQuery;
}

interface SnippetRowProps {
  snippet: SnippetCommand;
  activeConnectionReady: boolean;
  onInsertCommand: (command: string) => void;
  onRunCommand: (command: string) => void;
  onCopyCommand: (command: string) => void;
}

function SnippetRow({
  snippet,
  activeConnectionReady,
  onInsertCommand,
  onRunCommand,
  onCopyCommand
}: SnippetRowProps): JSX.Element {
  const destructive = isPotentiallyDestructive(snippet.command);
  const canUseTerminal = activeConnectionReady && !destructive;

  return (
    <div className="snippet-row">
      <div>
        <span>
          {snippet.scope}
          <small>{snippet.category}</small>
        </span>
        <strong>{snippet.name}</strong>
        <code title={snippet.command}>{snippet.command}</code>
      </div>
      <div className="snippet-actions">
        <button
          type="button"
          title="Copy command"
          aria-label={`Copy ${snippet.name}`}
          onClick={() => onCopyCommand(snippet.command)}
        >
          <Clipboard size={14} />
        </button>
        <button
          type="button"
          title="Insert command"
          aria-label={`Insert ${snippet.name}`}
          disabled={!canUseTerminal}
          onClick={() => onInsertCommand(snippet.command)}
        >
          <CornerDownLeft size={14} />
        </button>
        <button
          type="button"
          title="Run command"
          aria-label={`Run ${snippet.name}`}
          disabled={!canUseTerminal}
          onClick={() => onRunCommand(snippet.command)}
        >
          <Play size={14} />
        </button>
      </div>
    </div>
  );
}
