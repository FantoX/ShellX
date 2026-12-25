import { KeyboardEvent, useMemo, useState } from "react";
import { Command, Search, X } from "lucide-react";

export interface CommandPaletteItem {
  id: string;
  label: string;
  shortcut: string;
  action: () => void;
}

interface CommandPaletteProps {
  commands: CommandPaletteItem[];
  onClose: () => void;
}

export function CommandPalette({
  commands,
  onClose,
}: CommandPaletteProps): JSX.Element {
  const [query, setQuery] = useState("");
  const [selectedIndex, setSelectedIndex] = useState(0);

  const filteredCommands = useMemo(() => {
    const normalized = query.trim().toLowerCase();
    if (!normalized) {
      return commands;
    }
    return commands.filter((command) =>
      command.label.toLowerCase().includes(normalized),
    );
  }, [commands, query]);

  const runCommand = (command: CommandPaletteItem): void => {
    command.action();
    onClose();
  };

  const onKeyDown = (event: KeyboardEvent<HTMLInputElement>): void => {
    if (event.key === "Escape") {
      event.preventDefault();
      onClose();
    }
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setSelectedIndex((index) =>
        Math.min(index + 1, Math.max(filteredCommands.length - 1, 0)),
      );
    }
    if (event.key === "ArrowUp") {
      event.preventDefault();
      setSelectedIndex((index) => Math.max(index - 1, 0));
    }
    if (event.key === "Enter" && filteredCommands[selectedIndex]) {
      event.preventDefault();
      runCommand(filteredCommands[selectedIndex]);
    }
  };

  return (
    <div
      className="palette-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
    >
      <div className="command-palette">
        <div className="palette-input-row">
          <Command size={18} />
          <Search size={16} />
          <input
            autoFocus
            value={query}
            onChange={(event) => {
              setQuery(event.target.value);
              setSelectedIndex(0);
            }}
            onKeyDown={onKeyDown}
            placeholder="Type a command or search action..."
          />
          <button className="icon-button" onClick={onClose}>
            <X size={16} />
          </button>
        </div>
        <div className="palette-list">
          {filteredCommands.map((command, index) => (
            <button
              key={command.id}
              className={`palette-row ${index === selectedIndex ? "is-active" : ""}`}
              onMouseEnter={() => setSelectedIndex(index)}
              onClick={() => runCommand(command)}
            >
              <span>{command.label}</span>
              {command.shortcut && <kbd>{command.shortcut}</kbd>}
            </button>
          ))}
          {filteredCommands.length === 0 && (
            <div className="empty-inline">No matching commands.</div>
          )}
        </div>
      </div>
    </div>
  );
}
