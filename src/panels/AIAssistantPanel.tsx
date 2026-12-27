import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  AlertTriangle,
  Bot,
  Check,
  CirclePlus,
  ChevronDown,
  ChevronRight,
  Copy,
  KeyRound,
  Loader2,
  MessageSquare,
  Play,
  RefreshCw,
  RotateCcw,
  Save,
  Send,
  Settings2,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  TerminalSquare,
  Trash2,
  User,
  X,
  Zap,
} from "lucide-react";
import { getEncoding } from "js-tiktoken";
import type {
  AIChatMessage,
  AIProvider,
  AIProviderProfile,
  AIStreamEvent,
} from "../host/types";
import type { TerminalTabState } from "../types";

interface AIAssistantPanelProps {
  activeTab?: TerminalTabState;
  terminalContextLines: string[];
  onRunCommand: (command: string) => void;
}

interface AssistantMessage {
  id: string;
  role: "user" | "assistant" | "context" | "event";
  content: string;
  timestamp: string;
  requestId?: string;
}

type ResponseSegment =
  | { type: "text"; content: string }
  | { type: "command"; content: string; language: string }
  | { type: "code"; content: string; language: string };

const providerLabels: Record<AIProvider, string> = {
  openai: "OpenAI",
  anthropic: "Claude",
  gemini: "Gemini",
  ollama: "Ollama",
};

const providerDescriptions: Record<AIProvider, string> = {
  openai: "OpenAI cloud and compatible APIs",
  anthropic: "Anthropic Claude API",
  gemini: "Google Gemini API",
  ollama: "Private models on your machine",
};

const providerDefaults: Record<
  AIProvider,
  { baseUrl: string; model: string; responsePath: string }
> = {
  openai: {
    baseUrl: "https://api.openai.com/v1",
    model: "gpt-4o-mini",
    responsePath: "choices.0.message.content",
  },
  anthropic: {
    baseUrl: "https://api.anthropic.com",
    model: "claude-sonnet-4-20250514",
    responsePath: "content.0.text",
  },
  gemini: {
    baseUrl: "https://generativelanguage.googleapis.com",
    model: "gemini-2.5-flash",
    responsePath: "candidates.0.content.parts.0.text",
  },
  ollama: {
    baseUrl: "http://127.0.0.1:11434",
    model: "llama3.1",
    responsePath: "message.content",
  },
};

const activeProfileStorageKey = "shellx.ai.activeProfileId";

const tokenizer = getEncoding("cl100k_base");

export function AIAssistantPanel({
  activeTab,
  terminalContextLines,
  onRunCommand,
}: AIAssistantPanelProps): JSX.Element {
  const [profiles, setProfiles] = useState<AIProviderProfile[]>([]);
  const [activeProfileId, setActiveProfileId] = useState("");
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [form, setForm] = useState<AIProviderProfile>(() =>
    createDefaultProfile("ollama"),
  );
  const [apiKey, setApiKey] = useState("");
  const [modelOptions, setModelOptions] = useState<string[]>([]);
  const [messages, setMessages] = useState<AssistantMessage[]>([]);
  const [input, setInput] = useState("");
  const [notice, setNotice] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  const [loadingModels, setLoadingModels] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [expandedContextIds, setExpandedContextIds] = useState<Set<string>>(
    new Set(),
  );
  const [inputFocused, setInputFocused] = useState(false);
  const activeAssistantIdRef = useRef<string | null>(null);
  const chatLogRef = useRef<HTMLDivElement>(null);
  const userScrolledRef = useRef(false);
  const textareaRef = useRef<HTMLTextAreaElement>(null);

  const activeProfile = useMemo(
    () =>
      profiles.find((profile) => profile.id === activeProfileId) ??
      (form.id === activeProfileId ? form : profiles[0]),
    [activeProfileId, form, profiles],
  );

  const contextWindow = activeProfile?.contextLineCount ?? 100;
  const contextLines = terminalContextLines.slice(-contextWindow);
  const contextText = contextLines.join("\n");

  const totalTokens = useMemo(() => {
    if (!activeProfile) return 0;
    const limit = activeProfile.historyTokenLimit ?? 8192;
    let currentTokens = tokenizer.encode(contextText + "\n" + input).length;

    for (let i = messages.length - 1; i >= 0; i--) {
      const msg = messages[i];
      if (msg.role === "event") continue;

      let content = msg.content;
      if (msg.role === "user" && i > 0 && messages[i - 1].role === "context") {
        const ctxMsg = messages[i - 1];
        content = `<terminal_context>\n--- output ---\n${ctxMsg.content}\n</terminal_context>\n\n<user_request>\n${content}\n</user_request>`;
        i--;
      } else if (msg.role === "context") continue;

      const tokens = tokenizer.encode(content).length;
      if (currentTokens + tokens > limit) break;
      currentTokens += tokens;
    }
    return currentTokens;
  }, [activeProfile, contextText, input, messages]);

  const activeReady = Boolean(
    activeTab?.connectionId && activeTab.status === "connected",
  );
  const messageCount = messages.filter(
    (m) => m.role === "user" || m.role === "assistant",
  ).length;
  const storedProfile = profiles.find((profile) => profile.id === form.id);
  const hasUnsavedChanges = Boolean(
    apiKey.trim() ||
    !storedProfile ||
    !sameProfileSettings(storedProfile, form),
  );
  const profileReady = Boolean(
    form.provider === "ollama" || form.hasApiKey || apiKey.trim(),
  );

  // Auto-scroll: scroll to bottom on new messages unless user scrolled up
  useLayoutEffect(() => {
    const container = chatLogRef.current;
    if (!container || userScrolledRef.current) return;
    container.scrollTop = container.scrollHeight;
  }, [messages]);

  const handleChatScroll = useCallback(() => {
    const container = chatLogRef.current;
    if (!container) return;
    const atBottom =
      container.scrollHeight - container.scrollTop - container.clientHeight <
      60;
    userScrolledRef.current = !atBottom;
  }, []);

  // Auto-resize textarea
  useEffect(() => {
    const textarea = textareaRef.current;
    if (!textarea) return;
    textarea.style.height = "auto";
    textarea.style.height = `${Math.min(textarea.scrollHeight, 160)}px`;
  }, [input]);

  useEffect(() => {
    let alive = true;
    void window.shellx.ai
      .listProfiles()
      .then((loaded) => {
        if (!alive) {
          return;
        }
        setProfiles(loaded);
        const savedProfileId = localStorage.getItem(activeProfileStorageKey);
        const preferred =
          loaded.find((profile) => profile.id === savedProfileId) ?? loaded[0];
        if (preferred) {
          setActiveProfileId(preferred.id);
          setForm(preferred);
        }
      })
      .catch((error) => {
        setNotice(
          error instanceof Error
            ? error.message
            : "Could not load AI profiles.",
        );
      });
    return () => {
      alive = false;
    };
  }, []);

  useEffect(() => {
    if (activeProfileId) {
      localStorage.setItem(activeProfileStorageKey, activeProfileId);
    }
  }, [activeProfileId]);

  useEffect(() => {
    const unsubscribe = window.shellx.ai.onStream((event: AIStreamEvent) => {
      if (
        !event.requestId ||
        event.requestId !== activeAssistantIdRef.current
      ) {
        return;
      }
      if (event.error) {
        setNotice(event.error);
        setSending(false);
        return;
      }
      if (event.delta) {
        setMessages((current) =>
          current.map((message) =>
            message.requestId === event.requestId
              ? { ...message, content: `${message.content}${event.delta}` }
              : message,
          ),
        );
      }
      if (event.done) {
        setSending(false);
      }
    });

    return () => unsubscribe();
  }, []);

  useEffect(() => {
    if (activeProfile) {
      setForm(activeProfile);
      setApiKey("");
      setModelOptions([]);
    }
  }, [activeProfile?.id]);

  const saveProfile = useCallback(
    async (closeAfterSave: boolean): Promise<AIProviderProfile | undefined> => {
      try {
        const timestamp = new Date().toISOString();
        const saved = await window.shellx.ai.saveProfile({
          profile: {
            ...form,
            name: form.name.trim(),
            baseUrl: form.baseUrl.trim(),
            model: form.model.trim(),
            updatedAt: timestamp,
          },
          apiKey: apiKey.trim() || undefined,
        });
        setProfiles(saved);
        setActiveProfileId(form.id);
        localStorage.setItem(activeProfileStorageKey, form.id);
        const next = saved.find((profile) => profile.id === form.id);
        if (next) {
          setForm(next);
        }
        setApiKey("");
        setNotice(`Saved AI profile ${form.name}.`);
        if (closeAfterSave) {
          setSettingsOpen(false);
        }
        return next;
      } catch (error) {
        setNotice(
          error instanceof Error ? error.message : "Could not save AI profile.",
        );
        return undefined;
      }
    },
    [apiKey, form],
  );

  const resolveProfileForChat = useCallback(async (): Promise<
    AIProviderProfile | undefined
  > => {
    if (!form.id && !activeProfile) {
      return undefined;
    }

    const stored = profiles.find((profile) => profile.id === form.id);
    const draftIsActive = form.id === activeProfileId;
    const hasUnsavedProfile =
      draftIsActive &&
      (!stored ||
        !sameProfileSettings(stored, form) ||
        apiKey.trim().length > 0);

    if (hasUnsavedProfile) {
      return saveProfile(false);
    }

    return activeProfile;
  }, [activeProfile, activeProfileId, apiKey, form, profiles, saveProfile]);

  const loadModels = useCallback(async (): Promise<void> => {
    setLoadingModels(true);
    try {
      const savedProfile = await saveProfile(false);
      if (!savedProfile) {
        return;
      }
      const models = await window.shellx.ai.listModels(
        form.id,
        apiKey.trim() || undefined,
      );
      setModelOptions(models.map((model) => model.id).filter(Boolean));
      setNotice(
        `Loaded ${models.length} model${models.length === 1 ? "" : "s"} for ${providerLabels[form.provider]}.`,
      );
    } catch (error) {
      setNotice(
        error instanceof Error ? error.message : "Could not load models.",
      );
    } finally {
      setLoadingModels(false);
    }
  }, [apiKey, form.id, form.provider, saveProfile]);

  const createProfile = (provider: AIProvider): void => {
    const next = createDefaultProfile(provider);
    setForm(next);
    setActiveProfileId(next.id);
    setSettingsOpen(true);
    setAdvancedOpen(false);
    setApiKey("");
    setModelOptions([]);
  };

  const removeProfile = async (): Promise<void> => {
    if (!storedProfile) {
      return;
    }
    if (
      !(await window.shellx.dialog.confirm(
        `Delete the AI profile "${storedProfile.name}"? This cannot be undone.`,
      ))
    ) {
      return;
    }
    try {
      const next = await window.shellx.ai.removeProfile(storedProfile.id);
      const fallback = next[0] ?? createDefaultProfile("ollama");
      setProfiles(next);
      setActiveProfileId(fallback.id);
      setForm(fallback);
      setApiKey("");
      setModelOptions([]);
      setNotice(`Removed AI profile ${storedProfile.name}.`);
    } catch (error) {
      setNotice(
        error instanceof Error ? error.message : "Could not remove AI profile.",
      );
    }
  };

  const discardDraft = (): void => {
    const fallback = storedProfile ?? profiles[0];
    if (fallback) {
      setActiveProfileId(fallback.id);
      setForm(fallback);
    } else {
      const next = createDefaultProfile("ollama");
      setActiveProfileId(next.id);
      setForm(next);
    }
    setApiKey("");
    setModelOptions([]);
    setNotice("Unsaved AI profile changes discarded.");
  };

  const clearChat = (): void => {
    setMessages([]);
    userScrolledRef.current = false;
    setNotice("Chat cleared.");
  };

  const toggleContextExpand = (id: string): void => {
    setExpandedContextIds((current) => {
      const next = new Set(current);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  const sendMessage = useCallback(async (): Promise<void> => {
    const text = input.trim();
    if (!text || sending) {
      return;
    }

    const profile = await resolveProfileForChat();
    if (!profile) {
      setNotice("Select or save an AI provider profile before sending chat.");
      return;
    }

    const requestId = crypto.randomUUID();
    const assistantId = crypto.randomUUID();
    activeAssistantIdRef.current = requestId;
    setSending(true);
    setInput("");

    const userMessage: AssistantMessage = {
      id: crypto.randomUUID(),
      role: "user",
      content: text,
      timestamp: new Date().toISOString(),
    };
    const contextMessage: AssistantMessage = {
      id: crypto.randomUUID(),
      role: "context",
      content:
        contextLines.length > 0
          ? contextLines.slice(-Math.min(contextLines.length, 24)).join("\n")
          : "No terminal output captured for this request.",
      timestamp: new Date().toISOString(),
    };
    const assistantMessage: AssistantMessage = {
      id: assistantId,
      role: "assistant",
      content: "",
      timestamp: new Date().toISOString(),
      requestId,
    };

    const limit = profile.historyTokenLimit ?? 8192;
    const history: AIChatMessage[] = [];
    let currentTokens = tokenizer.encode(contextMessage.content + text).length;

    for (let i = messages.length - 1; i >= 0; i--) {
      const msg = messages[i];
      if (msg.role === "event") continue;

      let content = msg.content;
      let role = msg.role;

      if (msg.role === "user" && i > 0 && messages[i - 1].role === "context") {
        const ctxMsg = messages[i - 1];
        content = `<terminal_context>\n--- output ---\n${ctxMsg.content}\n</terminal_context>\n\n<user_request>\n${content}\n</user_request>`;
        i--;
      } else if (msg.role === "context") continue;

      const tokens = tokenizer.encode(content).length;
      if (currentTokens + tokens > limit && history.length > 0) break;

      currentTokens += tokens;
      history.unshift({
        role: role as "user" | "assistant",
        content,
      });
    }

    history.push({ role: "user", content: text });

    setMessages((current) => [
      ...current,
      contextMessage,
      userMessage,
      assistantMessage,
    ]);

    try {
      const response = await window.shellx.ai.chat({
        requestId,
        profileId: profile.id,
        messages: history,
        terminalContext: {
          tabTitle: activeTab?.title,
          sessionName: activeTab?.session.name,
          host: activeTab?.session.host,
          username: activeTab?.session.username,
          connectionId: activeTab?.connectionId,
          status: activeTab?.status,
          lines: contextLines,
          maxLines: profile.contextLineCount,
        },
      });
      const finalContent = response.content;
      setMessages((current) =>
        current.map((message) =>
          message.id === assistantId
            ? { ...message, content: finalContent || message.content }
            : message,
        ),
      );
      maybeRunAgenticCommands(
        profile,
        finalContent,
        activeReady,
        onRunCommand,
        (content) => {
          setMessages((current) => [
            ...current,
            {
              id: crypto.randomUUID(),
              role: "event",
              content,
              timestamp: new Date().toISOString(),
            },
          ]);
        },
      );
    } catch (error) {
      setMessages((current) =>
        current.map((message) =>
          message.id === assistantId
            ? {
                ...message,
                content:
                  error instanceof Error ? error.message : "AI request failed.",
              }
            : message,
        ),
      );
      setNotice(error instanceof Error ? error.message : "AI request failed.");
    } finally {
      setSending(false);
      activeAssistantIdRef.current = null;
    }
  }, [
    activeReady,
    activeTab,
    contextLines,
    input,
    messages,
    onRunCommand,
    resolveProfileForChat,
    sending,
  ]);

  return (
    <section
      className={`ai-agent-panel ${settingsOpen ? "settings-open" : ""} ${settingsOpen ? `provider-${form.provider}` : activeProfile ? `provider-${activeProfile.provider}` : ""}`}
    >
      <div className="sidebar-header ai-agent-header">
        <div>
          <p className="section-kicker">
            {settingsOpen ? "AI Configuration" : "AI Assistant"}
          </p>
          <h2>
            {settingsOpen
              ? form.name || `${providerLabels[form.provider]} profile`
              : activeProfile
                ? `${providerLabels[activeProfile.provider]} / ${activeProfile.model}`
                : "Configure provider"}
          </h2>
        </div>
        <div className="ai-header-actions">
          {!settingsOpen && messages.length > 0 && (
            <button
              className="ai-header-btn"
              onClick={clearChat}
              title="Clear chat"
            >
              <Trash2 size={13} />
            </button>
          )}
          <button
            className={`ai-header-btn ai-settings-toggle ${activeProfile?.agenticMode ? "agentic-on" : ""} ${settingsOpen ? "is-active" : ""}`}
            onClick={() => setSettingsOpen((open) => !open)}
            title={settingsOpen ? "Return to AI chat" : "Open AI settings"}
          >
            {settingsOpen ? <X size={14} /> : <Settings2 size={14} />}
          </button>
        </div>
      </div>

      {!settingsOpen && (
        <div className="ai-agent-status">
          <div className="ai-status-left">
            <span className={`ai-status-dot ${activeReady ? "active" : ""}`} />
            <span className={activeReady ? "ready" : "muted"}>
              {activeReady ? "Terminal linked" : "No terminal"}
            </span>
          </div>
          <div className="ai-status-pills">
            <span className="ai-pill">
              {contextLines.length}/{contextWindow} lines
            </span>
            <span className="ai-pill">~{totalTokens} tok</span>
            {messageCount > 0 && (
              <span className="ai-pill">
                <MessageSquare size={10} /> {messageCount}
              </span>
            )}
            {activeProfile?.agenticMode && (
              <span className="ai-pill agentic">
                <Zap size={10} /> Agent
              </span>
            )}
          </div>
        </div>
      )}

      {notice && (
        <div className="ai-agent-notice">
          <span>{notice}</span>
          <button onClick={() => setNotice(null)}>
            <X size={12} />
          </button>
        </div>
      )}

      {settingsOpen && (
        <div className="ai-settings-workspace">
          <div className="ai-settings-scroll">
            <section className="ai-settings-hero">
              <div className="ai-settings-hero-title">
                <div
                  className={`ai-settings-provider-mark provider-${form.provider}`}
                >
                  {providerLabels[form.provider].slice(0, 1)}
                </div>
                <div>
                  <strong>Configure your AI assistant</strong>
                  <span>
                    Choose a profile, connect a provider, then tune how it
                    works.
                  </span>
                </div>
              </div>
              <div className="ai-settings-readiness">
                <span
                  className={`ai-readiness-dot ${profileReady ? "is-ready" : ""}`}
                />
                <div>
                  <strong>
                    {profileReady ? "Ready for requests" : "API key required"}
                  </strong>
                  <span>
                    {hasUnsavedChanges ? "Unsaved draft" : "All changes saved"}
                  </span>
                </div>
              </div>
            </section>

            <section className="ai-settings-section">
              <div className="ai-settings-section-head">
                <span className="ai-settings-step">1</span>
                <div>
                  <strong>Profile</strong>
                  <span>Switch between saved setups or start a new one.</span>
                </div>
              </div>
              <label className="ai-field">
                <span>Active profile</span>
                <select
                  value={activeProfileId}
                  onChange={(event) => setActiveProfileId(event.target.value)}
                >
                  {profiles.map((profile) => (
                    <option key={profile.id} value={profile.id}>
                      {profile.name}
                    </option>
                  ))}
                  {form.id === activeProfileId &&
                    !profiles.some((profile) => profile.id === form.id) && (
                      <option value={form.id}>
                        {form.name || providerLabels[form.provider]}
                      </option>
                    )}
                </select>
              </label>
              <div className="ai-create-profile-row">
                <span>New profile</span>
                <div>
                  {(Object.keys(providerLabels) as AIProvider[]).map(
                    (provider) => (
                      <button
                        key={provider}
                        type="button"
                        onClick={() => createProfile(provider)}
                        title={`Create a new ${providerLabels[provider]} profile`}
                      >
                        <CirclePlus size={12} />
                        {providerLabels[provider]}
                      </button>
                    ),
                  )}
                </div>
              </div>
            </section>

            <section className="ai-settings-section">
              <div className="ai-settings-section-head">
                <span className="ai-settings-step">2</span>
                <div>
                  <strong>Provider and connection</strong>
                  <span>Select the service this profile should use.</span>
                </div>
              </div>
              <div
                className="ai-provider-switcher"
                role="radiogroup"
                aria-label="AI provider"
              >
                {(Object.keys(providerLabels) as AIProvider[]).map(
                  (provider) => (
                    <button
                      key={provider}
                      type="button"
                      role="radio"
                      aria-checked={form.provider === provider}
                      className={`${form.provider === provider ? "is-active" : ""} provider-${provider}`}
                      onClick={() => {
                        const defaults = providerDefaults[provider];
                        setForm((current) => ({
                          ...current,
                          provider,
                          name: current.name.trim()
                            ? current.name
                            : `${providerLabels[provider]} Profile`,
                          baseUrl: defaults.baseUrl,
                          model: defaults.model,
                          responseTextPath: defaults.responsePath,
                        }));
                        setModelOptions([]);
                      }}
                    >
                      <span className="ai-provider-option-mark">
                        {providerLabels[provider].slice(0, 1)}
                      </span>
                      <span>
                        <strong>{providerLabels[provider]}</strong>
                        <small>{providerDescriptions[provider]}</small>
                      </span>
                      {form.provider === provider && <Check size={13} />}
                    </button>
                  ),
                )}
              </div>
              <label className="ai-field">
                <span>Profile name</span>
                <input
                  value={form.name}
                  onChange={(event) =>
                    setForm((current) => ({
                      ...current,
                      name: event.target.value,
                    }))
                  }
                  placeholder="Give this setup a clear name"
                />
              </label>
              <label className="ai-field">
                <span>API base URL</span>
                <input
                  value={form.baseUrl}
                  onChange={(event) =>
                    setForm((current) => ({
                      ...current,
                      baseUrl: event.target.value,
                    }))
                  }
                  spellCheck={false}
                />
                <small>
                  Change this only for a compatible proxy, gateway, or local
                  server.
                </small>
              </label>
            </section>

            <section className="ai-settings-section">
              <div className="ai-settings-section-head">
                <span className="ai-settings-step">3</span>
                <div>
                  <strong>Credentials and model</strong>
                  <span>
                    API keys are encrypted and never exposed to the terminal.
                  </span>
                </div>
              </div>
              <label className="ai-field">
                <span>
                  API key
                  {form.provider === "ollama" && <small>optional</small>}
                  {form.hasApiKey && (
                    <small className="is-success">
                      <ShieldCheck size={10} /> securely stored
                    </small>
                  )}
                </span>
                <input
                  type="password"
                  value={apiKey}
                  onChange={(event) => setApiKey(event.target.value)}
                  placeholder={
                    form.provider === "ollama"
                      ? "Optional for local Ollama"
                      : form.hasApiKey
                        ? "Stored securely - enter to replace"
                        : "Enter API key"
                  }
                  autoComplete="new-password"
                  spellCheck={false}
                />
              </label>
              <label className="ai-field">
                <span>Model</span>
                <div className="ai-model-field">
                  <input
                    list="ai-model-options"
                    value={form.model}
                    onChange={(event) =>
                      setForm((current) => ({
                        ...current,
                        model: event.target.value,
                      }))
                    }
                    spellCheck={false}
                  />
                  <button
                    type="button"
                    onClick={() => void loadModels()}
                    disabled={loadingModels}
                    title="Load available models from this provider"
                  >
                    {loadingModels ? (
                      <Loader2 size={13} className="spin" />
                    ) : (
                      <RefreshCw size={13} />
                    )}
                    Load
                  </button>
                </div>
                <datalist id="ai-model-options">
                  {modelOptions.map((model) => (
                    <option key={model} value={model} />
                  ))}
                </datalist>
                <small>
                  {modelOptions.length > 0
                    ? `${modelOptions.length} available models loaded. Type or select one.`
                    : "Type a model name or load the available models."}
                </small>
              </label>
            </section>

            <section className="ai-settings-section">
              <div className="ai-settings-section-head">
                <span className="ai-settings-step">4</span>
                <div>
                  <strong>Assistant behavior</strong>
                  <span>Control response delivery and command automation.</span>
                </div>
              </div>
              <div className="ai-quick-toggles">
                <button
                  type="button"
                  className={`ai-switch ${form.stream ? "is-on" : ""}`}
                  role="switch"
                  aria-checked={form.stream}
                  onClick={() =>
                    setForm((current) => ({
                      ...current,
                      stream: !current.stream,
                    }))
                  }
                >
                  <span className="ai-switch-track" />
                  <span className="ai-switch-copy">
                    <strong>Stream responses</strong>
                    <small>Show the answer as it is generated.</small>
                  </span>
                </button>
                <button
                  type="button"
                  className={`ai-switch ${form.agenticMode ? "is-on caution" : ""}`}
                  role="switch"
                  aria-checked={form.agenticMode}
                  onClick={() =>
                    setForm((current) => ({
                      ...current,
                      agenticMode: !current.agenticMode,
                    }))
                  }
                >
                  <span className="ai-switch-track" />
                  <span className="ai-switch-copy">
                    <strong>Agentic safe-run</strong>
                    <small>
                      Automatically run only approved read-only commands.
                    </small>
                  </span>
                </button>
              </div>
            </section>

            <section className="ai-settings-section ai-advanced-box">
              <button
                type="button"
                className="ai-advanced-title"
                onClick={() => setAdvancedOpen((open) => !open)}
                aria-expanded={advancedOpen}
              >
                <SlidersHorizontal size={14} />
                <span>
                  <strong>Advanced request controls</strong>
                  <small>
                    Context, token limits, prompts, and API overrides.
                  </small>
                </span>
                <span className="ai-advanced-action">
                  {advancedOpen ? "Hide" : "Show"}
                </span>
              </button>
              {advancedOpen && (
                <div className="ai-advanced-content">
                  <div className="ai-settings-grid">
                    <label className="ai-field">
                      <span>Terminal context lines</span>
                      <input
                        type="number"
                        min={10}
                        max={500}
                        value={form.contextLineCount}
                        onChange={(event) =>
                          setForm((current) => ({
                            ...current,
                            contextLineCount: Number(event.target.value),
                          }))
                        }
                      />
                      <small>
                        Recent terminal lines included with each request.
                      </small>
                    </label>
                    <label className="ai-field">
                      <span>Response max tokens</span>
                      <input
                        type="number"
                        min={128}
                        max={64000}
                        value={form.maxTokens}
                        onChange={(event) =>
                          setForm((current) => ({
                            ...current,
                            maxTokens: Number(event.target.value),
                          }))
                        }
                      />
                      <small>Maximum size of each AI response.</small>
                    </label>
                  </div>
                  <label className="ai-field">
                    <span>
                      Chat memory limit{" "}
                      <strong>{form.historyTokenLimit ?? 8192} tokens</strong>
                    </span>
                    <input
                      type="range"
                      min={1024}
                      max={128000}
                      step={1024}
                      value={form.historyTokenLimit ?? 8192}
                      onChange={(event) =>
                        setForm((current) => ({
                          ...current,
                          historyTokenLimit: Number(event.target.value),
                        }))
                      }
                    />
                  </label>
                  <label className="ai-field">
                    <span>
                      Temperature <strong>{form.temperature.toFixed(2)}</strong>
                    </span>
                    <input
                      className="ai-temperature-slider"
                      type="range"
                      min={0}
                      max={2}
                      step={0.05}
                      value={form.temperature}
                      onChange={(event) =>
                        setForm((current) => ({
                          ...current,
                          temperature: Number(event.target.value),
                        }))
                      }
                    />
                    <small>
                      Lower values are more predictable; higher values are more
                      creative.
                    </small>
                  </label>
                  <label className="ai-field">
                    <span>Custom system prompt prefix</span>
                    <textarea
                      value={form.systemPromptPrefix ?? ""}
                      onChange={(event) =>
                        setForm((current) => ({
                          ...current,
                          systemPromptPrefix: event.target.value,
                        }))
                      }
                      rows={3}
                      placeholder="Add instructions before ShellX's built-in assistant prompt."
                    />
                  </label>
                  <label className="ai-field">
                    <span>Header overrides JSON</span>
                    <textarea
                      value={form.customHeadersJson ?? ""}
                      onChange={(event) =>
                        setForm((current) => ({
                          ...current,
                          customHeadersJson: event.target.value,
                        }))
                      }
                      rows={3}
                      placeholder='{"OpenAI-Organization":"org_..."}'
                      spellCheck={false}
                    />
                  </label>
                  <label className="ai-field">
                    <span>Request body overrides JSON</span>
                    <textarea
                      value={form.customBodyJson ?? ""}
                      onChange={(event) =>
                        setForm((current) => ({
                          ...current,
                          customBodyJson: event.target.value,
                        }))
                      }
                      rows={4}
                      placeholder='{"top_p":0.9}'
                      spellCheck={false}
                    />
                  </label>
                  <label className="ai-field">
                    <span>Response text path</span>
                    <input
                      value={form.responseTextPath ?? ""}
                      onChange={(event) =>
                        setForm((current) => ({
                          ...current,
                          responseTextPath: event.target.value,
                        }))
                      }
                      spellCheck={false}
                    />
                    <small>
                      Dot path used to extract text from compatible custom APIs.
                    </small>
                  </label>
                </div>
              )}
            </section>
          </div>

          <footer className="ai-settings-footer">
            <div className="ai-settings-footer-status">
              <span className={hasUnsavedChanges ? "is-dirty" : "is-saved"}>
                {hasUnsavedChanges ? "Unsaved changes" : "Saved"}
              </span>
              <small>
                {providerLabels[form.provider]} /{" "}
                {form.model || "No model selected"}
              </small>
            </div>
            <div className="ai-settings-footer-actions">
              <button
                type="button"
                onClick={discardDraft}
                disabled={!hasUnsavedChanges}
                title="Discard unsaved changes"
              >
                <RotateCcw size={13} />
                Revert
              </button>
              <button
                type="button"
                className="danger"
                onClick={() => void removeProfile()}
                disabled={!storedProfile}
                title="Delete this saved profile"
                aria-label="Delete this saved profile"
              >
                <Trash2 size={13} />
              </button>
              <button
                type="button"
                className="primary"
                onClick={() => void saveProfile(true)}
                disabled={
                  !form.name.trim() ||
                  !form.baseUrl.trim() ||
                  !form.model.trim()
                }
              >
                <Save size={13} />
                Save and use
              </button>
            </div>
          </footer>
        </div>
      )}

      <div className="ai-chat-log" ref={chatLogRef} onScroll={handleChatScroll}>
        {messages.length === 0 ? (
          <div className="ai-empty-state">
            <div className="ai-empty-icon">
              <Sparkles size={32} />
            </div>
            <strong>ShellX AI Assistant</strong>
            <span>
              Ask questions about your terminal output, request diagnostics, or
              get command suggestions. Commands appear with Play buttons for
              safe execution.
            </span>
            {activeProfile && (
              <div className="ai-empty-badge">
                <Bot size={12} />
                {providerLabels[activeProfile.provider]} — {activeProfile.model}
              </div>
            )}
          </div>
        ) : (
          messages.map((message) => (
            <article
              key={message.id}
              className={`ai-chat-message ${message.role}`}
            >
              <header>
                <div className="ai-msg-identity">
                  {message.role === "assistant" ? (
                    <span className="ai-avatar assistant">
                      <Bot size={12} />
                    </span>
                  ) : message.role === "user" ? (
                    <span className="ai-avatar user">
                      <User size={12} />
                    </span>
                  ) : message.role === "event" ? (
                    <span className="ai-avatar event">
                      <ShieldCheck size={12} />
                    </span>
                  ) : (
                    <span className="ai-avatar context">
                      <KeyRound size={12} />
                    </span>
                  )}
                  <span className="ai-msg-label">
                    {message.role === "assistant" && activeProfile
                      ? `${providerLabels[activeProfile.provider]}`
                      : message.role === "user"
                        ? "You"
                        : message.role === "event"
                          ? "System"
                          : "Context"}
                  </span>
                </div>
                <small className="ai-msg-time">
                  {formatRelativeTime(message.timestamp)}
                </small>
              </header>
              {message.role === "assistant" ? (
                <div className="ai-assistant-body">
                  {message.content ? (
                    renderAssistantContent(
                      message.content,
                      onRunCommand,
                      activeReady,
                      copiedId,
                      setCopiedId,
                    )
                  ) : sending &&
                    message.requestId === activeAssistantIdRef.current ? (
                    <div className="ai-typing-indicator">
                      <span />
                      <span />
                      <span />
                    </div>
                  ) : null}
                </div>
              ) : message.role === "context" ? (
                <div className="ai-context-message">
                  <button
                    className="ai-context-toggle"
                    onClick={() => toggleContextExpand(message.id)}
                  >
                    {expandedContextIds.has(message.id) ? (
                      <ChevronDown size={12} />
                    ) : (
                      <ChevronRight size={12} />
                    )}
                    Terminal snapshot · {message.content.split("\n").length}{" "}
                    lines
                  </button>
                  {expandedContextIds.has(message.id) && (
                    <pre className="ai-terminal-context-block">
                      {message.content}
                    </pre>
                  )}
                </div>
              ) : (
                <p>{message.content}</p>
              )}
            </article>
          ))
        )}
      </div>

      <div className="ai-context-preview">
        <div className="ai-context-preview-row">
          <div className="ai-context-preview-title">
            <span className="ai-context-preview-icon" aria-hidden="true">
              <TerminalSquare size={13} />
            </span>
            <span>
              <strong>Terminal context</strong>
              <small>Included with your next request</small>
            </span>
          </div>
          <span className="ai-context-line-count">
            {contextLines.length} {contextLines.length === 1 ? "line" : "lines"}
          </span>
        </div>
        <div className="ai-context-terminal">
          <div className="ai-context-terminal-bar">
            <span className="ai-context-session">
              <i className={activeReady ? "connected" : ""} aria-hidden="true" />
              {activeTab?.title ?? "No terminal linked"}
            </span>
            <span className={`ai-context-state ${activeReady ? "connected" : ""}`}>
              {activeTab?.status ?? "idle"}
            </span>
          </div>
          <code tabIndex={0} aria-label="Terminal context preview">
            {contextLines.join("\n") || "No terminal output captured yet."}
          </code>
        </div>
      </div>

      <div className={`ai-input-row ${inputFocused ? "focused" : ""}`}>
        <div className="ai-input-wrapper">
          <textarea
            ref={textareaRef}
            value={input}
            onChange={(event) => setInput(event.target.value)}
            onFocus={() => setInputFocused(true)}
            onBlur={() => setInputFocused(false)}
            placeholder="Ask what failed, request a diagnostic, or ask for the next command..."
            onKeyDown={(event) => {
              if (event.key === "Enter" && !event.shiftKey) {
                event.preventDefault();
                void sendMessage();
              }
            }}
          />
          <button
            className="ai-send-button"
            onClick={() => void sendMessage()}
            disabled={!input.trim() || sending || !activeProfile}
            title="Send message"
          >
            <Send size={15} />
          </button>
        </div>
      </div>
    </section>
  );
}

function renderAssistantContent(
  content: string,
  onRunCommand: (command: string) => void,
  activeReady: boolean,
  copiedId: string | null,
  setCopiedId: (id: string | null) => void,
): JSX.Element[] {
  return parseResponseSegments(content).map((segment, index) => {
    if (segment.type === "text") {
      return (
        <div key={index} className="ai-text-block">
          {renderInlineMarkdown(segment.content)}
        </div>
      );
    }

    if (segment.type === "code") {
      return (
        <div className="ai-code-block" key={index}>
          <div className="ai-command-header">
            <span>{segment.language || "code"}</span>
            <div>
              <button
                onClick={() => {
                  const codeId = `code-${index}-${segment.content.length}`;
                  void navigator.clipboard
                    .writeText(segment.content)
                    .then(() => {
                      setCopiedId(codeId);
                      window.setTimeout(() => setCopiedId(null), 1200);
                    });
                }}
              >
                {copiedId === `code-${index}-${segment.content.length}` ? (
                  <Check size={13} />
                ) : (
                  <Copy size={13} />
                )}
              </button>
            </div>
          </div>
          <pre>
            <code>{segment.content}</code>
          </pre>
        </div>
      );
    }

    const commandId = `${index}-${segment.content.length}`;
    const safe = isSafeAutoCommand(segment.content);
    return (
      <div
        className={`ai-command-block ${safe ? "safe" : "manual"}`}
        key={index}
      >
        <div className="ai-command-header">
          <span>
            {safe ? <ShieldCheck size={13} /> : <AlertTriangle size={13} />}{" "}
            {safe ? "Read-only command" : "Manual review required"}
          </span>
          <div>
            <button
              onClick={() => {
                void navigator.clipboard.writeText(segment.content).then(() => {
                  setCopiedId(commandId);
                  window.setTimeout(() => setCopiedId(null), 1200);
                });
              }}
            >
              {copiedId === commandId ? (
                <Check size={13} />
              ) : (
                <Copy size={13} />
              )}
            </button>
            <button
              disabled={!activeReady}
              onClick={() => onRunCommand(segment.content)}
            >
              <Play size={13} />
              Play
            </button>
          </div>
        </div>
        <pre>
          <code>{segment.content}</code>
        </pre>
      </div>
    );
  });
}

function renderInlineMarkdown(text: string): JSX.Element[] {
  const elements: JSX.Element[] = [];
  const lines = text.split("\n");
  let olBuffer: { num: string; text: string }[] = [];
  let ulBuffer: string[] = [];
  let keyCounter = 0;

  const flushOl = (): void => {
    if (olBuffer.length === 0) return;
    elements.push(
      <ol key={`ol-${keyCounter++}`} className="ai-md-list">
        {olBuffer.map((item, idx) => (
          <li key={idx} value={Number(item.num)}>
            {parseInline(item.text)}
          </li>
        ))}
      </ol>,
    );
    olBuffer = [];
  };

  const flushUl = (): void => {
    if (ulBuffer.length === 0) return;
    elements.push(
      <ul key={`ul-${keyCounter++}`} className="ai-md-list">
        {ulBuffer.map((item, idx) => (
          <li key={idx}>{parseInline(item)}</li>
        ))}
      </ul>,
    );
    ulBuffer = [];
  };

  const flushAll = (): void => {
    flushOl();
    flushUl();
  };

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const trimmed = raw.trim();

    if (!trimmed) {
      flushAll();
      continue;
    }

    const olMatch = trimmed.match(/^(\d+)\.\s+(.*)/);
    if (olMatch) {
      flushUl();
      olBuffer.push({ num: olMatch[1], text: olMatch[2] });
      continue;
    }

    const ulMatch = trimmed.match(/^[-*]\s+(.*)/);
    if (ulMatch) {
      flushOl();
      ulBuffer.push(ulMatch[1]);
      continue;
    }

    flushAll();

    if (trimmed.startsWith("### ")) {
      elements.push(
        <p key={`h-${keyCounter++}`} className="ai-md-h3">
          {parseInline(trimmed.slice(4))}
        </p>,
      );
    } else if (trimmed.startsWith("## ")) {
      elements.push(
        <p key={`h-${keyCounter++}`} className="ai-md-h2">
          {parseInline(trimmed.slice(3))}
        </p>,
      );
    } else if (trimmed.startsWith("# ")) {
      elements.push(
        <p key={`h-${keyCounter++}`} className="ai-md-h1">
          {parseInline(trimmed.slice(2))}
        </p>,
      );
    } else {
      elements.push(<p key={`p-${keyCounter++}`}>{parseInline(trimmed)}</p>);
    }
  }

  flushAll();
  return elements;
}

function parseInline(text: string): (string | JSX.Element)[] {
  const result: (string | JSX.Element)[] = [];
  // Match: **bold**, *italic*, `inline code`
  const inlineRegex = /(\*\*(.+?)\*\*|\*(.+?)\*|`([^`]+)`)/g;
  let lastIdx = 0;
  let inlineMatch: RegExpExecArray | null;
  let key = 0;

  while ((inlineMatch = inlineRegex.exec(text)) !== null) {
    if (inlineMatch.index > lastIdx) {
      result.push(text.slice(lastIdx, inlineMatch.index));
    }
    if (inlineMatch[2] !== undefined) {
      result.push(<strong key={`b-${key++}`}>{inlineMatch[2]}</strong>);
    } else if (inlineMatch[3] !== undefined) {
      result.push(<em key={`i-${key++}`}>{inlineMatch[3]}</em>);
    } else if (inlineMatch[4] !== undefined) {
      result.push(
        <code key={`c-${key++}`} className="ai-inline-code">
          {inlineMatch[4]}
        </code>,
      );
    }
    lastIdx = inlineRegex.lastIndex;
  }

  if (lastIdx < text.length) {
    result.push(text.slice(lastIdx));
  }

  return result;
}

function maybeRunAgenticCommands(
  profile: AIProviderProfile,
  content: string,
  activeReady: boolean,
  onRunCommand: (command: string) => void,
  log: (content: string) => void,
): void {
  if (!profile.agenticMode || !activeReady) {
    return;
  }

  const commandSegments = parseResponseSegments(content).filter(
    (
      segment,
    ): segment is { type: "command"; content: string; language: string } =>
      segment.type === "command",
  );
  for (const segment of commandSegments) {
    if (!isSafeAutoCommand(segment.content)) {
      log(
        `Agentic mode skipped a command requiring manual review at ${new Date().toLocaleTimeString()}.`,
      );
      continue;
    }
    onRunCommand(segment.content);
    log(
      `Agentic mode auto-ran at ${new Date().toLocaleTimeString()}:\n${segment.content}`,
    );
  }
}

function parseResponseSegments(content: string): ResponseSegment[] {
  const segments: ResponseSegment[] = [];
  // More robust regex: allows \r\n or \n after language tag, optional trailing whitespace
  const regex = /```([a-zA-Z0-9_-]*)[ \t]*\r?\n([\s\S]*?)```/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;

  while ((match = regex.exec(content)) !== null) {
    if (match.index > lastIndex) {
      segments.push({
        type: "text",
        content: content.slice(lastIndex, match.index).trim(),
      });
    }
    const language = (match[1] || "").toLowerCase();
    const block = match[2].trim();
    if (block && isShellLanguage(language)) {
      segments.push({ type: "command", content: block, language });
    } else if (block) {
      segments.push({
        type: "code",
        content: block,
        language: language || "text",
      });
    }
    lastIndex = regex.lastIndex;
  }

  if (lastIndex < content.length) {
    segments.push({ type: "text", content: content.slice(lastIndex).trim() });
  }

  return segments.filter((segment) => segment.content.length > 0);
}

function isShellLanguage(language: string): boolean {
  // Empty/unlabeled blocks are NOT treated as shell commands to avoid false positives
  return ["bash", "sh", "shell", "zsh", "terminal", "console"].includes(
    language.toLowerCase(),
  );
}

function isSafeAutoCommand(commandBlock: string): boolean {
  const block = commandBlock.trim();
  if (!block || block.length > 2000) {
    return false;
  }

  const hardBlock = [
    /\b(rm|rmdir|mkfs|dd|chmod|chown|shutdown|reboot|kill|pkill|useradd|usermod|userdel|groupadd|passwd|visudo)\b/i,
    /\bsystemctl\s+(stop|disable|restart|start|enable|mask|unmask|reload)\b/i,
    /\b(service)\s+\S+\s+(stop|restart|start|reload)\b/i,
    /\b(iptables|ufw|firewall-cmd|nft)\b/i,
    /\b(apt|apt-get|yum|dnf|apk|pacman)\s+(install|remove|purge|upgrade|update|add|del)\b/i,
    /\b(sed)\s+.*\s-i\b/i,
    /\b(tee|truncate|mount|umount|fdisk|parted|crontab\s+[^-]*[^l])\b/i,
    /(^|[^-])\b(sudo|su)\b/i,
    />|>>|\bmv\b|\bcp\b|\btouch\b|\bmkdir\b|\bnano\b|\bvim\b|\bvi\b/i,
    /\|\s*(bash|sh|zsh|python|perl|ruby|node)\b/i,
    /[`$]\(|\beval\b|\bexec\b/i,
  ];

  if (hardBlock.some((pattern) => pattern.test(block))) {
    return false;
  }

  return block
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#"))
    .every((line) => isSafeReadOnlyLine(line));
}

function isSafeReadOnlyLine(line: string): boolean {
  if (/[;&]|\|\|/.test(line)) {
    return false;
  }

  return line
    .split("|")
    .map((segment) => segment.trim())
    .every((segment) => {
      if (/^systemctl\s+status\b/i.test(segment)) return true;
      if (/^journalctl\b/i.test(segment) && !/\s(-f|--follow)\b/i.test(segment))
        return true;
      if (
        /^curl\b/i.test(segment) &&
        !/\s-X\s*(POST|PUT|PATCH|DELETE)\b/i.test(segment)
      )
        return true;
      if (/^docker\s+(ps|logs|inspect|stats)\b/i.test(segment)) return true;
      if (/^kubectl\s+(get|describe|logs|top)\b/i.test(segment)) return true;
      if (/^ip\s+(addr|route|link)\s*(show|list)?\b/i.test(segment))
        return true;
      if (/^crontab\s+-l\b/i.test(segment)) return true;
      if (/^find\b/i.test(segment) && !/\s(-delete|-exec|-ok)\b/i.test(segment))
        return true;
      return /^(ls|pwd|cat|head|tail|grep|egrep|fgrep|awk|sed|df|du|free|top|htop|ps|uname|whoami|id|groups|hostname|uptime|date|dmesg|lsof|ss|netstat|ping|printenv|env|which|whereis)\b/i.test(
        segment,
      );
    });
}

function createDefaultProfile(provider: AIProvider): AIProviderProfile {
  const now = new Date().toISOString();
  const defaults = providerDefaults[provider];
  return {
    id: `ai-${provider}-${crypto.randomUUID()}`,
    name:
      provider === "ollama"
        ? "Local Ollama"
        : `${providerLabels[provider]} Profile`,
    provider,
    baseUrl: defaults.baseUrl,
    model: defaults.model,
    contextLineCount: 100,
    temperature: 0.2,
    maxTokens: 2048,
    historyTokenLimit: 8192,
    stream: true,
    agenticMode: false,
    systemPromptPrefix: "",
    customHeadersJson: "",
    customBodyJson: "",
    responseTextPath: defaults.responsePath,
    createdAt: now,
    updatedAt: now,
  };
}

function sameProfileSettings(
  left: AIProviderProfile,
  right: AIProviderProfile,
): boolean {
  return (
    left.name === right.name.trim() &&
    left.provider === right.provider &&
    left.baseUrl === right.baseUrl.trim() &&
    left.model === right.model.trim() &&
    left.contextLineCount === right.contextLineCount &&
    left.temperature === right.temperature &&
    left.maxTokens === right.maxTokens &&
    left.historyTokenLimit === right.historyTokenLimit &&
    left.stream === right.stream &&
    left.agenticMode === right.agenticMode &&
    (left.systemPromptPrefix ?? "") === (right.systemPromptPrefix ?? "") &&
    (left.customHeadersJson ?? "") === (right.customHeadersJson ?? "") &&
    (left.customBodyJson ?? "") === (right.customBodyJson ?? "") &&
    (left.responseTextPath ?? "") === (right.responseTextPath ?? "")
  );
}

function formatRelativeTime(timestamp: string): string {
  const now = Date.now();
  const then = new Date(timestamp).getTime();
  const diffSeconds = Math.floor((now - then) / 1000);

  if (diffSeconds < 10) return "just now";
  if (diffSeconds < 60) return `${diffSeconds}s ago`;
  const diffMinutes = Math.floor(diffSeconds / 60);
  if (diffMinutes < 60) return `${diffMinutes}m ago`;
  const diffHours = Math.floor(diffMinutes / 60);
  if (diffHours < 24) return `${diffHours}h ago`;
  return new Date(timestamp).toLocaleTimeString();
}
