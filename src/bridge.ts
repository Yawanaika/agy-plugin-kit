/**
 * Browser-safe SEP-1865 MCP App Bridge for Google Antigravity (AGY) consoles.
 *
 * Features:
 * - Zero Node.js imports (safe for single-file Vite browser bundles)
 * - Retryable `connect()` (clears rejected promise so host hiccups recover cleanly)
 * - Live theme + CSS host variable syncing (`applyDocumentTheme` + `applyHostStyleVariables`)
 * - Accumulating multi-pill `updateModelContext` with Antigravity `_meta["com.google.antigravity/ui"]`
 *   labels, tooltip descriptions, and pill grouping (plus clipboard fallback)
 * - `sendChatMessage` (supporting `target: 'current' | 'new'`)
 * - `openExternalUrl` and Antigravity `com.google.antigravity/toggle-aux-pane` helper
 */
import {
  App,
  applyDocumentTheme,
  applyHostStyleVariables,
} from '@modelcontextprotocol/ext-apps';

export type McpUiHostContext = NonNullable<ReturnType<App['getHostContext']>>;

export interface BridgeRpcResult<T = unknown> {
  ok: boolean;
  data?: T;
  code?: string;
  error?: string;
  needConfirmation?: boolean;
  challengeId?: string;
  statement?: string;
  reason?: string;
  danger?: string;
  expiresAt?: string;
  challenge?: Record<string, unknown>;
  details?: Record<string, unknown>;
}

export interface BridgeContextItem {
  id: string;
  label: string;
  text: string;
  description?: string;
}

export interface BridgeListeners<TState> {
  onToolResult?: (state: TState) => void;
  onHostContext?: (ctx: McpUiHostContext) => void;
  onContextItemsChange?: (items: BridgeContextItem[]) => void;
}

export interface BridgeCapabilitiesSummary {
  hostContext?: McpUiHostContext;
  canUpdateContext: boolean;
  canSendMessage: boolean;
  canOpenLinks: boolean;
}

export interface AgyAppBridgeOptions<TState> {
  /** Display name passed to `new App({ name, version })` and used as pill group label. */
  name: string;
  /** SemVer version string. */
  version: string;
  /** Reference header prefix used inside attached context text blocks. */
  contextPrefix?: string;
  /** Default RPC error code when transport fails (e.g. `DRIVER_ERROR`, `SSH_ERROR`, `RPC_ERROR`). */
  defaultErrorCode?: string;
  /** Type guard confirming an incoming `structuredContent` payload is an initial app state snapshot. */
  isInitialState: (sc: Record<string, unknown>) => sc is Record<string, unknown> & TState;
  /** Maximum simultaneous accumulated context pills (default 12). */
  maxContextItems?: number;
}

export class AgyAppBridge<TState> {
  private readonly opts: AgyAppBridgeOptions<TState>;
  private app: App | null = null;
  private connected = false;
  private connecting: Promise<void> | null = null;
  private listeners: BridgeListeners<TState> = {};
  private lastInitialState: TState | null = null;
  private contextItems: BridgeContextItem[] = [];

  constructor(options: AgyAppBridgeOptions<TState>) {
    this.opts = options;
  }

  setListeners(l: BridgeListeners<TState>): void {
    this.listeners = l;
    if (this.lastInitialState && l.onToolResult) {
      l.onToolResult(this.lastInitialState);
    }
    if (l.onContextItemsChange) {
      l.onContextItemsChange([...this.contextItems]);
    }
  }

  getContextItems(): BridgeContextItem[] {
    return [...this.contextItems];
  }

  async connect(): Promise<BridgeCapabilitiesSummary> {
    if (this.connected && this.app) {
      return this.capabilitiesSummary();
    }
    if (!this.connecting) {
      this.connecting = (async () => {
        const app = new App({ name: this.opts.name, version: this.opts.version }, {});
        // Register handlers BEFORE connect() so no initial notification is missed.
        app.ontoolresult = (result) => {
          const sc = (result as { structuredContent?: unknown })?.structuredContent;
          if (sc && typeof sc === 'object' && this.opts.isInitialState(sc as Record<string, unknown>)) {
            this.lastInitialState = sc as TState;
            this.listeners.onToolResult?.(this.lastInitialState);
          }
        };
        app.onhostcontextchanged = (ctx) => {
          if (ctx.theme) applyDocumentTheme(ctx.theme);
          if (ctx.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
          this.listeners.onHostContext?.(ctx);
        };
        try {
          await app.connect();
        } catch (err) {
          // Reset connecting promise on failure so subsequent retries can recover
          this.connecting = null;
          throw err;
        }
        const ctx = app.getHostContext();
        if (ctx?.theme) applyDocumentTheme(ctx.theme);
        if (ctx?.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
        this.app = app;
        this.connected = true;
      })();
    }
    await this.connecting;
    return this.capabilitiesSummary();
  }

  private capabilitiesSummary(): BridgeCapabilitiesSummary {
    const caps = this.app?.getHostCapabilities();
    return {
      hostContext: this.app?.getHostContext(),
      canUpdateContext: Boolean(caps?.updateModelContext),
      canSendMessage: Boolean(caps?.message),
      canOpenLinks: Boolean(caps?.openLinks),
    };
  }

  async callTool<T = unknown>(name: string, args: Record<string, unknown>): Promise<BridgeRpcResult<T>> {
    const errCode = this.opts.defaultErrorCode ?? 'RPC_ERROR';
    if (!this.app) {
      return { ok: false, code: 'NOT_CONNECTED', error: 'MCP App host not connected' };
    }
    try {
      const raw = await this.app.callServerTool({ name, arguments: args });
      const sc = (raw as { structuredContent?: unknown })?.structuredContent;
      if (sc && typeof sc === 'object') {
        return sc as BridgeRpcResult<T>;
      }
      const txt = raw.content?.find((c): c is { type: 'text'; text: string } => c.type === 'text')?.text;
      if (txt) {
        try {
          return JSON.parse(txt) as BridgeRpcResult<T>;
        } catch {
          return { ok: !raw.isError, data: txt as unknown as T, error: raw.isError ? txt : undefined };
        }
      }
      return { ok: !raw.isError };
    } catch (e) {
      return {
        ok: false,
        code: errCode,
        error: e instanceof Error ? e.message : String(e),
      };
    }
  }

  private async syncContextItems(): Promise<boolean> {
    const caps = this.app?.getHostCapabilities();
    if (!this.app || !caps?.updateModelContext) return false;
    const prefix = this.opts.contextPrefix ?? `${this.opts.name} Reference`;
    const groupMeta = this.contextItems.length >= 2 ? { group: { label: this.opts.name } } : {};
    const content = this.contextItems.map((item) => ({
      type: 'text' as const,
      text: `[${prefix}: ${item.label}]\n${item.text}`,
      _meta: {
        'com.google.antigravity/ui': {
          label: item.label,
          ...(item.description ? { description: item.description } : {}),
          ...groupMeta,
        },
      },
    }));
    await this.app.updateModelContext({ content } as Parameters<App['updateModelContext']>[0]);
    return true;
  }

  /**
   * Attach a context reference to the user's next message.
   * Accumulates multiple references (deduping by `id` or `label`) so selecting a second table/host
   * does not silently overwrite the first, and attaches Antigravity pill metadata (`label`, `description`, `group`).
   */
  async attachContext(
    label: string,
    text: string,
    options?: { id?: string; description?: string; replace?: boolean },
  ): Promise<'attached' | 'copied' | 'failed'> {
    const id = options?.id ?? label;
    const item: BridgeContextItem = {
      id,
      label,
      text,
      ...(options?.description ? { description: options.description } : {}),
    };

    const caps = this.app?.getHostCapabilities();
    if (this.app && caps?.updateModelContext) {
      const prev = [...this.contextItems];
      if (options?.replace) {
        this.contextItems = [item];
      } else {
        const filtered = this.contextItems.filter((x) => x.id !== id);
        const maxItems = this.opts.maxContextItems ?? 12;
        this.contextItems = [...filtered, item].slice(-maxItems);
      }
      try {
        await this.syncContextItems();
        this.listeners.onContextItemsChange?.([...this.contextItems]);
        return 'attached';
      } catch {
        this.contextItems = prev;
        // fallback to clipboard below
      }
    }

    try {
      await navigator.clipboard.writeText(text);
      return 'copied';
    } catch {
      return 'failed';
    }
  }

  async removeContextItem(id: string): Promise<void> {
    this.contextItems = this.contextItems.filter((x) => x.id !== id);
    this.listeners.onContextItemsChange?.([...this.contextItems]);
    try {
      await this.syncContextItems();
    } catch {
      // ignore if host lacks capability
    }
  }

  async clearContextItems(): Promise<void> {
    this.contextItems = [];
    this.listeners.onContextItemsChange?.([]);
    try {
      await this.syncContextItems();
    } catch {
      // ignore
    }
  }

  async sendChatMessage(text: string, options?: { target?: 'current' | 'new' }): Promise<boolean> {
    const caps = this.app?.getHostCapabilities();
    if (!this.app || !caps?.message) return false;
    try {
      const payload: Record<string, unknown> = {
        role: 'user',
        content: [{ type: 'text', text }],
      };
      if (options?.target === 'new') {
        payload._meta = { 'com.google.antigravity/message': { target: 'new' } };
      }
      await this.app.sendMessage(payload as Parameters<App['sendMessage']>[0]);
      return true;
    } catch {
      return false;
    }
  }

  async openExternalUrl(url: string): Promise<void> {
    if (!/^https?:\/\//i.test(url)) return;
    const caps = this.app?.getHostCapabilities();
    if (this.app && caps?.openLinks) {
      try {
        await this.app.openLink({ url });
        return;
      } catch {
        // fallback below
      }
    }
    try {
      window.open(url, '_blank', 'noopener,noreferrer');
    } catch {
      // ignore
    }
  }

  /**
   * Open a workspace file (`fileView`) or previewable URL (`browserView`) in an Antigravity side-pane tab.
   * Gracefully falls back to `openExternalUrl` for `browserView` when unsupported.
   */
  async openAuxPane(params: { tabType: 'fileView' | 'browserView'; uri: string }): Promise<boolean> {
    if (!this.app) return false;
    try {
      const appAny = this.app as unknown as {
        request?: (
          req: { method: string; params: Record<string, unknown> },
          schema: { parse: (v: unknown) => unknown },
        ) => Promise<{ isError?: boolean }>;
      };
      if (typeof appAny.request === 'function') {
        const res = await appAny.request(
          {
            method: 'com.google.antigravity/toggle-aux-pane',
            params,
          },
          { parse: (v: unknown) => v },
        );
        if (!res?.isError) return true;
      }
    } catch {
      // Host returned -32601 or does not support toggle-aux-pane
    }
    if (params.tabType === 'browserView' && /^https?:\/\//i.test(params.uri)) {
      await this.openExternalUrl(params.uri);
      return true;
    }
    return false;
  }
}
