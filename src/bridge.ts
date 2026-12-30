/// <reference lib="dom" />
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
  applyHostFonts,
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
  private connectGen = 0;
  private listeners: BridgeListeners<TState> = {};
  private lastInitialState: TState | null = null;
  private lastHostContext: McpUiHostContext | null = null;
  private contextItems: BridgeContextItem[] = [];
  private contextQueue: Promise<unknown> = Promise.resolve();

  constructor(options: AgyAppBridgeOptions<TState>) {
    this.opts = options;
  }

  setListeners(l: BridgeListeners<TState>): void {
    this.listeners = l;
    if (this.lastInitialState && l.onToolResult) {
      l.onToolResult(this.lastInitialState);
    }
    if (this.lastHostContext && l.onHostContext) {
      l.onHostContext(this.lastHostContext);
    }
    if (l.onContextItemsChange) {
      l.onContextItemsChange([...this.contextItems]);
    }
  }

  getContextItems(): BridgeContextItem[] {
    return [...this.contextItems];
  }

  private applyHostContext(ctx: McpUiHostContext | undefined): void {
    if (!ctx) return;
    if (ctx.theme) applyDocumentTheme(ctx.theme);
    if (ctx.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
    if (ctx.styles?.css?.fonts) applyHostFonts(ctx.styles.css.fonts);
    this.lastHostContext = ctx;
    this.listeners.onHostContext?.(ctx);
  }

  async connect(): Promise<BridgeCapabilitiesSummary> {
    if (this.connected && this.app) {
      return this.capabilitiesSummary();
    }
    if (!this.connecting) {
      const gen = ++this.connectGen;
      const promise = (async () => {
        const app = new App({ name: this.opts.name, version: this.opts.version }, {});
        // Register handlers BEFORE connect() so no initial notification is missed.
        app.ontoolresult = (result) => {
          if (this.connectGen !== gen) return;
          const sc = (result as { structuredContent?: unknown })?.structuredContent;
          if (
            sc &&
            typeof sc === 'object' &&
            !Array.isArray(sc) &&
            this.opts.isInitialState(sc as Record<string, unknown>)
          ) {
            this.lastInitialState = sc as TState;
            this.listeners.onToolResult?.(this.lastInitialState);
          }
        };
        app.onhostcontextchanged = (ctx) => {
          if (this.connectGen !== gen) return;
          this.applyHostContext(ctx);
        };
        try {
          await app.connect();
        } catch (err) {
          // Close failed instance to avoid leaking window message listeners on retry
          try {
            await app.close();
          } catch {
            // ignore close error
          }
          throw err;
        }
        if (this.connectGen !== gen) {
          try {
            await app.close();
          } catch {
            // ignore close error
          }
          return;
        }
        this.app = app;
        this.connected = true;
        this.applyHostContext(app.getHostContext());
      })().finally(() => {
        if (this.connecting === promise) {
          this.connecting = null;
        }
      });
      this.connecting = promise;
    }
    await this.connecting;
    return this.capabilitiesSummary();
  }

  async disconnect(): Promise<void> {
    this.connectGen += 1;
    const app = this.app;
    this.app = null;
    this.connected = false;
    this.connecting = null;
    if (app) {
      try {
        await app.close();
      } catch {
        // ignore close error
      }
    }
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
      if (sc && typeof sc === 'object' && !Array.isArray(sc) && typeof (sc as Record<string, unknown>).ok === 'boolean') {
        return sc as BridgeRpcResult<T>;
      }
      const txt = raw.content?.find((c): c is { type: 'text'; text: string } => c.type === 'text')?.text;
      if (txt) {
        try {
          const parsed: unknown = JSON.parse(txt);
          if (
            parsed !== null &&
            typeof parsed === 'object' &&
            !Array.isArray(parsed) &&
            typeof (parsed as Record<string, unknown>).ok === 'boolean'
          ) {
            return parsed as BridgeRpcResult<T>;
          }
          return { ok: !raw.isError, data: parsed as T, error: raw.isError ? txt : undefined };
        } catch {
          return { ok: !raw.isError, data: txt as unknown as T, error: raw.isError ? txt : undefined };
        }
      }
      if (sc && typeof sc === 'object' && !Array.isArray(sc)) {
        return { ok: !raw.isError, data: sc as T };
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

  private enqueueContextOp<T>(op: () => Promise<T>): Promise<T> {
    const next = this.contextQueue.then(op, op);
    this.contextQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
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
    return this.enqueueContextOp(async () => {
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
          const rawMax = this.opts.maxContextItems;
          const maxItems =
            typeof rawMax === 'number' && Number.isFinite(rawMax) ? Math.max(1, Math.floor(rawMax)) : 12;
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
    });
  }

  async removeContextItem(id: string): Promise<void> {
    return this.enqueueContextOp(async () => {
      const next = this.contextItems.filter((x) => x.id !== id);
      if (next.length === this.contextItems.length) return;
      const prev = [...this.contextItems];
      this.contextItems = next;
      try {
        await this.syncContextItems();
        this.listeners.onContextItemsChange?.([...this.contextItems]);
      } catch {
        this.contextItems = prev;
      }
    });
  }

  async clearContextItems(): Promise<void> {
    return this.enqueueContextOp(async () => {
      const prev = [...this.contextItems];
      this.contextItems = [];
      try {
        await this.syncContextItems();
        this.listeners.onContextItemsChange?.([]);
      } catch {
        this.contextItems = prev;
      }
    });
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
    if (params.tabType === 'browserView' && !/^https?:\/\//i.test(params.uri)) {
      return false;
    }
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
