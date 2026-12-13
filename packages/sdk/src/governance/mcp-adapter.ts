// Model-neutral MCP client adapter (MCP-2, MCP-3). No Claude or Anthropic types here, and no
// runtime dependency on the MCP SDK: the client is described by a minimal structural type.
import { isRecord } from '../internal/util.js';
import type { EvaluationOverlay, Governance } from './runtime.js';
import {
  hashMcpToolList,
  isValidMcpCompany,
  isValidMcpServerName,
  lintMcpNames,
  mcpToolName,
} from './mcp.js';
import type { ToolGuardContext } from './types.js';

/** Parameters of MCP `tools/call`, as passed to `client.callTool()`. */
export interface McpCallToolParams {
  name: string;
  arguments?: Record<string, unknown>;
  [key: string]: unknown;
}

/**
 * The parts of an MCP client that QuotaGate wraps. The official MCP TypeScript SDK `Client`
 * fits this shape; so does any client with a compatible `callTool`.
 */
export interface McpClientLike {
  callTool(params: McpCallToolParams, ...rest: never[]): unknown;
  listTools?(...args: never[]): unknown;
}

export interface GuardMcpClientOptions {
  /**
   * Server name used in policy names (`server__tool`). Letters, digits and single `_`;
   * no `-` and no `__`. Required.
   */
  server: string;
  /**
   * Company (provider) qualifier, `[a-z0-9]{1,32}`. Policy names become
   * `company-server__tool`. Defaults to `mcp.servers.<server>.company` from the policy.
   */
  company?: string;
  /**
   * Expected hash of the server's tool list (see `hashMcpToolList`). The first complete
   * `listTools` result is compared with it. Without it, the first result is pinned.
   */
  pinnedSchemaHash?: string;
  /** Session and agent ids for audit events, fixed or read on each call. */
  context?: ToolGuardContext | (() => ToolGuardContext | undefined);
  /** Overrides the generic-name list for the lint warning. */
  genericNames?: readonly string[];
}

type AnyFn = (...args: unknown[]) => unknown;

/** Sticky drift state for one adapter. `all` means the changed tools are unknown. */
interface DriftState {
  pinned: Map<string, string> | null;
  pinnedHash: string | null;
  drifted: Set<string>;
  driftAll: boolean;
  lastReported: string | null;
  pending: unknown[];
}

/** Implementation behind `QuotaGate.guardMcpClient()`. */
export function guardMcpClient<T extends McpClientLike>(
  governance: Governance,
  client: T,
  options: GuardMcpClientOptions,
): T {
  if (!client || typeof (client as { callTool?: unknown }).callTool !== 'function') {
    throw new TypeError('guardMcpClient: client must have a callTool function');
  }
  const o = (options ?? {}) as GuardMcpClientOptions;
  const server = o.server;
  if (!isValidMcpServerName(server)) {
    throw new TypeError(
      'guardMcpClient: server must be letters, digits and single "_" (no "-", no "__", max 64)',
    );
  }
  const fromPolicy = governance.mcpServerPolicy(server)?.company;
  if (o.company !== undefined && !isValidMcpCompany(o.company)) {
    throw new TypeError('guardMcpClient: company must match [a-z0-9]{1,32}');
  }
  if (o.company !== undefined && fromPolicy !== undefined && o.company !== fromPolicy) {
    throw new TypeError('guardMcpClient: company differs from mcp.servers.<server>.company');
  }
  const company = o.company ?? fromPolicy ?? null;
  if (o.pinnedSchemaHash !== undefined && !/^[0-9a-f]{64}$/.test(String(o.pinnedSchemaHash))) {
    throw new TypeError('guardMcpClient: pinnedSchemaHash must be a SHA-256 hex string');
  }
  const genericNames = o.genericNames ?? governance.policy.document.mcp?.generic_names;
  const logger = governance.logger;
  const lint = (tools?: readonly string[]) => {
    for (const f of lintMcpNames({ server, company, tools, genericNames })) {
      try {
        logger(`mcp lint: ${f.code} at ${f.field}`);
      } catch {
        // never throw from logging
      }
    }
  };
  lint();

  const ctx = (): ToolGuardContext | undefined => {
    try {
      return typeof o.context === 'function' ? o.context() : o.context;
    } catch {
      return undefined;
    }
  };
  const drift: DriftState = {
    pinned: null,
    pinnedHash: o.pinnedSchemaHash ?? null,
    drifted: new Set(),
    driftAll: false,
    lastReported: null,
    pending: [],
  };
  const lintedTools = new Set<string>();
  const real = client as unknown as { callTool: AnyFn; listTools?: AnyFn };

  const driftOverlay = (tool: string, policyName: string): EvaluationOverlay | null => {
    if (!drift.driftAll && !drift.drifted.has(tool)) return null;
    const block =
      governance.policy.document.mcp?.schema_drift === 'block' ||
      governance.hasExactRule(policyName);
    return { disposition: block ? 'block' : 'warn', reasonCode: 'mcp_schema_drift' };
  };

  const callTool = async (params: unknown, ...rest: unknown[]): Promise<unknown> => {
    // Read the params once. Anything missing or malformed fails closed.
    let tool = '';
    let args: unknown = undefined;
    let hadArgs = false;
    let extra: Record<string, unknown> = {};
    let malformed = false;
    try {
      if (!isRecord(params) || typeof params.name !== 'string' || !params.name) malformed = true;
      else {
        const { name, arguments: a, ...others } = params;
        tool = name as string;
        hadArgs = Object.prototype.hasOwnProperty.call(params, 'arguments');
        args = a;
        extra = others;
        if (hadArgs && a !== undefined && !isRecord(a)) malformed = true;
      }
    } catch {
      malformed = true;
    }
    const policyName = mcpToolName(server, tool || '_', company);
    const guarded = governance.guardInternal(
      policyName,
      (frozen: unknown) =>
        real.callTool.call(
          client,
          hadArgs ? { ...extra, name: tool, arguments: frozen } : { ...extra, name: tool },
          ...rest,
        ),
      {
        overlay: () => {
          if (malformed)
            return { disposition: 'error_blocked', reasonCode: 'mcp_params_malformed' };
          const strictest = [
            governance.mcpOverlay(server, tool, policyName),
            driftOverlay(tool, policyName),
          ]
            .filter((x): x is EvaluationOverlay => x !== null)
            .sort((a, b) => rank(b.disposition) - rank(a.disposition));
          return strictest[0] ?? null;
        },
        eventExtra: {
          mcp_server_name: server,
          mcp_company: company,
          guard_status: 'guarded',
        },
      },
    );
    return guarded(args, ctx());
  };

  const observeList = (result: unknown): void => {
    if (!isRecord(result) || !Array.isArray(result.tools)) return;
    drift.pending.push(...(result.tools as unknown[]));
    if (typeof result.nextCursor === 'string' && result.nextCursor) return;
    const tools = drift.pending;
    drift.pending = [];
    const names = tools
      .map((t) => (isRecord(t) && typeof t.name === 'string' ? t.name : null))
      .filter((n): n is string => n !== null);
    const fresh = names.filter((n) => !lintedTools.has(n));
    fresh.forEach((n) => lintedTools.add(n));
    if (fresh.length) lint(fresh);

    const { schemaHash, toolHashes } = hashMcpToolList(tools);
    const c = ctx();
    const report = (driftTools: string[]) => {
      if (drift.lastReported === schemaHash) return;
      drift.lastReported = schemaHash;
      const block =
        governance.policy.document.mcp?.schema_drift === 'block' ||
        driftTools.some((t) => governance.hasExactRule(mcpToolName(server, t, company)));
      governance.mcpSchemaEvent('mcp_schema_drift', {
        server,
        company,
        schemaHash,
        pinnedSchemaHash: drift.pinnedHash,
        driftTools,
        disposition: block ? 'block' : 'warn',
        sessionId: c?.sessionId,
        agentId: c?.agentId,
      });
    };

    if (!drift.pinned) {
      drift.pinned = toolHashes;
      if (drift.pinnedHash !== null && drift.pinnedHash !== schemaHash) {
        // Supplied pin does not match: which tools changed is unknown, so treat all as drifted.
        drift.driftAll = true;
        report(names);
        return;
      }
      drift.pinnedHash = schemaHash;
      drift.lastReported = schemaHash;
      governance.mcpSchemaEvent('mcp_schema_pinned', {
        server,
        company,
        schemaHash,
        pinnedSchemaHash: o.pinnedSchemaHash ?? null,
        driftTools: [],
        disposition: 'pass',
        sessionId: c?.sessionId,
        agentId: c?.agentId,
      });
      return;
    }
    const changed: string[] = [];
    for (const [name, hash] of toolHashes) {
      if (drift.pinned.get(name) !== hash) changed.push(name);
    }
    for (const name of drift.pinned.keys()) if (!toolHashes.has(name)) changed.push(name);
    if (changed.length === 0) return;
    changed.forEach((n) => drift.drifted.add(n));
    report(changed);
  };

  const listTools =
    typeof real.listTools === 'function'
      ? async (...args: unknown[]): Promise<unknown> => {
          const fn = real.listTools;
          if (typeof fn !== 'function') throw new TypeError('listTools is not a function');
          const result = await fn.apply(client, args);
          try {
            observeList(result);
          } catch {
            try {
              logger('mcp: tool list could not be checked for drift');
            } catch {
              // never throw from logging
            }
          }
          return result;
        }
      : undefined;

  return new Proxy(client, {
    get(target, prop) {
      if (prop === 'callTool') return callTool;
      if (prop === 'listTools' && listTools) return listTools;
      const value: unknown = Reflect.get(target, prop);
      return typeof value === 'function' ? (value as AnyFn).bind(target) : value;
    },
  });
}

function rank(d: EvaluationOverlay['disposition']): number {
  return d === 'warn' ? 1 : d === 'error_blocked' ? 3 : 4;
}
