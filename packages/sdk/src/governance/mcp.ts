import { isRecord } from '../internal/util.js';
import { canonicalJson, sha256Hex } from './hash.js';
import type { PolicyDocument, PolicyLintFinding } from './types.js';

// ---------------------------------------------------------------------------
// Naming (decision M5)
//
//   mcp_tool_name := [company "-"] server "__" tool
//   company       := [a-z0-9]{1,32}                       (no "-" or "_")
//   server        := [A-Za-z0-9] ([A-Za-z0-9_]* [A-Za-z0-9])?   (no "-", no "__")
//   tool          := [A-Za-z0-9_-]+
//
// The first "__" ends the server part. Inside the server part, the first "-" ends the
// company qualifier. Because company and server cannot contain "-" or "__", every name
// parses one way only. The whole name must fit the policy tool-name limit (64 characters).
// ---------------------------------------------------------------------------

export const MCP_COMPANY_PATTERN = /^[a-z0-9]{1,32}$/;
export const MCP_SERVER_PATTERN = /^[A-Za-z0-9](?:[A-Za-z0-9_]{0,62}[A-Za-z0-9])?$/;
const MCP_TOOL_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
const POLICY_TOOL_NAME = /^[A-Za-z0-9_-]{1,64}$/;

/**
 * Server and tool names that many companies use. A name is generic when every token
 * (split on `_` and `-`) is in this list, for example `github`, `fs`, `web_search`.
 * Override with `mcp.generic_names` in the policy file or the `genericNames` option.
 */
export const DEFAULT_GENERIC_MCP_NAMES: readonly string[] = Object.freeze([
  'filesystem',
  'fs',
  'file',
  'files',
  'database',
  'db',
  'sql',
  'postgres',
  'postgresql',
  'mysql',
  'sqlite',
  'search',
  'web',
  'fetch',
  'http',
  'https',
  'api',
  'github',
  'gitlab',
  'git',
  'slack',
  'email',
  'mail',
  'calendar',
  'tools',
  'tool',
  'server',
  'mcp',
  'default',
  'utils',
  'util',
  'admin',
]);

export function isValidMcpServerName(server: unknown): server is string {
  return typeof server === 'string' && MCP_SERVER_PATTERN.test(server) && !server.includes('__');
}

export function isValidMcpCompany(company: unknown): company is string {
  return typeof company === 'string' && MCP_COMPANY_PATTERN.test(company);
}

/** Policy name of an MCP tool: `server__tool` or `company-server__tool`. */
export function mcpToolName(server: string, tool: string, company?: string | null): string {
  return `${company ? `${company}-` : ''}${server}__${tool}`;
}

/** True when the name fits the policy tool-name rules (letters, digits, `_`, `-`; max 64). */
export function isValidPolicyToolName(name: string): boolean {
  return POLICY_TOOL_NAME.test(name);
}

export interface ParsedMcpToolName {
  company: string | null;
  server: string;
  tool: string;
}

/** Parses `[company-]server__tool`. Returns null when the name is not in that form. */
export function parseMcpToolName(name: string): ParsedMcpToolName | null {
  if (typeof name !== 'string') return null;
  const sep = name.indexOf('__');
  if (sep <= 0) return null;
  const left = name.slice(0, sep);
  const tool = name.slice(sep + 2);
  if (!MCP_TOOL_PATTERN.test(tool)) return null;
  const dash = left.indexOf('-');
  const company = dash >= 0 ? left.slice(0, dash) : null;
  const server = dash >= 0 ? left.slice(dash + 1) : left;
  if (company !== null && !isValidMcpCompany(company)) return null;
  if (!isValidMcpServerName(server)) return null;
  return { company, server, tool };
}

/** A name is generic when every `_`/`-` token is in the list (case-insensitive). */
export function isGenericMcpName(
  name: string,
  genericNames: readonly string[] = DEFAULT_GENERIC_MCP_NAMES,
): boolean {
  if (typeof name !== 'string') return false;
  const tokens = name.toLowerCase().split(/[_-]+/).filter(Boolean);
  if (tokens.length === 0) return false;
  const set = new Set(genericNames.map((n) => String(n).toLowerCase()));
  return tokens.every((t) => set.has(t));
}

/** Lint for one MCP server (and optionally its tools) as configured in code. */
export function lintMcpNames(input: {
  server: string;
  company?: string | null;
  tools?: readonly string[];
  genericNames?: readonly string[];
}): PolicyLintFinding[] {
  const out: PolicyLintFinding[] = [];
  if (input.company) return out;
  const list = input.genericNames ?? DEFAULT_GENERIC_MCP_NAMES;
  if (isGenericMcpName(input.server, list)) {
    out.push({ code: 'generic_mcp_name_unqualified', field: `mcp.servers.${input.server}` });
  }
  for (const tool of input.tools ?? []) {
    if (isGenericMcpName(tool, list)) {
      out.push({
        code: 'generic_mcp_name_unqualified',
        field: `mcp.servers.${input.server}.tools.${tool}`,
      });
    }
  }
  return out;
}

/** Policy-file part of the M5 lint: MCP-style names with a generic part and no company. */
export function lintPolicyMcpNames(
  doc: PolicyDocument,
  genericNames?: readonly string[],
): PolicyLintFinding[] {
  const list = genericNames ?? doc.mcp?.generic_names ?? DEFAULT_GENERIC_MCP_NAMES;
  const out: PolicyLintFinding[] = [];
  const check = (name: string, field: string) => {
    const p = parseMcpToolName(name);
    if (!p || p.company) return;
    if (isGenericMcpName(p.server, list) || isGenericMcpName(p.tool, list)) {
      out.push({ code: 'generic_mcp_name_unqualified', field });
    }
  };
  for (const [server, entry] of Object.entries(doc.mcp?.servers ?? {})) {
    if (!entry.company && isGenericMcpName(server, list)) {
      out.push({ code: 'generic_mcp_name_unqualified', field: `mcp.servers.${server}` });
    }
  }
  doc.rules.forEach((rule, i) =>
    rule.action_patterns.forEach((p, j) => check(p.tool, `rules[${i}].action_patterns[${j}].tool`)),
  );
  for (const name of Object.keys(doc.tools ?? {})) check(name, `tools.${name}`);
  for (const [agent, profile] of Object.entries(doc.agents ?? {})) {
    profile.tools.forEach((entry, i) => {
      const dot = entry.indexOf('.');
      check(dot < 0 ? entry : entry.slice(0, dot), `agents.${agent}.tools[${i}]`);
    });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Tool-list pinning (MCP-3)
// ---------------------------------------------------------------------------

export interface McpToolListHash {
  /** SHA-256 over every tool's name and input schema, sorted by name. */
  schemaHash: string;
  /** Tool name -> SHA-256 of its name and input schema. */
  toolHashes: Map<string, string>;
}

/**
 * Hashes a tool list as returned by MCP `listTools` (`{ name, inputSchema }` entries).
 * Descriptions are not part of the hash. Use this to compute `pinnedSchemaHash` offline.
 */
export function hashMcpToolList(tools: readonly unknown[]): McpToolListHash {
  const toolHashes = new Map<string, string>();
  for (const t of tools) {
    if (!isRecord(t) || typeof t.name !== 'string') continue;
    toolHashes.set(
      t.name,
      sha256Hex(canonicalJson({ name: t.name, inputSchema: t.inputSchema ?? null })),
    );
  }
  const sorted = [...toolHashes.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return { schemaHash: sha256Hex(canonicalJson(sorted)), toolHashes };
}

// ---------------------------------------------------------------------------
// Anthropic MCP connector requests (MCP-4). Reads only `name`, `url`, `type` of each
// `mcp_servers` entry. Never reads `authorization_token`. Never changes the request.
// ---------------------------------------------------------------------------

export type ConnectorReasonCode =
  | 'mcp_connector_unguarded'
  | 'mcp_connector_allowed'
  | 'mcp_request_malformed'
  | 'mcp_server_not_allowed'
  | 'mcp_server_url_mismatch'
  | 'mcp_toolset_not_restricted'
  | 'mcp_tool_not_allowed'
  | 'mcp_tool_rule_unenforceable'
  | 'mcp_tool_rule_warn'
  | 'tool_not_declared'
  | 'mcp_evaluator_error';

export interface ConnectorEvaluation {
  disposition: 'pass' | 'warn' | 'block';
  reasonCode: ConnectorReasonCode;
  ruleId: string | null;
  matchedRuleIds: string[];
  /** Names of `mcp_servers` entries (never URLs or tokens). */
  serverNames: string[];
  /** Policy names of exposed tools, when the toolset lists them. */
  toolNames: string[];
}

interface ServerRef {
  name: string;
  url: string | null;
}

const MAX_LIST = 50;
const MAX_NAME = 100;

/** Returns null when the request uses neither `mcp_servers` nor an `mcp_toolset` tool. */
export function evaluateConnectorRequest(
  params: unknown,
  doc: PolicyDocument,
): ConnectorEvaluation | null {
  if (!isRecord(params)) return null;
  const serversRaw = params.mcp_servers;
  const toolsRaw = params.tools;
  const toolsets = Array.isArray(toolsRaw)
    ? (toolsRaw as unknown[]).filter((t) => isRecord(t) && t.type === 'mcp_toolset')
    : [];
  if (serversRaw === undefined && toolsets.length === 0) return null;

  const result = (
    disposition: ConnectorEvaluation['disposition'],
    reasonCode: ConnectorReasonCode,
    extra: Partial<ConnectorEvaluation> = {},
  ): ConnectorEvaluation => ({
    disposition,
    reasonCode,
    ruleId: null,
    matchedRuleIds: [],
    serverNames: [],
    toolNames: [],
    ...extra,
  });

  // ---- shape checks (fail closed) ----
  const servers: ServerRef[] = [];
  if (serversRaw !== undefined) {
    if (!Array.isArray(serversRaw)) return result('block', 'mcp_request_malformed');
    for (const s of serversRaw as unknown[]) {
      if (!isRecord(s)) return result('block', 'mcp_request_malformed');
      const name = s.name;
      const url = s.url;
      if (typeof name !== 'string' || !name) return result('block', 'mcp_request_malformed');
      if (url !== undefined && typeof url !== 'string') {
        return result('block', 'mcp_request_malformed');
      }
      if (servers.some((x) => x.name === name)) return result('block', 'mcp_request_malformed');
      servers.push({ name, url: typeof url === 'string' ? url : null });
    }
  }
  const serverNames = servers.map((s) => s.name.slice(0, MAX_NAME)).slice(0, MAX_LIST);

  interface Exposure {
    server: string;
    all: boolean;
    listed: string[];
    excluded: Set<string>;
  }
  const exposures: Exposure[] = [];
  for (const ts of toolsets as Record<string, unknown>[]) {
    const server = ts.mcp_server_name;
    if (typeof server !== 'string' || !servers.some((s) => s.name === server)) {
      return result('block', 'mcp_request_malformed', { serverNames });
    }
    const dc = ts.default_config;
    if (dc !== undefined && (!isRecord(dc) || !optionalBool(dc.enabled))) {
      return result('block', 'mcp_request_malformed', { serverNames });
    }
    const configs = ts.configs;
    if (configs !== undefined && !isRecord(configs)) {
      return result('block', 'mcp_request_malformed', { serverNames });
    }
    const all = !(isRecord(dc) && dc.enabled === false);
    const listed: string[] = [];
    const excluded = new Set<string>();
    for (const [tool, cfg] of Object.entries(configs ?? {})) {
      if (!isRecord(cfg) || !optionalBool(cfg.enabled)) {
        return result('block', 'mcp_request_malformed', { serverNames });
      }
      if (cfg.enabled === false) excluded.add(tool);
      else if (cfg.enabled === true || all) listed.push(tool);
    }
    exposures.push({ server, all, listed, excluded });
  }

  // ---- policy checks ----
  const mcp = doc.mcp;
  const restrictServers = mcp?.servers !== undefined;
  const violationDisposition = mcp?.connector?.disposition ?? 'block';
  let block: { reason: ConnectorReasonCode; ruleId: string | null } | null = null;
  let warn: { reason: ConnectorReasonCode; ruleId: string | null } | null = null;
  const matched = new Set<string>();
  const violate = (reason: ConnectorReasonCode, ruleId: string | null = null) => {
    if (violationDisposition === 'block') block ??= { reason, ruleId };
    else warn ??= { reason, ruleId };
  };
  const entryOf = (server: string) =>
    mcp?.servers && Object.prototype.hasOwnProperty.call(mcp.servers, server)
      ? mcp.servers[server]
      : undefined;

  for (const s of servers) {
    const entry = entryOf(s.name);
    if (restrictServers && !entry) violate('mcp_server_not_allowed');
    else if (entry?.url !== undefined && s.url !== entry.url) violate('mcp_server_url_mismatch');
  }

  const toolNames: string[] = [];
  const defaultDisposition = doc.default_disposition ?? 'pass';
  for (const ex of exposures) {
    const entry = entryOf(ex.server);
    const company = entry?.company ?? null;
    const prefix = mcpToolName(ex.server, '', company);
    for (const t of ex.listed) toolNames.push(mcpToolName(ex.server, t, company));

    if (entry?.tools) {
      if (ex.all) violate('mcp_toolset_not_restricted');
      for (const t of ex.listed) if (!entry.tools.includes(t)) violate('mcp_tool_not_allowed');
    }

    // Exact-name rules on exposed tools cannot be enforced: the connector runs the tool.
    const exposed = (policyName: string): boolean => {
      if (!policyName.startsWith(prefix)) return false;
      const tool = policyName.slice(prefix.length);
      return ex.all ? !ex.excluded.has(tool) : ex.listed.includes(tool);
    };
    for (const rule of doc.rules) {
      if (!rule.action_patterns.some((p) => p.tool !== '*' && exposed(p.tool))) continue;
      matched.add(rule.id);
      if (rule.disposition === 'warn') warn ??= { reason: 'mcp_tool_rule_warn', ruleId: rule.id };
      else violate('mcp_tool_rule_unenforceable', rule.id);
    }

    if (defaultDisposition !== 'pass') {
      const known = (policyName: string): boolean =>
        doc.tools
          ? Object.prototype.hasOwnProperty.call(doc.tools, policyName)
          : doc.rules.some((r) => r.action_patterns.some((p) => p.tool === policyName));
      const outside = ex.all || ex.listed.some((t) => !known(mcpToolName(ex.server, t, company)));
      if (outside) {
        if (defaultDisposition === 'warn') warn ??= { reason: 'tool_not_declared', ruleId: null };
        else violate('tool_not_declared');
      }
    }
  }

  const extra = {
    matchedRuleIds: [...matched],
    serverNames,
    toolNames: toolNames.map((n) => n.slice(0, MAX_NAME)).slice(0, MAX_LIST),
  };
  const b = block as { reason: ConnectorReasonCode; ruleId: string | null } | null;
  if (b) return result('block', b.reason, { ...extra, ruleId: b.ruleId });
  const w = warn as { reason: ConnectorReasonCode; ruleId: string | null } | null;
  if (w) return result('warn', w.reason, { ...extra, ruleId: w.ruleId });
  if (!restrictServers) return result('warn', 'mcp_connector_unguarded', extra);
  return result('pass', 'mcp_connector_allowed', extra);
}

function optionalBool(v: unknown): boolean {
  return v === undefined || typeof v === 'boolean';
}

// ---------------------------------------------------------------------------
// Connector responses: `mcp_tool_use` / `mcp_tool_result` blocks (after the fact)
// ---------------------------------------------------------------------------

export interface McpToolUseInfo {
  id: string;
  name: string;
  serverName: string;
  /** In-process only; used for parameter names and the optional HMAC. Never emitted. */
  input: unknown;
  /** From the matching `mcp_tool_result` block in the same message. */
  result: 'ok' | 'error' | 'none';
}

/** Lists the `mcp_tool_use` blocks of a message, with the status of their results. */
export function mcpToolUses(message: unknown): McpToolUseInfo[] {
  const content = isRecord(message) && Array.isArray(message.content) ? message.content : [];
  const results = new Map<string, 'ok' | 'error'>();
  for (const b of content as unknown[]) {
    if (isRecord(b) && b.type === 'mcp_tool_result' && typeof b.tool_use_id === 'string') {
      results.set(b.tool_use_id, b.is_error === true ? 'error' : 'ok');
    }
  }
  const out: McpToolUseInfo[] = [];
  for (const b of content as unknown[]) {
    if (!isRecord(b) || b.type !== 'mcp_tool_use') continue;
    const id = typeof b.id === 'string' ? b.id : '';
    out.push({
      id,
      name: typeof b.name === 'string' ? b.name : '',
      serverName: typeof b.server_name === 'string' ? b.server_name : '',
      input: b.input,
      result: results.get(id) ?? 'none',
    });
  }
  return out;
}

/**
 * Collects `mcp_tool_use` / `mcp_tool_result` blocks from raw stream events. Other blocks
 * are ignored, so nothing else is held. `finish()` returns a message-shaped object.
 */
export class McpStreamTracker {
  private readonly blocks = new Map<number, Record<string, unknown>>();
  private readonly json = new Map<number, string>();

  add(event: unknown): void {
    if (!isRecord(event) || typeof event.index !== 'number') return;
    const i = event.index;
    if (event.type === 'content_block_start') {
      const b = event.content_block;
      if (isRecord(b) && (b.type === 'mcp_tool_use' || b.type === 'mcp_tool_result')) {
        this.blocks.set(i, {
          type: b.type,
          id: b.id,
          name: b.name,
          server_name: b.server_name,
          input: b.input,
          tool_use_id: b.tool_use_id,
          is_error: b.is_error,
        });
      }
    } else if (event.type === 'content_block_delta') {
      const block = this.blocks.get(i);
      const d = event.delta;
      if (block?.type === 'mcp_tool_use' && isRecord(d) && d.type === 'input_json_delta') {
        this.json.set(i, (this.json.get(i) ?? '') + String(d.partial_json ?? ''));
      }
    } else if (event.type === 'content_block_stop') {
      const block = this.blocks.get(i);
      const raw = this.json.get(i);
      if (block && raw !== undefined) {
        try {
          block.input = raw ? JSON.parse(raw) : {};
        } catch {
          block.input = undefined;
        }
        this.json.delete(i);
      }
    }
  }

  get size(): number {
    return this.blocks.size;
  }

  finish(): { content: Record<string, unknown>[] } {
    const content = [...this.blocks.entries()].sort(([a], [b]) => a - b).map(([, b]) => b);
    this.blocks.clear();
    this.json.clear();
    return { content };
  }
}
