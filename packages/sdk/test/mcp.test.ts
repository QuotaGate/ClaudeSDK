import { describe, expect, it, vi } from 'vitest';
import type Anthropic from '@anthropic-ai/sdk';
import { QuotaGate } from '../src/quotagate.js';
import { ToolCallDeniedError, PolicyFileError } from '../src/governance/errors.js';
import { PolicyViolationError } from '../src/policy/errors.js';
import { lintPolicy, parsePolicySource } from '../src/governance/schema.js';
import {
  DEFAULT_GENERIC_MCP_NAMES,
  hashMcpToolList,
  isGenericMcpName,
  lintMcpNames,
  mcpToolName,
  parseMcpToolName,
} from '../src/governance/mcp.js';
import type {
  AuditEvent,
  HumanReviewRequest,
  QuotaGateInitOptions,
} from '../src/governance/types.js';
import { MockMessageStream, MockRawStream, baseParams, mockMessage, tick } from './helpers.js';

type AnyMessages = Record<'create' | 'parse' | 'stream', (params: unknown) => unknown>;

// MCP-5: naming, adapter, drift, connector detection. All data is synthetic.
const TOKEN = 'mcp-secret-token-DO-NOT-LEAK-7f3a';

const BASE_POLICY = `
version: "mcp-1"
rules:
  - id: block_repo_delete
    description: Never delete repositories
    action_patterns:
      - type: tool_call
        tool: acme-github__delete_repo
    disposition: block
  - id: review_merge
    description: Merges need review
    action_patterns:
      - type: tool_call
        tool: acme-github__merge_pr
    disposition: require_human_review
  - id: method_needed
    description: Ledger writes are blocked
    action_patterns:
      - type: tool_call
        tool: acme_ledger__query
        method: write
    disposition: block
`;

async function setup(policy = BASE_POLICY, extra: Partial<QuotaGateInitOptions> = {}) {
  const events: AuditEvent[] = [];
  const logs: string[] = [];
  const qg = await QuotaGate.init(
    {
      policySource: { text: policy, fileName: 'mcp.yaml' },
      agentId: 'agent-1',
      onAuditEvent: (e) => void events.push(e),
      onFlushError: 'silent',
      ...extra,
    },
    { logger: (m) => void logs.push(m) },
  );
  return { qg, events, logs };
}

function mockMcpClient(tools: { name: string; inputSchema?: unknown }[] = []) {
  let list = tools;
  return {
    setTools(t: typeof tools) {
      list = t;
    },
    callTool: vi.fn(async (params: { name: string; arguments?: Record<string, unknown> }) => ({
      content: [{ type: 'text', text: `ran ${params.name}` }],
    })),
    listTools: vi.fn(async () => ({ tools: list })),
    ping: vi.fn(async () => 'pong'),
  };
}

const schema = (props: Record<string, unknown>) => ({ type: 'object', properties: props });

// ---------------------------------------------------------------------------

describe('MCP naming (M5)', () => {
  it('builds and parses server__tool and company-server__tool', () => {
    expect(mcpToolName('github', 'create_issue')).toBe('github__create_issue');
    expect(mcpToolName('github', 'create_issue', 'acme')).toBe('acme-github__create_issue');
    expect(parseMcpToolName('acme-github__create_issue')).toEqual({
      company: 'acme',
      server: 'github',
      tool: 'create_issue',
    });
    expect(parseMcpToolName('acme_kb__search')).toEqual({
      company: null,
      server: 'acme_kb',
      tool: 'search',
    });
    for (const bad of ['plain_tool', '__x', 'a-b-c__x', 'Acme-github__x', 'gh__', 'a-__x']) {
      expect(parseMcpToolName(bad)).toBeNull();
    }
  });

  it('detects generic names by token', () => {
    expect(isGenericMcpName('github')).toBe(true);
    expect(isGenericMcpName('web_search')).toBe(true);
    expect(isGenericMcpName('GitHub')).toBe(true);
    expect(isGenericMcpName('acme_github')).toBe(false);
    expect(isGenericMcpName('ledger', ['ledger'])).toBe(true);
    expect(DEFAULT_GENERIC_MCP_NAMES).toContain('filesystem');
    expect(Object.isFrozen(DEFAULT_GENERIC_MCP_NAMES)).toBe(true);
  });

  it('lintMcpNames warns for generic unqualified servers and tools only', () => {
    expect(lintMcpNames({ server: 'github', tools: ['search', 'create_issue'] })).toEqual([
      { code: 'generic_mcp_name_unqualified', field: 'mcp.servers.github' },
      { code: 'generic_mcp_name_unqualified', field: 'mcp.servers.github.tools.search' },
    ]);
    expect(lintMcpNames({ server: 'github', company: 'acme', tools: ['search'] })).toEqual([]);
    expect(lintMcpNames({ server: 'acme_kb', tools: ['lookup'] })).toEqual([]);
  });

  it('lintPolicy flags generic unqualified MCP names in rules, tools, profiles and servers', () => {
    const p = parsePolicySource(
      `
version: "1"
default_disposition: warn
rules:
  - id: r1
    description: x
    action_patterns:
      - { type: tool_call, tool: github__delete_repo }
      - { type: tool_call, tool: acme-github__delete_repo }
      - { type: tool_call, tool: payments }
    disposition: block
tools:
  fs__read_file: {}
  acme-fs__read_file: {}
agents:
  a1:
    tools: [db__query.select]
mcp:
  servers:
    slack: {}
    email: { company: acme }
`,
      'p.yaml',
    );
    const generic = p.lint.filter((f) => f.code === 'generic_mcp_name_unqualified');
    expect(generic.map((f) => f.field).sort()).toEqual(
      [
        'agents.a1.tools[0]',
        'mcp.servers.slack',
        'rules[0].action_patterns[0].tool',
        'tools.fs__read_file',
      ].sort(),
    );
    // Override list: nothing is generic.
    expect(
      lintPolicy(p.document, { genericNames: ['nothing'] }).filter(
        (f) => f.code === 'generic_mcp_name_unqualified',
      ),
    ).toEqual([]);
  });

  it('honours mcp.generic_names in the policy file', () => {
    const p = parsePolicySource(
      `
version: "1"
rules:
  - id: r1
    description: x
    action_patterns: [{ type: tool_call, tool: ledger__write }]
    disposition: block
mcp:
  generic_names: [Ledger]
`,
      'p.yaml',
    );
    expect(p.document.mcp?.generic_names).toEqual(['ledger']);
    expect(p.lint).toEqual([
      { code: 'generic_mcp_name_unqualified', field: 'rules[0].action_patterns[0].tool' },
    ]);
  });

  it('rejects invalid mcp settings', () => {
    const bad = [
      'mcp: { servers: { my-server: {} } }',
      'mcp: { servers: { a__b: {} } }',
      'mcp: { servers: { gh: { company: ACME } } }',
      'mcp: { servers: { gh: { url: "http://x" } } }',
      'mcp: { schema_drift: ignore }',
      'mcp: { connector: { disposition: pass } }',
      'mcp: { other: 1 }',
    ];
    for (const extra of bad) {
      const src = `version: "1"\nrules:\n  - id: r\n    description: x\n    action_patterns: [{ type: tool_call, tool: t }]\n    disposition: warn\n${extra}\n`;
      expect(() => parsePolicySource(src, 'p.yaml'), extra).toThrow(PolicyFileError);
    }
  });
});

// ---------------------------------------------------------------------------

describe('guardMcpClient (MCP-2)', () => {
  it('runs allowed calls through the wrapped client with a frozen copy of the arguments', async () => {
    const { qg, events } = await setup();
    const client = mockMcpClient();
    const guarded = qg.guardMcpClient(client, { server: 'github', company: 'acme' });
    const args = { title: 'Bug', labels: ['x'] };
    const out = await guarded.callTool({ name: 'create_issue', arguments: args });
    expect(out).toEqual({ content: [{ type: 'text', text: 'ran create_issue' }] });
    const sent = client.callTool.mock.calls[0]![0];
    expect(sent.name).toBe('create_issue');
    expect(sent.arguments).toEqual(args);
    expect(sent.arguments).not.toBe(args);
    expect(Object.isFrozen(sent.arguments)).toBe(true);
    const ev = events.find((e) => e.event_type === 'tool_call_evaluated')!;
    expect(ev).toMatchObject({
      tool_name: 'acme-github__create_issue',
      mcp_server_name: 'github',
      mcp_company: 'acme',
      guard_status: 'guarded',
      disposition: 'pass',
      param_names: ['labels', 'title'],
    });
    // Other methods pass through.
    expect(await guarded.ping()).toBe('pong');
  });

  it('blocks with ToolCallDeniedError and never calls the server', async () => {
    const { qg } = await setup();
    const client = mockMcpClient();
    const guarded = qg.guardMcpClient(client, { server: 'github', company: 'acme' });
    const err = await guarded
      .callTool({ name: 'delete_repo', arguments: { repo: 'x' } })
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ToolCallDeniedError);
    expect(err).toMatchObject({ disposition: 'block', ruleId: 'block_repo_delete' });
    expect(client.callTool).not.toHaveBeenCalled();
  });

  it('takes the company qualifier from mcp.servers when not given in code', async () => {
    const { qg } = await setup(
      `${BASE_POLICY}mcp:\n  servers:\n    github: { company: acme }\n    acme_ledger: {}\n`,
    );
    const client = mockMcpClient();
    const guarded = qg.guardMcpClient(client, { server: 'github' });
    await expect(guarded.callTool({ name: 'delete_repo' })).rejects.toBeInstanceOf(
      ToolCallDeniedError,
    );
    expect(() => qg.guardMcpClient(client, { server: 'github', company: 'other' })).toThrow(
      TypeError,
    );
  });

  it('fails closed when the method field is missing', async () => {
    const { qg } = await setup();
    const client = mockMcpClient();
    const guarded = qg.guardMcpClient(client, { server: 'acme_ledger' });
    const err = await guarded
      .callTool({ name: 'query', arguments: { sql: 'select 1' } })
      .catch((e: unknown) => e);
    expect(err).toMatchObject({
      disposition: 'error_blocked',
      reasonCode: 'condition_not_evaluable',
    });
    // Without arguments at all: still fails closed.
    await expect(guarded.callTool({ name: 'query' })).rejects.toMatchObject({
      disposition: 'error_blocked',
    });
    await guarded.callTool({ name: 'query', arguments: { method: 'read' } });
    expect(client.callTool).toHaveBeenCalledTimes(1);
  });

  it('fails closed on missing or malformed callTool params', async () => {
    const { qg } = await setup();
    const client = mockMcpClient();
    const guarded = qg.guardMcpClient(client, { server: 'acme_kb' }) as unknown as {
      callTool: (p: unknown) => Promise<unknown>;
    };
    for (const bad of [
      undefined,
      null,
      {},
      { name: '' },
      { name: 5 },
      { name: 'x', arguments: 'y' },
    ]) {
      await expect(guarded.callTool(bad)).rejects.toMatchObject({
        disposition: 'error_blocked',
        reasonCode: 'mcp_params_malformed',
      });
    }
    expect(client.callTool).not.toHaveBeenCalled();
  });

  it('enforces mcp.servers and per-server tool allowlists', async () => {
    const { qg } = await setup(
      `${BASE_POLICY}mcp:\n  servers:\n    acme_kb:\n      tools: [lookup]\n`,
    );
    const client = mockMcpClient();
    const kb = qg.guardMcpClient(client, { server: 'acme_kb' });
    await kb.callTool({ name: 'lookup', arguments: {} });
    await expect(kb.callTool({ name: 'export_all' })).rejects.toMatchObject({
      reasonCode: 'mcp_tool_not_allowed',
    });
    const other = qg.guardMcpClient(client, { server: 'acme_crm' });
    await expect(other.callTool({ name: 'lookup' })).rejects.toMatchObject({
      reasonCode: 'mcp_server_not_allowed',
    });
    expect(client.callTool).toHaveBeenCalledTimes(1);
  });

  it('runs reviews with binding to the frozen input', async () => {
    const reviews: HumanReviewRequest[] = [];
    const { qg, events } = await setup(BASE_POLICY, {
      onHumanReview: (r) => {
        reviews.push(r);
        return { decision: 'approve', inputHash: r.inputHash };
      },
    });
    const client = mockMcpClient();
    const guarded = qg.guardMcpClient(client, { server: 'github', company: 'acme' });
    await guarded.callTool({ name: 'merge_pr', arguments: { pr: 7 } });
    expect(reviews[0]!.toolName).toBe('acme-github__merge_pr');
    expect(client.callTool.mock.calls[0]![0].arguments).toBe(reviews[0]!.input);
    expect(events.find((e) => e.event_type === 'review_resolved')?.binding_result).toBe('bound');

    const { qg: noReviewer } = await setup();
    const c2 = mockMcpClient();
    await expect(
      noReviewer.guardMcpClient(c2, { server: 'github', company: 'acme' }).callTool({
        name: 'merge_pr',
        arguments: { pr: 7 },
      }),
    ).rejects.toMatchObject({ disposition: 'escalated' });
    expect(c2.callTool).not.toHaveBeenCalled();
  });

  it('logs a lint warning for generic unqualified names', async () => {
    const { qg, logs } = await setup();
    const client = mockMcpClient([{ name: 'search' }, { name: 'acme_lookup' }]);
    const guarded = qg.guardMcpClient(client, { server: 'github' });
    await guarded.listTools();
    expect(logs).toContain('mcp lint: generic_mcp_name_unqualified at mcp.servers.github');
    expect(logs).toContain(
      'mcp lint: generic_mcp_name_unqualified at mcp.servers.github.tools.search',
    );
    expect(logs.some((l) => l.includes('acme_lookup'))).toBe(false);
    logs.length = 0;
    qg.guardMcpClient(client, { server: 'github', company: 'acme' });
    expect(logs).toEqual([]);
  });

  it('validates its options', async () => {
    const { qg } = await setup();
    const client = mockMcpClient();
    expect(() => qg.guardMcpClient(client, { server: 'my-server' })).toThrow(TypeError);
    expect(() => qg.guardMcpClient(client, { server: 'a__b' })).toThrow(TypeError);
    expect(() => qg.guardMcpClient(client, { server: 'gh', company: 'Acme' })).toThrow(TypeError);
    expect(() => qg.guardMcpClient(client, { server: 'gh', pinnedSchemaHash: 'x' })).toThrow(
      TypeError,
    );
    expect(() => qg.guardMcpClient({} as never, { server: 'gh' })).toThrow(TypeError);
    expect(() =>
      new QuotaGate({}, { logger: () => {} }).guardMcpClient(client, { server: 'gh' }),
    ).toThrow(/QuotaGate.init/);
  });
});

// ---------------------------------------------------------------------------

describe('MCP schema pinning and drift (MCP-3)', () => {
  const v1 = [
    { name: 'merge_pr', inputSchema: schema({ pr: { type: 'number' } }) },
    { name: 'create_issue', inputSchema: schema({ title: { type: 'string' } }) },
  ];

  it('pins the first complete list and reports drift without content', async () => {
    const { qg, events } = await setup();
    const client = mockMcpClient(v1);
    const guarded = qg.guardMcpClient(client, { server: 'github', company: 'acme' });
    await guarded.listTools();
    const pinned = events.find((e) => e.event_type === 'mcp_schema_pinned')!;
    expect(pinned.schema_hash).toBe(hashMcpToolList(v1).schemaHash);

    client.setTools([
      v1[0]!,
      { name: 'create_issue', inputSchema: schema({ title: { type: 'string' }, body: {} }) },
      { name: 'new_tool', inputSchema: schema({}) },
    ]);
    await guarded.listTools();
    await guarded.listTools(); // same list: reported once
    const drift = events.filter((e) => e.event_type === 'mcp_schema_drift');
    expect(drift).toHaveLength(1);
    expect(drift[0]).toMatchObject({
      mcp_server_name: 'github',
      mcp_company: 'acme',
      pinned_schema_hash: pinned.schema_hash,
      disposition: 'warn',
    });
    expect(drift[0]!.drift_tools!.sort()).toEqual(['create_issue', 'new_tool']);
    expect(JSON.stringify(drift)).not.toContain('properties');

    // Default: drifted tool without an explicit rule warns but runs; unchanged tool passes.
    await guarded.callTool({ name: 'create_issue', arguments: { title: 't' } });
    const ev = events.filter((e) => e.event_type === 'tool_call_evaluated').at(-1)!;
    expect(ev).toMatchObject({ disposition: 'warn', reason_code: 'mcp_schema_drift' });
    expect(client.callTool).toHaveBeenCalledTimes(1);
  });

  it('blocks drifted tools that have an explicit rule (fail closed)', async () => {
    const { qg, events } = await setup(BASE_POLICY, { onHumanReview: () => 'approve' });
    const client = mockMcpClient(v1);
    const guarded = qg.guardMcpClient(client, { server: 'github', company: 'acme' });
    await guarded.listTools();
    client.setTools([{ name: 'merge_pr', inputSchema: schema({ pr: {}, force: {} }) }, v1[1]!]);
    await guarded.listTools();
    expect(events.find((e) => e.event_type === 'mcp_schema_drift')?.disposition).toBe('block');
    await expect(
      guarded.callTool({ name: 'merge_pr', arguments: { pr: 1 } }),
    ).rejects.toMatchObject({ disposition: 'block', reasonCode: 'mcp_schema_drift' });
    expect(client.callTool).not.toHaveBeenCalled();
  });

  it('schema_drift: block blocks every drifted tool', async () => {
    const { qg } = await setup(`${BASE_POLICY}mcp:\n  schema_drift: block\n`);
    const client = mockMcpClient(v1);
    const guarded = qg.guardMcpClient(client, { server: 'acme_kb' });
    await guarded.listTools();
    client.setTools([v1[0]!]); // create_issue removed
    await guarded.listTools();
    await expect(guarded.callTool({ name: 'create_issue' })).rejects.toMatchObject({
      reasonCode: 'mcp_schema_drift',
    });
    await guarded.callTool({ name: 'merge_pr', arguments: { pr: 1 } });
    expect(client.callTool).toHaveBeenCalledTimes(1);
  });

  it('compares with a pinned hash supplied in config', async () => {
    const { qg, events } = await setup(`${BASE_POLICY}mcp:\n  schema_drift: block\n`);
    const ok = qg.guardMcpClient(mockMcpClient(v1), {
      server: 'acme_kb',
      pinnedSchemaHash: hashMcpToolList(v1).schemaHash,
    });
    await ok.listTools();
    expect(events.at(-1)?.event_type).toBe('mcp_schema_pinned');

    const client = mockMcpClient(v1);
    const bad = qg.guardMcpClient(client, { server: 'acme_kb', pinnedSchemaHash: 'a'.repeat(64) });
    await bad.listTools();
    expect(events.at(-1)).toMatchObject({ event_type: 'mcp_schema_drift', disposition: 'block' });
    await expect(bad.callTool({ name: 'merge_pr', arguments: { pr: 1 } })).rejects.toMatchObject({
      reasonCode: 'mcp_schema_drift',
    });
  });

  it('assembles paginated listTools results before pinning', async () => {
    const { qg, events } = await setup();
    const pages = [{ tools: [v1[0]], nextCursor: 'p2' }, { tools: [v1[1]] }];
    let i = 0;
    const client = {
      callTool: vi.fn(async () => ({})),
      listTools: vi.fn(async () => pages[i++ % 2]),
    };
    const guarded = qg.guardMcpClient(client, { server: 'acme_kb' });
    expect(await guarded.listTools()).toBe(pages[0]); // result returned unchanged
    expect(events.some((e) => e.event_type === 'mcp_schema_pinned')).toBe(false);
    await guarded.listTools();
    expect(events.find((e) => e.event_type === 'mcp_schema_pinned')?.schema_hash).toBe(
      hashMcpToolList(v1).schemaHash,
    );
  });
});

// ---------------------------------------------------------------------------

function connectorParams(
  over: Record<string, unknown> = {},
  toolset: Record<string, unknown> = {},
) {
  return {
    ...baseParams,
    mcp_servers: [
      {
        type: 'url',
        url: 'https://mcp.example.com/sse',
        name: 'github',
        authorization_token: TOKEN,
      },
    ],
    tools: [{ type: 'mcp_toolset', mcp_server_name: 'github', ...toolset }],
    ...over,
  };
}

function mcpResponse(): Anthropic.Message {
  return mockMessage({
    content: [
      {
        type: 'mcp_tool_use',
        id: 'mcptoolu_1',
        name: 'create_issue',
        server_name: 'github',
        input: { title: 'secret title', body: 'secret body' },
      },
      {
        type: 'mcp_tool_result',
        tool_use_id: 'mcptoolu_1',
        is_error: false,
        content: [{ type: 'text', text: 'secret result' }],
      },
      { type: 'text', text: 'done', citations: null },
    ] as unknown as Anthropic.Message['content'],
  });
}

function rawMcpEvents(): unknown[] {
  return [
    { type: 'message_start', message: { ...mcpResponse(), content: [], stop_reason: null } },
    {
      type: 'content_block_start',
      index: 0,
      content_block: {
        type: 'mcp_tool_use',
        id: 'mcptoolu_1',
        name: 'create_issue',
        server_name: 'github',
        input: {},
      },
    },
    {
      type: 'content_block_delta',
      index: 0,
      delta: { type: 'input_json_delta', partial_json: '{"title":"se' },
    },
    {
      type: 'content_block_delta',
      index: 0,
      delta: { type: 'input_json_delta', partial_json: 'cret"}' },
    },
    { type: 'content_block_stop', index: 0 },
    {
      type: 'content_block_start',
      index: 1,
      content_block: {
        type: 'mcp_tool_result',
        tool_use_id: 'mcptoolu_1',
        is_error: true,
        content: [],
      },
    },
    { type: 'content_block_stop', index: 1 },
    { type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 5 } },
    { type: 'message_stop' },
  ];
}

function mockAnthropic(message: Anthropic.Message = mcpResponse()) {
  const make = () => ({
    create: vi.fn(async (params: { stream?: boolean }) =>
      params.stream ? new MockRawStream(rawMcpEvents()) : message,
    ),
    parse: vi.fn(async () => message),
    stream: vi.fn(() => new MockMessageStream([], message)),
  });
  return { messages: make(), beta: { messages: make(), other: 1 } };
}

describe('Anthropic MCP connector requests (MCP-4)', () => {
  it('passes without an mcp section and records an unguarded warn event', async () => {
    const { qg, events } = await setup();
    const a = mockAnthropic(mockMessage());
    const claude = qg.wrap(a);
    const params = connectorParams();
    const snapshot = JSON.parse(JSON.stringify(params)) as unknown;
    await claude.messages.create(params as never);
    expect(a.messages.create.mock.calls[0]![0]).toBe(params); // same object, unchanged
    expect(params).toEqual(snapshot);
    const ev = events.find((e) => e.event_type === 'mcp_connector_evaluated')!;
    expect(ev).toMatchObject({
      disposition: 'warn',
      reason_code: 'mcp_connector_unguarded',
      mcp_server_names: ['github'],
      guard_status: 'unguarded',
    });
  });

  it('ignores requests that do not use the connector', async () => {
    const { qg, events } = await setup();
    const a = mockAnthropic(mockMessage());
    await qg.wrap(a).messages.create(baseParams as never);
    expect(events.some((e) => e.event_type.startsWith('mcp_'))).toBe(false);
  });

  it('blocks servers outside mcp.servers before the request is sent', async () => {
    const { qg, events } = await setup(`${BASE_POLICY}mcp:\n  servers:\n    acme_kb: {}\n`);
    const a = mockAnthropic();
    const claude = qg.wrap(a);
    const err = await claude.messages.create(connectorParams() as never).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(PolicyViolationError);
    expect(err).toMatchObject({ ruleType: 'mcp_connector' });
    expect(a.messages.create).not.toHaveBeenCalled();
    expect(events.at(-1)).toMatchObject({
      disposition: 'block',
      reason_code: 'mcp_server_not_allowed',
    });
    // stream() is synchronous: it throws.
    expect(() => (claude.messages as unknown as AnyMessages).stream(connectorParams())).toThrow(
      PolicyViolationError,
    );
    expect(a.messages.stream).not.toHaveBeenCalled();
  });

  it('checks the server URL when the policy pins one', async () => {
    const { qg } = await setup(
      `${BASE_POLICY}mcp:\n  servers:\n    github: { company: acme, url: "https://other.example.com/sse" }\n`,
    );
    const a = mockAnthropic();
    await expect(qg.wrap(a).messages.create(connectorParams() as never)).rejects.toMatchObject({
      reason: expect.stringContaining('mcp_server_url_mismatch'),
    });
  });

  it('respects the toolset allowlist when computing exposed tools', async () => {
    const policy = `${BASE_POLICY}mcp:\n  servers:\n    github:\n      company: acme\n      tools: [create_issue, list_issues]\n`;
    const { qg, events } = await setup(policy);
    const a = mockAnthropic();
    const claude = qg.wrap(a);
    // default_config enabled (implicit): every server tool is exposed -> not restricted.
    await expect(claude.messages.create(connectorParams() as never)).rejects.toMatchObject({
      reason: expect.stringContaining('mcp_toolset_not_restricted'),
    });
    // Disabled by default, only allowed tools enabled -> pass.
    await claude.messages.create(
      connectorParams(
        {},
        {
          default_config: { enabled: false },
          configs: { create_issue: { enabled: true }, list_issues: { enabled: true } },
        },
      ) as never,
    );
    expect(events.at(-2)).toMatchObject({
      event_type: 'mcp_connector_evaluated',
      disposition: 'pass',
      mcp_tool_names: ['acme-github__create_issue', 'acme-github__list_issues'],
    });
    // A tool outside the allowlist is enabled -> block.
    await expect(
      claude.messages.create(
        connectorParams(
          {},
          {
            default_config: { enabled: false },
            configs: { create_issue: { enabled: true }, delete_branch: { enabled: true } },
          },
        ) as never,
      ),
    ).rejects.toMatchObject({ reason: expect.stringContaining('mcp_tool_not_allowed') });
    expect(a.messages.create).toHaveBeenCalledTimes(1);
  });

  it('blocks when an exposed tool has a block or review rule it cannot enforce', async () => {
    const policy = `${BASE_POLICY}mcp:\n  servers:\n    github: { company: acme }\n`;
    const { qg } = await setup(policy);
    const a = mockAnthropic();
    const claude = qg.wrap(a);
    await expect(claude.messages.create(connectorParams() as never)).rejects.toMatchObject({
      ruleName: expect.stringMatching(/block_repo_delete|review_merge/),
    });
    // Excluding both ruled tools makes the request acceptable.
    await claude.messages.create(
      connectorParams(
        {},
        {
          configs: { delete_repo: { enabled: false }, merge_pr: { enabled: false } },
        },
      ) as never,
    );
    expect(a.messages.create).toHaveBeenCalledTimes(1);
  });

  it('connector.disposition: warn reports instead of blocking', async () => {
    const { qg, events } = await setup(
      `${BASE_POLICY}mcp:\n  connector: { disposition: warn }\n  servers:\n    acme_kb: {}\n`,
    );
    const a = mockAnthropic(mockMessage());
    await qg.wrap(a).messages.create(connectorParams() as never);
    expect(a.messages.create).toHaveBeenCalledTimes(1);
    expect(events.find((e) => e.event_type === 'mcp_connector_evaluated')).toMatchObject({
      disposition: 'warn',
      reason_code: 'mcp_server_not_allowed',
    });
  });

  it('fails closed on malformed connector params', async () => {
    const { qg } = await setup();
    const a = mockAnthropic();
    const claude = qg.wrap(a);
    const bad = [
      connectorParams({ mcp_servers: 'github' }),
      connectorParams({ mcp_servers: [{ url: 'https://x' }] }),
      connectorParams({ mcp_servers: undefined }),
      connectorParams({}, { mcp_server_name: 'unknown' }),
      connectorParams({}, { default_config: { enabled: 'yes' } }),
      connectorParams({}, { configs: { x: true } }),
    ];
    for (const p of bad) {
      await expect(claude.messages.create(p as never)).rejects.toMatchObject({
        reason: expect.stringContaining('mcp_request_malformed'),
      });
    }
    expect(a.messages.create).not.toHaveBeenCalled();
  });

  it('also checks client.beta.messages without adding spans there', async () => {
    const { qg } = await setup(`${BASE_POLICY}mcp:\n  servers:\n    acme_kb: {}\n`);
    const a = mockAnthropic();
    const claude = qg.wrap(a);
    expect(claude.beta).toBe(claude.beta); // stable proxy
    expect(claude.beta.other).toBe(1);
    await expect(claude.beta.messages.create(connectorParams() as never)).rejects.toBeInstanceOf(
      PolicyViolationError,
    );
    expect(a.beta.messages.create).not.toHaveBeenCalled();
    await claude.beta.messages.create(baseParams as never);
    expect(a.beta.messages.create).toHaveBeenCalledTimes(1);
  });

  it('never reads, stores or emits authorization_token', async () => {
    const webhookBodies: string[] = [];
    const fetch = vi.fn(async (_u: unknown, init?: RequestInit) => {
      webhookBodies.push(String(init?.body));
      return new Response('', { status: 200 });
    });
    const { qg, events, logs } = await setup(`${BASE_POLICY}mcp:\n  servers:\n    acme_kb: {}\n`, {
      webhook: { url: 'https://hooks.example.com/qg', secret: 'test-secret-0123456789abcdef' },
      fetch,
    });
    let reads = 0;
    const server = { type: 'url', url: 'https://mcp.example.com/sse', name: 'github' };
    Object.defineProperty(server, 'authorization_token', {
      enumerable: true,
      get() {
        reads++;
        return TOKEN;
      },
    });
    const a = mockAnthropic();
    const claude = qg.wrap(a);
    await claude.messages
      .create(connectorParams({ mcp_servers: [server] }) as never)
      .catch(() => {});
    await qg.flush();
    expect(reads).toBe(0);
    const all = JSON.stringify(events) + logs.join('\n') + webhookBodies.join('\n');
    expect(all).not.toContain(TOKEN);
    expect(all).not.toContain('mcp.example.com');
    expect(webhookBodies.length).toBeGreaterThan(0);
    await qg.shutdown();
  });
});

describe('Connector responses: mcp_tool_use (MCP-4)', () => {
  const policy = `${BASE_POLICY}mcp:\n  servers:\n    github: { company: acme }\n`;
  const allowed = () =>
    connectorParams(
      {},
      { configs: { delete_repo: { enabled: false }, merge_pr: { enabled: false } } },
    );

  function assertObserved(events: AuditEvent[], result: 'ok' | 'error') {
    const obs = events.filter((e) => e.event_type === 'mcp_tool_observed');
    expect(obs).toHaveLength(1);
    expect(obs[0]).toMatchObject({
      tool_name: 'acme-github__create_issue',
      mcp_server_name: 'github',
      mcp_company: 'acme',
      guard_status: 'unguarded',
      mcp_result_status: result,
    });
    const text = JSON.stringify(events);
    expect(text).not.toContain('secret');
    expect(text).not.toContain(TOKEN);
  }

  it('create (non-streaming)', async () => {
    const { qg, events } = await setup(policy);
    const claude = qg.wrap(mockAnthropic());
    const msg = await claude.messages.create(allowed() as never);
    expect((msg as Anthropic.Message).content).toHaveLength(3); // response untouched
    await tick();
    assertObserved(events, 'ok');
    expect(events.find((e) => e.event_type === 'mcp_tool_observed')?.param_names).toEqual([
      'body',
      'title',
    ]);
  });

  it('parse', async () => {
    const { qg, events } = await setup(policy);
    await (qg.wrap(mockAnthropic()).messages as unknown as AnyMessages).parse(allowed());
    await tick();
    assertObserved(events, 'ok');
  });

  it('create with stream: true (raw events)', async () => {
    const { qg, events } = await setup(policy);
    const stream = (await qg.wrap(mockAnthropic()).messages.create({
      ...allowed(),
      stream: true,
    } as never)) as unknown as AsyncIterable<unknown>;
    const seen: unknown[] = [];
    for await (const e of stream) seen.push(e);
    expect(seen).toEqual(rawMcpEvents()); // chunks pass through unchanged
    assertObserved(events, 'error');
    expect(events.find((e) => e.event_type === 'mcp_tool_observed')?.param_names).toEqual([
      'title',
    ]);
  });

  it('messages.stream (MessageStream finalMessage)', async () => {
    const { qg, events } = await setup(policy);
    const s = (qg.wrap(mockAnthropic()).messages as unknown as AnyMessages).stream(
      allowed(),
    ) as MockMessageStream;
    await s.finalMessage();
    assertObserved(events, 'ok');
  });

  it('beta.messages.create', async () => {
    const { qg, events } = await setup(policy);
    await qg.wrap(mockAnthropic()).beta.messages.create(allowed() as never);
    await tick();
    assertObserved(events, 'ok');
  });

  it('checkToolCalls evaluates mcp_tool_use blocks as advisory and unguarded', async () => {
    const { qg, events } = await setup(policy);
    const msg = mcpResponse();
    (msg.content as unknown as Record<string, unknown>[]).push({
      type: 'mcp_tool_use',
      id: 'mcptoolu_2',
      name: 'delete_repo',
      server_name: 'github',
      input: {},
    });
    const checks = qg.checkToolCalls(msg);
    expect(checks.map((c) => [c.toolName, c.blockType, c.unguarded, c.allowed])).toEqual([
      ['acme-github__create_issue', 'mcp_tool_use', true, true],
      ['acme-github__delete_repo', 'mcp_tool_use', true, false],
    ]);
    expect(events.filter((e) => e.guard_status === 'unguarded')).toHaveLength(2);
    // Plain tool_use blocks are still reported, now with blockType.
    const plain = qg.checkToolCalls(
      mockMessage({
        content: [
          { type: 'tool_use', id: 't1', name: 'x', input: {} },
        ] as Anthropic.Message['content'],
      }),
    );
    expect(plain[0]).toMatchObject({ blockType: 'tool_use', allowed: true });
    expect(plain[0]!.unguarded).toBeUndefined();
  });

  it('non-init instances are unaffected by connector params', async () => {
    const qg = new QuotaGate({ onFlushError: 'silent' }, { logger: () => {} });
    const a = mockAnthropic();
    await qg.wrap(a).messages.create(connectorParams() as never);
    expect(a.messages.create).toHaveBeenCalledTimes(1);
    expect(qg.wrap(a).beta).toBe(a.beta);
  });
});
