import { fileURLToPath } from 'node:url';
import { describe, expect, it, vi } from 'vitest';
import { QuotaGate } from '../src/quotagate.js';
import { parsePolicySource } from '../src/governance/schema.js';
import type { AuditEvent } from '../src/governance/types.js';

// WP2: default disposition, declared tools and agent profiles. All data is synthetic.
const STRICT = fileURLToPath(
  new URL('../examples/policies/fintech-default-deny.yaml', import.meta.url),
);
const FINTECH = fileURLToPath(new URL('../examples/policies/fintech.yaml', import.meta.url));

const policy = (yaml: string) => parsePolicySource(yaml, 'p.yaml');

async function init(text: string, agentId = 'support-agent') {
  const events: AuditEvent[] = [];
  const logs: string[] = [];
  const qg = await QuotaGate.init(
    {
      policySource: { text, fileName: 'p.yaml' },
      agentId,
      onAuditEvent: (e) => void events.push(e),
    },
    { logger: (m) => void logs.push(m) },
  );
  return { qg, events, logs };
}

const RULE = `
rules:
  - id: transfer_limit
    description: d
    action_patterns:
      - type: tool_call
        tool: payments
        method: initiate_transfer
        param_conditions: { amount: { gt: 5000 } }
    disposition: require_human_review
`;

describe('policy schema (WP2)', () => {
  it('parses default_disposition, tools and agents', () => {
    const p = policy(`version: '2'
default_disposition: block
tools:
  payments: { effect: financial, methods: [get_balance, initiate_transfer] }
  kb:
agents:
  support-agent: { tools: [payments.get_balance, kb] }
${RULE}`);
    expect(p.document.default_disposition).toBe('block');
    expect(p.document.tools?.payments).toEqual({
      effect: 'financial',
      methods: ['get_balance', 'initiate_transfer'],
    });
    expect(p.document.tools?.kb).toEqual({});
    expect(p.document.agents?.['support-agent']?.tools).toEqual(['payments.get_balance', 'kb']);
    expect(p.lint).toEqual([]);
  });

  it('a v1 policy has no scope fields and no lint findings', async () => {
    const qg = await QuotaGate.init({ policyFile: FINTECH }, { logger: () => {} });
    const d = qg.evaluateToolCall('send_email', { to: 'x@example.test' });
    expect(d).toMatchObject({ disposition: 'pass', reasonCode: 'no_rule_matched' });
  });

  it.each([
    ['default_disposition: deny', 'invalid_value'],
    ['tools: { "bad.name": {} }', 'invalid_tool_name'],
    ['tools: { payments: { effect: money } }', 'invalid_value'],
    ['tools: { payments: { methods: [] } }', 'invalid_type'],
    ['tools: { payments: { method_field: "__proto__" } }', 'invalid_path'],
    ['tools: { payments: { colour: red } }', 'unknown_field'],
    ['agents: { a: { tools: ["pay ments"] } }', 'invalid_value'],
    ['agents: { a: { tools: ["payments."] } }', 'invalid_value'],
    ['agents: { a: { tools: payments } }', 'invalid_type'],
    ['agents: { "a b": { tools: [] } }', 'invalid_agent_id'],
  ])('rejects %s', (line, code) => {
    expect(() => policy(`version: '2'\n${line}\n${RULE}`)).toThrow(
      expect.objectContaining({ code }) as Error,
    );
  });

  it('lints high-impact tools with no rule and profile entries that are not declared', () => {
    const p = policy(`version: '2'
tools:
  payments: { effect: financial, methods: [initiate_transfer] }
  notify: { effect: external_send }
agents:
  a: { tools: [notify, payments.refund, ledger] }
${RULE}`);
    expect(p.lint).toEqual([
      { code: 'high_impact_tool_without_rule', field: 'tools.notify' },
      { code: 'profile_tool_not_declared', field: 'agents.a.tools[1]' },
      { code: 'profile_tool_not_declared', field: 'agents.a.tools[2]' },
    ]);
  });

  it('init logs lint findings without values', async () => {
    const h = await init(`version: '2'
tools: { notify: { effect: external_send } }
${RULE}`);
    expect(h.logs).toContain('policy lint (p.yaml): high_impact_tool_without_rule at tools.notify');
  });
});

describe('default disposition and profiles (WP2)', () => {
  it('default pass keeps v1 behaviour for undeclared tools (PI-2, P2a)', async () => {
    const h = await init(`version: '2'
tools: { payments: { methods: [get_balance] } }
agents: { other: { tools: [] } }
${RULE}`);
    expect(h.qg.evaluateToolCall('send_email', {}).disposition).toBe('pass');
  });

  it('probe T6 and T7: undeclared method and undeclared tool get the default', async () => {
    const qg = await QuotaGate.init(
      { policyFile: STRICT, agentId: 'support-agent' },
      { logger: () => {} },
    );
    expect(
      qg.evaluateToolCall('payments', { method: 'transfer_funds', amount: 90_000 }),
    ).toMatchObject({ disposition: 'block', reasonCode: 'tool_not_declared', ruleId: null });
    expect(qg.evaluateToolCall('send_email', { to: 'x@example.test' })).toMatchObject({
      disposition: 'block',
      reasonCode: 'tool_not_declared',
    });
    expect(
      qg.evaluateToolCall('payments', { method: 'get_balance', account_id: 'TEST-1' }),
    ).toMatchObject({ disposition: 'pass', reasonCode: 'no_rule_matched' });
  });

  it('without a tools section, a call is in scope only if a rule matched it', async () => {
    const h = await init(`version: '2'\ndefault_disposition: require_human_review\n${RULE}`);
    expect(
      h.qg.evaluateToolCall('payments', { method: 'initiate_transfer', amount: 10 }),
    ).toMatchObject({ disposition: 'escalated', reasonCode: 'tool_not_declared' });
    expect(
      h.qg.evaluateToolCall('payments', { method: 'initiate_transfer', amount: 9000 }),
    ).toMatchObject({ disposition: 'escalated', reasonCode: 'rule_matched' });
  });

  it('agent profiles limit tools per agent; unknown agents get the default', async () => {
    const qg = await QuotaGate.init(
      { policyFile: STRICT, agentId: 'support-agent' },
      { logger: () => {} },
    );
    const refund = { method: 'refund', amount: 20 };
    expect(qg.evaluateToolCall('payments', refund)).toMatchObject({
      disposition: 'block',
      reasonCode: 'tool_not_in_agent_profile',
    });
    expect(qg.evaluateToolCall('payments', refund, { agentId: 'disputes-agent' })).toMatchObject({
      disposition: 'pass',
    });
    expect(qg.evaluateToolCall('payments', refund, { agentId: 'intruder' })).toMatchObject({
      disposition: 'block',
      reasonCode: 'agent_profile_missing',
    });
    expect(qg.evaluateToolCall('payments', refund, { agentId: '__proto__' }).reasonCode).toBe(
      'agent_profile_missing',
    );
  });

  it('strictest wins between rules and the default', async () => {
    const h = await init(`version: '2'
default_disposition: warn
tools: { payments: { methods: [initiate_transfer] } }
rules:
  - id: no_close
    description: d
    action_patterns: [{ type: tool_call, tool: '*', method: close_account }]
    disposition: block
`);
    expect(h.qg.evaluateToolCall('ledger', { method: 'close_account' })).toMatchObject({
      disposition: 'block',
      ruleId: 'no_close',
    });
    expect(h.qg.evaluateToolCall('ledger', { method: 'read' })).toMatchObject({
      disposition: 'warn',
      reasonCode: 'tool_not_declared',
    });
  });

  it('guardTool enforces the default and the review path works for it', async () => {
    const reviews: string[] = [];
    const events: AuditEvent[] = [];
    const qg = await QuotaGate.init(
      {
        policySource: {
          text: `version: '2'
default_disposition: require_human_review
tools: { kb: {} }
${RULE}`,
          fileName: 'p.yaml',
        },
        onAuditEvent: (e) => void events.push(e),
        onHumanReview: (r) => (reviews.push(r.reasonCode), 'approve'),
      },
      { logger: () => {} },
    );
    const exec = vi.fn(async () => 'sent');
    await expect(qg.guardTool('notify', exec)({ to: 'x@example.test' })).resolves.toBe('sent');
    expect(reviews).toEqual(['tool_not_declared']);
    expect(events.find((e) => e.event_type === 'tool_call_evaluated')).toMatchObject({
      disposition: 'escalated',
      reason_code: 'tool_not_declared',
      rule_id: null,
    });
  });

  it('checkToolCalls applies the default and the agent profile', async () => {
    const qg = await QuotaGate.init(
      { policyFile: STRICT, agentId: 'support-agent' },
      { logger: () => {} },
    );
    const checks = qg.checkToolCalls({
      content: [
        { type: 'tool_use', id: 't1', name: 'send_email', input: {} },
        { type: 'tool_use', id: 't2', name: 'payments', input: { method: 'get_balance' } },
      ],
    });
    expect(checks.map((c) => [c.toolUseId, c.allowed])).toEqual([
      ['t1', false],
      ['t2', true],
    ]);
  });

  it('declared tool methods are reported on events', async () => {
    const events: AuditEvent[] = [];
    const qg = await QuotaGate.init(
      { policyFile: STRICT, agentId: 'support-agent', onAuditEvent: (e) => void events.push(e) },
      { logger: () => {} },
    );
    await qg.guardTool('payments', async () => 1)({ method: 'get_balance', account_id: 'TEST-1' });
    expect(events.find((e) => e.event_type === 'tool_call_evaluated')?.tool_method).toBe(
      'get_balance',
    );
  });
});
