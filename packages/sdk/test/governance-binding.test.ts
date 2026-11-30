import { fileURLToPath } from 'node:url';
import { describe, expect, it, vi } from 'vitest';
import { QuotaGate } from '../src/quotagate.js';
import { ToolCallDeniedError } from '../src/governance/errors.js';
import { frozenCopy } from '../src/governance/freeze.js';
import { canonicalJson, sha256Hex } from '../src/governance/hash.js';
import type {
  AuditEvent,
  HumanReviewRequest,
  QuotaGateInitOptions,
} from '../src/governance/types.js';

// WP1: bound approvals and frozen inputs (decision PI-8: always on). All data is synthetic.
const FINTECH = fileURLToPath(new URL('../examples/policies/fintech.yaml', import.meta.url));

async function setup(extra: Partial<QuotaGateInitOptions> = {}) {
  const events: AuditEvent[] = [];
  const logs: string[] = [];
  const qg = await QuotaGate.init(
    { policyFile: FINTECH, agentId: 'agent-1', onAuditEvent: (e) => void events.push(e), ...extra },
    { logger: (m) => void logs.push(m) },
  );
  return { qg, events, logs };
}

const transfer = (amount: number, country = 'GB') => ({
  method: 'initiate_transfer',
  amount,
  beneficiary: { country, iban: 'GB00TEST00000000000001' },
});

describe('frozenCopy', () => {
  it('deep-copies and freezes JSON-like values', () => {
    const src = { a: [1, { b: 'x' }], d: new Date(0), n: null, big: 10n };
    const r = frozenCopy(src);
    expect(r.ok).toBe(true);
    const v = (r as { value: typeof src }).value;
    expect(v).toEqual(src);
    expect(v).not.toBe(src);
    expect(Object.isFrozen(v) && Object.isFrozen(v.a) && Object.isFrozen(v.a[1])).toBe(true);
    src.a.push(2);
    expect(v.a).toHaveLength(2);
  });

  it('keeps an own __proto__ key as data and does not change the prototype', () => {
    const src = JSON.parse('{"__proto__": {"polluted": true}, "x": 1}') as Record<string, unknown>;
    const v = (frozenCopy(src) as { value: Record<string, unknown> }).value;
    expect(Object.getPrototypeOf(v)).toBe(Object.prototype);
    expect(Object.keys(v)).toEqual(['__proto__', 'x']);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it('reads each getter once', () => {
    let reads = 0;
    const src = {
      get amount() {
        reads++;
        return reads === 1 ? 100 : 50_000;
      },
    };
    const v = (frozenCopy(src) as { value: { amount: number } }).value;
    expect([v.amount, v.amount, reads]).toEqual([100, 100, 1]);
  });

  it('refuses functions, class instances, maps, symbols and cycles', () => {
    const cyc: Record<string, unknown> = {};
    cyc.self = cyc;
    class Payee {
      iban = 'x';
    }
    for (const bad of [() => 1, new Payee(), new Map(), Symbol('s'), cyc, { f: () => 1 }]) {
      expect(frozenCopy(bad).ok).toBe(false);
    }
    const shared = { k: 1 };
    expect(frozenCopy({ a: shared, b: shared }).ok).toBe(true); // shared, not cyclic
  });

  it('refuses very deep input', () => {
    let deep: unknown = 1;
    for (let i = 0; i < 100; i++) deep = { d: deep };
    expect(frozenCopy(deep).ok).toBe(false);
  });
});

describe('guardTool binding (WP1)', () => {
  it('probe 3a: a reviewer that mutates the input cannot change what runs', async () => {
    const h = await setup({
      onHumanReview: (r) => {
        try {
          (r.input as { amount: number }).amount = 50_000;
        } catch {
          // frozen: the write throws in strict mode
        }
        return 'approve';
      },
    });
    const exec = vi.fn(async (i: { amount: number }) => i.amount);
    await expect(h.qg.guardTool('payments', exec)(transfer(6000))).resolves.toBe(6000);
  });

  it('probe 3b: caller mutation during review or execution does not reach the executor', async () => {
    const input = transfer(6000);
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => (release = r));
    const h = await setup({
      onHumanReview: async () => {
        await gate;
        return 'approve' as const;
      },
    });
    const seen: string[] = [];
    const exec = vi.fn(async (i: ReturnType<typeof transfer>) => {
      await Promise.resolve();
      seen.push(i.beneficiary.country);
      return i.amount;
    });
    const p = h.qg.guardTool('payments', exec)(input);
    input.amount = 50_000;
    input.beneficiary.country = 'IR';
    release();
    await expect(p).resolves.toBe(6000);
    expect(seen).toEqual(['GB']);
  });

  it('pass path: the executor gets a frozen copy, not the caller object', async () => {
    const h = await setup();
    const input = transfer(100);
    let got: unknown;
    await h.qg.guardTool('payments', (i) => {
      got = i;
      input.beneficiary.country = 'IR';
      return (i as typeof input).beneficiary.country;
    })(input);
    expect(got).not.toBe(input);
    expect(Object.isFrozen(got)).toBe(true);
    expect((got as typeof input).beneficiary.country).toBe('GB');
  });

  it('the review request carries the frozen copy, its hash, policy hash and reason', async () => {
    const reviews: HumanReviewRequest[] = [];
    const h = await setup({
      humanReviewTimeoutMs: 60_000,
      onHumanReview: (r) => {
        reviews.push(r);
        return 'approve';
      },
    });
    const input = transfer(6000);
    await h.qg.guardTool('payments', async () => 'ok')(input);
    const r = reviews[0]!;
    expect(Object.isFrozen(r.input)).toBe(true);
    expect(r.inputHash).toBe(sha256Hex(canonicalJson(input)));
    expect(r.policyHash).toBe(h.qg.policy?.policyHash);
    expect(r.reasonCode).toBe('rule_matched');
    expect(Date.parse(r.expiresAt ?? '')).toBeGreaterThan(Date.now());
    const resolved = h.events.find((e) => e.event_type === 'review_resolved');
    expect(resolved).toMatchObject({ review_outcome: 'approved', binding_result: 'bound' });
    // The in-memory hash is never emitted.
    expect(JSON.stringify(h.events)).not.toContain(r.inputHash);
  });

  it('expiresAt is null without a review timeout', async () => {
    let req: HumanReviewRequest | undefined;
    const h = await setup({ onHumanReview: (r) => ((req = r), 'deny') });
    await h.qg
      .guardTool(
        'payments',
        vi.fn(),
      )(transfer(6000))
      .catch(() => {});
    expect(req?.expiresAt).toBeNull();
  });

  it('object approvals must carry the matching hash', async () => {
    let hash = '';
    const h = await setup({
      onHumanReview: (r) => {
        hash = r.inputHash;
        return { decision: 'approve', inputHash: hash };
      },
    });
    await expect(h.qg.guardTool('payments', async () => 'ok')(transfer(6000))).resolves.toBe('ok');

    const wrong = await setup({
      onHumanReview: () => ({ decision: 'approve', inputHash: sha256Hex('something else') }),
    });
    const exec = vi.fn();
    const err = await wrong.qg
      .guardTool(
        'payments',
        exec,
      )(transfer(6000))
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ToolCallDeniedError);
    expect(err).toMatchObject({
      disposition: 'error_blocked',
      reasonCode: 'approval_binding_failed',
    });
    expect(exec).not.toHaveBeenCalled();
    expect(wrong.events.find((e) => e.event_type === 'review_resolved')).toMatchObject({
      review_outcome: 'denied',
      binding_result: 'hash_mismatch',
    });

    const deny = await setup({ onHumanReview: () => ({ decision: 'deny', inputHash: hash }) });
    await expect(deny.qg.guardTool('payments', exec)(transfer(6000))).rejects.toMatchObject({
      disposition: 'escalated',
    });
  });

  it('an approval that arrives after expiresAt is denied, even from a blocking reviewer', async () => {
    const h = await setup({
      humanReviewTimeoutMs: 30,
      onHumanReview: () => {
        const until = Date.now() + 60;
        while (Date.now() < until) {
          // synchronous reviewer blocks the event loop past the deadline
        }
        return 'approve';
      },
    });
    const exec = vi.fn();
    await expect(h.qg.guardTool('payments', exec)(transfer(6000))).rejects.toMatchObject({
      disposition: 'escalated',
    });
    expect(exec).not.toHaveBeenCalled();
    expect(h.events.find((e) => e.event_type === 'review_resolved')).toMatchObject({
      review_outcome: 'expired',
      binding_result: 'not_approved',
    });
  });

  it('inputs that cannot be copied are error_blocked and never reach the executor', async () => {
    const h = await setup();
    const exec = vi.fn();
    class Transfer {
      method = 'initiate_transfer';
      amount = 10;
    }
    const cyc: Record<string, unknown> = { method: 'get_balance' };
    cyc.self = cyc;
    for (const bad of [new Transfer(), cyc, { method: 'get_balance', cb: () => 1 }]) {
      await expect(h.qg.guardTool('payments', exec)(bad as never)).rejects.toMatchObject({
        disposition: 'error_blocked',
        reasonCode: 'input_not_copyable',
      });
    }
    expect(exec).not.toHaveBeenCalled();
  });
});
