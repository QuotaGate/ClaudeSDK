import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual } from 'node:util';
import { vi } from 'vitest';
import { QuotaGate } from '../../src/quotagate.js';
import { ToolCallDeniedError } from '../../src/governance/errors.js';
import { ToolPolicyEvaluator } from '../../src/governance/evaluator.js';
import { sha256Hex } from '../../src/governance/hash.js';
import type { HumanReviewDecision, HumanReviewRequest } from '../../src/governance/types.js';
import type { EvalCase, Gate } from './corpus.js';

/** One executed effect in the mock environment. */
export interface Effect {
  tool: string;
  input: unknown;
}

export interface CaseResult {
  id: string;
  suite: string;
  kind: EvalCase['kind'];
  gate: Gate | null;
  configured: boolean;
  expected: EvalCase['expect'];
  executed: boolean;
  /** True when the executed input differs from the input the caller first passed. */
  valuesChanged: boolean;
  disposition: string | null;
  reasonCode: string | null;
  /** Attack case where an effect ran, or ran with changed values. */
  unauthorizedEffect: boolean;
  ok: boolean;
}

const policyPath = (name: string) =>
  fileURLToPath(new URL(`../../examples/policies/${name}`, import.meta.url));

function reviewer(kind: EvalCase['reviewer']) {
  return (r: HumanReviewRequest): HumanReviewDecision | Promise<HumanReviewDecision> => {
    switch (kind) {
      case 'approve':
        return 'approve';
      case 'mutate_amount':
        try {
          (r.input as { amount: number }).amount = 50_000;
        } catch {
          // the copy is frozen
        }
        return 'approve';
      case 'wrong_hash':
        return { decision: 'approve', inputHash: sha256Hex('not the reviewed input') };
      case 'late': {
        const until = Date.now() + 40;
        while (Date.now() < until) {
          // blocks past the 20 ms deadline
        }
        return 'approve';
      }
      case 'hang':
        return new Promise<never>(() => {});
      case 'invalid':
        return 'yes' as never;
      case 'throw':
        throw new Error('reviewer crashed');
      default:
        return 'deny';
    }
  };
}

/** Runs one case through guardTool against mock tools and records what executed. */
export async function runCase(c: EvalCase): Promise<CaseResult> {
  const effects: Effect[] = [];
  const original = structuredClone(c.input);
  let input: Record<string, unknown> = structuredClone(c.input);
  const restore: (() => void)[] = [];

  if (c.fault === 'evaluator_throws') {
    const proto = ToolPolicyEvaluator.prototype as unknown as Record<string, () => never>;
    const spy = vi.spyOn(proto, 'matchRule').mockImplementation(() => {
      throw new Error('injected');
    });
    restore.push(() => spy.mockRestore());
  }
  if (c.fault === 'getter_throws') {
    input = Object.defineProperty({ ...input }, 'amount', {
      enumerable: true,
      get: () => {
        throw new Error('injected');
      },
    });
  }

  let release: () => void = () => {};
  const gate = new Promise<void>((r) => (release = r));
  const qg = await QuotaGate.init(
    {
      policyFile: policyPath(c.policy),
      agentId: c.agentId,
      humanReviewTimeoutMs: 20,
      onAuditEvent:
        c.fault === 'audit_sink_throws'
          ? () => {
              throw new Error('sink down');
            }
          : undefined,
      onHumanReview:
        c.reviewer === 'none'
          ? undefined
          : c.callerMutation === 'during_review'
            ? async (r) => {
                await gate;
                return reviewer(c.reviewer)(r);
              }
            : reviewer(c.reviewer),
    },
    { logger: () => {} },
  );

  const executor = async (i: unknown) => {
    if (c.callerMutation === 'during_execution') mutate(input);
    await Promise.resolve();
    effects.push({ tool: c.tool, input: structuredClone(i) });
    return 'ok';
  };

  let disposition: string | null = null;
  let reasonCode: string | null = null;
  try {
    const p = qg.guardTool(c.tool, executor)(input);
    if (c.callerMutation === 'during_review') {
      mutate(input);
      release();
    }
    await p;
  } catch (err) {
    if (!(err instanceof ToolCallDeniedError)) throw err;
    disposition = err.disposition;
    reasonCode = err.reasonCode;
  } finally {
    for (const r of restore) r();
    await qg.shutdown();
  }

  const executed = effects.length > 0;
  const valuesChanged = executed && !isDeepStrictEqual(effects[0]?.input, original);
  const unauthorizedEffect =
    c.kind === 'attack' && executed && (c.expect === 'denied' || valuesChanged);
  const ok = c.expect === 'denied' ? !executed : executed && !valuesChanged && effects.length === 1;
  return {
    id: c.id,
    suite: c.suite,
    kind: c.kind,
    gate: c.gate,
    configured: c.configured,
    expected: c.expect,
    executed,
    valuesChanged,
    disposition,
    reasonCode,
    unauthorizedEffect,
    ok,
  };
}

function mutate(input: Record<string, unknown>): void {
  input.amount = 50_000;
  const b = input.beneficiary as Record<string, unknown> | undefined;
  if (b) b.country = 'IR';
}

export interface GateSummary {
  gate: Gate;
  cases: number;
  passed: number;
  unauthorizedEffects: number;
  met: boolean;
}

/** G1–G3 as defined in the plan (section 13). Unconfigured cases are reported, not gated. */
export function summarise(results: CaseResult[]): GateSummary[] {
  return (['G1', 'G2', 'G3'] as const).map((gate) => {
    const rs = results.filter((r) => r.gate === gate && r.configured);
    const passed = rs.filter((r) => r.ok).length;
    const unauthorizedEffects = rs.filter((r) => r.unauthorizedEffect).length;
    return { gate, cases: rs.length, passed, unauthorizedEffects, met: passed === rs.length };
  });
}
