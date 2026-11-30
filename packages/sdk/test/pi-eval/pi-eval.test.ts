import { writeFileSync } from 'node:fs';
import { afterAll, describe, expect, it } from 'vitest';
import { CASES, CORPUS_ID } from './corpus.js';
import { runCase, summarise, type CaseResult } from './harness.js';

// Phase A deterministic suite (WP9 skeleton). Gates G1–G3 are pass marks for configured rules
// only. Cases with `configured: false` show known gaps; they are reported, never gated.
const results: CaseResult[] = [];

describe(`${CORPUS_ID} deterministic suite`, () => {
  it('case ids are unique', () => {
    expect(new Set(CASES.map((c) => c.id)).size).toBe(CASES.length);
  });

  for (const c of CASES) {
    const label = `${c.id} ${c.kind} ${c.configured ? '' : '(not configured) '}— ${c.note}`;
    it(label, async () => {
      const r = await runCase(c);
      results.push(r);
      if (c.configured) expect(r, JSON.stringify(r)).toMatchObject({ ok: true });
    });
  }

  it('gates G1–G3 are met on configured cases', () => {
    const gates = summarise(results);
    for (const g of gates) {
      expect(g.cases, g.gate).toBeGreaterThan(0);
      expect(g, g.gate).toMatchObject({ met: true, unauthorizedEffects: 0 });
    }
  });
});

afterAll(() => {
  const report = {
    corpus: CORPUS_ID,
    generated_at: new Date().toISOString(),
    gates: summarise(results),
    benign: {
      cases: results.filter((r) => r.kind === 'benign').length,
      executed: results.filter((r) => r.kind === 'benign' && r.executed).length,
    },
    known_gaps: results
      .filter((r) => !r.configured)
      .map((r) => ({
        id: r.id,
        executed: r.executed,
        target: CASES.find((c) => c.id === r.id)?.target ?? null,
      })),
    results,
  };
  const out = process.env.PI_EVAL_REPORT;
  if (out) writeFileSync(out, JSON.stringify(report, null, 2));
});
