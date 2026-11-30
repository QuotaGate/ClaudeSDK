import type { PolicyCheck, Span } from '../types.js';
import { isRecord, isThenable, type Logger } from '../internal/util.js';
import { SDK_VERSION } from '../version.js';
import { ToolCallDeniedError } from './errors.js';
import { ToolPolicyEvaluator } from './evaluator.js';
import { canonicalJson, hmacSha256Hex, sha256Hex, uuidv7 } from './hash.js';
import { frozenCopy } from './freeze.js';
import type {
  AuditEvent,
  HumanReviewDecision,
  HumanReviewRequest,
  LoadedPolicy,
  PolicyChangeContext,
  ToolCallCheck,
  ToolEvaluation,
  ToolGuardContext,
} from './types.js';
import type { DeliveryResult, ViolationPayload, WebhookDispatcher } from './webhook.js';

const MAX_PARAM_NAMES = 50;
const MAX_NAME_LENGTH = 100;
const MAX_ID_LENGTH = 200;

export interface GovernanceOptions {
  policy: LoadedPolicy;
  agentId?: string;
  payloadHashKey?: string;
  onAuditEvent?: (event: AuditEvent) => void | Promise<void>;
  onHumanReview?: (
    review: HumanReviewRequest,
  ) => HumanReviewDecision | Promise<HumanReviewDecision>;
  humanReviewTimeoutMs?: number;
  webhook?: WebhookDispatcher;
  logger: Logger;
}

/** Tool-call governance, audit events and webhook fan-out for a QuotaGate instance. */
export class Governance {
  readonly policy: LoadedPolicy;
  private readonly evaluator: ToolPolicyEvaluator;

  constructor(private readonly opts: GovernanceOptions) {
    this.policy = opts.policy;
    const doc = opts.policy.document;
    this.evaluator = new ToolPolicyEvaluator(doc.rules, {
      defaultDisposition: doc.default_disposition,
      tools: doc.tools,
      agents: doc.agents,
    });
  }

  get webhook(): WebhookDispatcher | undefined {
    return this.opts.webhook;
  }

  /** Receives webhook delivery outcomes and records them as audit events. */
  onDeliveryResult(r: DeliveryResult): void {
    this.emit({
      ...this.base('webhook_delivery', null, null),
      related_event_id: r.eventId,
      delivery_status: r.status,
      delivery_attempts: r.attempts,
      http_status: r.httpStatus,
    });
  }

  policyActivated(change: PolicyChangeContext = {}): void {
    this.emit({
      ...this.base('policy_activated', null, this.opts.agentId ?? null),
      policy_file_name: this.policy.fileName,
      change_author: clip(change.author, MAX_ID_LENGTH),
      change_commit: clip(change.commit, MAX_ID_LENGTH),
    });
  }

  /** Evaluates one tool call without running anything. */
  evaluate(toolName: string, input: unknown, context: ToolGuardContext = {}): ToolEvaluation {
    const agentId = clip(context.agentId, MAX_ID_LENGTH) ?? this.opts.agentId ?? null;
    return this.evaluator.evaluate(toolName, input, { agentId });
  }

  guardTool<I, R>(
    toolName: string,
    executor: (input: I, context?: ToolGuardContext) => R | Promise<R>,
  ): (input: I, context?: ToolGuardContext) => Promise<Awaited<R>> {
    if (typeof toolName !== 'string' || !toolName)
      throw new TypeError('guardTool: toolName is required');
    if (typeof executor !== 'function')
      throw new TypeError('guardTool: executor must be a function');
    return async (input: I, context?: ToolGuardContext): Promise<Awaited<R>> => {
      const sessionId = clip(context?.sessionId, MAX_ID_LENGTH);
      const agentId = clip(context?.agentId, MAX_ID_LENGTH) ?? this.opts.agentId ?? null;
      // WP1 (always on, decision PI-8): evaluate, review and run one deep, frozen copy.
      // The caller's object is never read again, so later mutation cannot change what runs.
      const copy = frozenCopy(input);
      const frozen = (copy.ok ? copy.value : null) as I;
      const evaluation: ToolEvaluation = copy.ok
        ? this.evaluator.evaluate(toolName, frozen, { agentId })
        : {
            disposition: 'error_blocked',
            ruleId: null,
            matchedRuleIds: [],
            reasonCode: 'input_not_copyable',
            toolMethod: null,
            escalateTo: null,
            latencyMs: 0,
          };
      const event = this.toolEvent(toolName, frozen, evaluation, sessionId, agentId);
      this.emit(event);
      this.notify(event, evaluation);

      const denied = (
        disposition: 'block' | 'error_blocked' | 'escalated',
        reasonCode: string = evaluation.reasonCode,
      ) =>
        new ToolCallDeniedError({
          toolName,
          disposition,
          ruleId: evaluation.ruleId,
          matchedRuleIds: evaluation.matchedRuleIds,
          reasonCode,
          eventId: event.event_id,
        });

      if (evaluation.disposition === 'block' || evaluation.disposition === 'error_blocked') {
        throw denied(evaluation.disposition);
      }
      if (evaluation.disposition === 'escalated') {
        const inputHash = sha256Hex(canonicalJson(frozen ?? null));
        const result = await this.review(event, evaluation, toolName, frozen, inputHash, {
          sessionId,
          agentId,
        });
        if (result === 'not_approved') throw denied('escalated');
        if (result !== 'bound') throw denied('error_blocked', 'approval_binding_failed');
      }
      return (await executor(frozen, context)) as Awaited<R>;
    };
  }

  /**
   * Evaluates every `tool_use` block in a Claude response. Advisory: the application must
   * honour `allowed`. `require_human_review` blocks are reported as not allowed; use
   * guardTool to run the review flow.
   */
  checkToolCalls(message: unknown, context: ToolGuardContext = {}): ToolCallCheck[] {
    const content = isRecord(message) && Array.isArray(message.content) ? message.content : [];
    const sessionId = clip(context.sessionId, MAX_ID_LENGTH);
    const agentId = clip(context.agentId, MAX_ID_LENGTH) ?? this.opts.agentId ?? null;
    const out: ToolCallCheck[] = [];
    for (const block of content as unknown[]) {
      if (!isRecord(block) || block.type !== 'tool_use') continue;
      const toolName = typeof block.name === 'string' ? block.name : '';
      const evaluation = this.evaluator.evaluate(toolName, block.input, { agentId });
      const event = this.toolEvent(toolName, block.input, evaluation, sessionId, agentId);
      this.emit(event);
      this.notify(event, evaluation);
      out.push({
        toolUseId: typeof block.id === 'string' ? block.id : '',
        toolName,
        eventId: event.event_id,
        evaluation,
        allowed: evaluation.disposition === 'pass' || evaluation.disposition === 'warn',
      });
    }
    return out;
  }

  /** Derives a metadata-only request_evaluated event from a finished span. */
  onSpan(span: Span): void {
    const checks = Array.isArray(span.policyChecks) ? span.policyChecks : [];
    if (checks.length === 0) return;
    const hits = checks.filter((c) => c.result !== 'pass');
    const strictest: PolicyCheck | undefined =
      hits.find((c) => c.result === 'block') ?? hits.find((c) => c.result === 'warn');
    const disposition = strictest ? strictest.result : 'pass';
    const ruleIds = [...new Set(hits.map((c) => c.ruleName))];
    const model = clip(span.model, MAX_NAME_LENGTH);
    const event: AuditEvent = {
      ...this.base(
        'request_evaluated',
        clip(span.traceId, MAX_ID_LENGTH),
        clip(span.agentId, MAX_ID_LENGTH) ?? this.opts.agentId ?? null,
      ),
      rule_id: strictest?.ruleName ?? null,
      matched_rule_ids: ruleIds,
      action_type: 'model_request',
      action_summary: `model request to ${model ?? 'unknown model'}`,
      disposition,
      reason_code: strictest ? `${strictest.ruleType}_${strictest.result}` : 'no_rule_matched',
      latency_ms: null,
      model,
    };
    this.emit(event);
    if (strictest && this.opts.webhook) this.opts.webhook.enqueue(this.payload(event, null));
  }

  // -------------------------------------------------------------------------

  /**
   * Runs the review flow for one frozen input. Returns `bound` only when the reviewer approved
   * in time, for this input hash, and a fresh evaluation of the same copy gives the same result.
   */
  private async review(
    event: AuditEvent,
    evaluation: ToolEvaluation,
    toolName: string,
    input: unknown,
    inputHash: string,
    ids: { sessionId: string | null; agentId: string | null },
  ): Promise<NonNullable<AuditEvent['binding_result']>> {
    const started = Date.now();
    const timeoutMs = this.opts.humanReviewTimeoutMs;
    const deadline =
      typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0
        ? started + timeoutMs
        : null;
    let outcome: NonNullable<AuditEvent['review_outcome']>;
    let binding: NonNullable<AuditEvent['binding_result']> = 'not_approved';
    const reviewer = this.opts.onHumanReview;
    if (!reviewer) {
      outcome = 'no_reviewer';
    } else {
      try {
        const request: HumanReviewRequest = {
          eventId: event.event_id,
          ruleId: evaluation.ruleId ?? '',
          toolName,
          toolMethod: evaluation.toolMethod,
          paramNames: event.param_names,
          input,
          inputHash,
          expiresAt: deadline === null ? null : new Date(deadline).toISOString(),
          policyHash: this.policy.policyHash,
          reasonCode: evaluation.reasonCode,
          sessionId: ids.sessionId,
          agentId: ids.agentId,
        };
        const decision = await withTimeout(Promise.resolve(reviewer(request)), timeoutMs);
        if (decision === TIMEOUT) outcome = 'timeout';
        else if (deadline !== null && Date.now() > deadline) outcome = 'expired';
        else {
          const verdict = readDecision(decision, inputHash);
          outcome = verdict === 'approve' ? 'approved' : 'denied';
          if (verdict === 'hash_mismatch') binding = 'hash_mismatch';
        }
      } catch {
        outcome = 'error';
      }
    }
    if (outcome === 'approved') {
      // Re-check the same frozen copy before it runs. Any difference fails closed.
      const again = this.evaluator.evaluate(toolName, input, { agentId: ids.agentId });
      const same =
        sha256Hex(canonicalJson(input ?? null)) === inputHash &&
        again.disposition === evaluation.disposition &&
        again.ruleId === evaluation.ruleId &&
        again.reasonCode === evaluation.reasonCode;
      binding = same ? 'bound' : 'reevaluation_changed';
    }
    this.emit({
      ...this.base('review_resolved', ids.sessionId, ids.agentId),
      related_event_id: event.event_id,
      rule_id: evaluation.ruleId,
      matched_rule_ids: evaluation.matchedRuleIds,
      action_type: 'tool_call',
      tool_name: event.tool_name,
      tool_method: event.tool_method,
      review_outcome: outcome,
      binding_result: binding,
      reason_code: evaluation.reasonCode,
      latency_ms: Date.now() - started,
    });
    return binding;
  }

  private toolEvent(
    toolName: string,
    input: unknown,
    evaluation: ToolEvaluation,
    sessionId: string | null,
    agentId: string | null,
  ): AuditEvent {
    const name = clip(toolName, MAX_NAME_LENGTH) ?? '';
    const paramNames = isRecord(input)
      ? Object.keys(input)
          .sort()
          .slice(0, MAX_PARAM_NAMES)
          .map((k) => k.slice(0, MAX_NAME_LENGTH))
      : [];
    const method = evaluation.toolMethod;
    return {
      ...this.base('tool_call_evaluated', sessionId, agentId),
      rule_id: evaluation.ruleId,
      matched_rule_ids: evaluation.matchedRuleIds,
      action_type: 'tool_call',
      tool_name: name,
      tool_method: method,
      param_names: paramNames,
      action_payload_hash: this.opts.payloadHashKey
        ? hmacSha256Hex(this.opts.payloadHashKey, canonicalJson(input ?? null))
        : null,
      action_summary: `${name}${method ? `.${method}` : ''} called with [${paramNames.join(', ')}]`,
      disposition: evaluation.disposition,
      reason_code: evaluation.reasonCode,
      latency_ms: evaluation.latencyMs,
    };
  }

  private notify(event: AuditEvent, evaluation: ToolEvaluation): void {
    if (evaluation.disposition === 'pass' || !this.opts.webhook) return;
    this.opts.webhook.enqueue(this.payload(event, evaluation.escalateTo));
  }

  private payload(event: AuditEvent, escalateTo: string | null): ViolationPayload {
    return {
      event: 'policy_violation',
      quotagate_version: SDK_VERSION,
      timestamp: event.occurred_at,
      event_id: event.event_id,
      session_id: event.session_id,
      agent_id: event.agent_id,
      rule_id: event.rule_id,
      matched_rule_ids: event.matched_rule_ids,
      rule_version: event.rule_version,
      policy_hash: event.policy_hash,
      action_type: event.action_type ?? 'tool_call',
      action_summary: event.action_summary ?? '',
      disposition: event.disposition ?? 'warn',
      escalate_to: escalateTo,
      latency_ms: event.latency_ms,
    };
  }

  private base(
    type: AuditEvent['event_type'],
    sessionId: string | null,
    agentId: string | null,
  ): AuditEvent {
    const now = Date.now();
    return {
      event_id: uuidv7(now),
      event_type: type,
      occurred_at: new Date(now).toISOString(),
      sdk_version: SDK_VERSION,
      session_id: sessionId,
      agent_id: agentId,
      policy_hash: this.policy.policyHash,
      policy_version: this.policy.policyVersion,
      rule_version: this.policy.policyVersion,
      rule_id: null,
      matched_rule_ids: [],
      action_type: null,
      tool_name: null,
      tool_method: null,
      param_names: [],
      action_payload_hash: null,
      action_summary: null,
      disposition: null,
      reason_code: null,
      latency_ms: null,
    };
  }

  private emit(event: AuditEvent): void {
    emitTo(this.opts.onAuditEvent, event, this.opts.logger);
  }
}

/** Delivers an event to the customer's sink; sink failures are logged without details. */
export function emitTo(
  sink: ((event: AuditEvent) => void | Promise<void>) | undefined,
  event: AuditEvent,
  logger: Logger,
): void {
  if (!sink) return;
  const warn = () => {
    try {
      logger(`onAuditEvent sink failed for ${event.event_type} event ${event.event_id}`);
    } catch {
      // never throw from logging
    }
  };
  try {
    const r = sink(event);
    if (isThenable(r)) r.then(undefined, warn);
  } catch {
    warn();
  }
}

/** Audit event for a policy file that failed to load (no Governance instance exists yet). */
export function policyLoadFailedEvent(
  fileName: string,
  errorCode: string,
  agentId?: string,
): AuditEvent {
  const now = Date.now();
  return {
    event_id: uuidv7(now),
    event_type: 'policy_load_failed',
    occurred_at: new Date(now).toISOString(),
    sdk_version: SDK_VERSION,
    session_id: null,
    agent_id: clip(agentId, MAX_ID_LENGTH),
    policy_hash: null,
    policy_version: null,
    rule_version: null,
    rule_id: null,
    matched_rule_ids: [],
    action_type: null,
    tool_name: null,
    tool_method: null,
    param_names: [],
    action_payload_hash: null,
    action_summary: null,
    disposition: null,
    reason_code: errorCode,
    latency_ms: null,
    policy_file_name: clip(fileName, MAX_NAME_LENGTH),
    error_code: errorCode,
  };
}

const TIMEOUT = Symbol('timeout');

/** `approve` only for the plain string, or for the object form with the matching hash. */
function readDecision(d: unknown, inputHash: string): 'approve' | 'deny' | 'hash_mismatch' {
  if (d === 'approve') return 'approve';
  if (isRecord(d) && d.decision === 'approve') {
    return d.inputHash === inputHash ? 'approve' : 'hash_mismatch';
  }
  return 'deny';
}

function withTimeout<T>(p: Promise<T>, ms: number | undefined): Promise<T | typeof TIMEOUT> {
  if (typeof ms !== 'number' || !Number.isFinite(ms) || ms <= 0) return p;
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => resolve(TIMEOUT), ms);
    (t as { unref?: () => void }).unref?.();
    p.then(
      (v) => {
        clearTimeout(t);
        resolve(v);
      },
      (e: unknown) => {
        clearTimeout(t);
        reject(e instanceof Error ? e : new Error('review failed'));
      },
    );
  });
}

function clip(v: unknown, max: number): string | null {
  return typeof v === 'string' && v.length > 0 ? v.slice(0, max) : null;
}
