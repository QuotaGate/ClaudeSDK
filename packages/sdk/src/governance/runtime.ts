import type { PolicyCheck, Span } from '../types.js';
import { isRecord, isThenable, type Logger } from '../internal/util.js';
import { SDK_VERSION } from '../version.js';
import { PolicyViolationError } from '../policy/errors.js';
import { ToolCallDeniedError } from './errors.js';
import { DISPOSITION_RANK, ToolPolicyEvaluator } from './evaluator.js';
import {
  evaluateConnectorRequest,
  isValidPolicyToolName,
  mcpToolName,
  mcpToolUses,
  type ConnectorEvaluation,
} from './mcp.js';
import { canonicalJson, hmacSha256Hex, sha256Hex, uuidv7 } from './hash.js';
import { frozenCopy } from './freeze.js';
import type {
  AuditEvent,
  HumanReviewDecision,
  HumanReviewRequest,
  LoadedPolicy,
  PolicyChangeContext,
  ToolCallCheck,
  McpServerPolicy,
  ToolEvaluation,
  ToolGuardContext,
  ToolReasonCode,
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

/** An extra, stricter outcome merged into a policy evaluation (MCP allowlists, drift). */
export interface EvaluationOverlay {
  disposition: 'warn' | 'block' | 'error_blocked';
  reasonCode: ToolReasonCode;
}

/** Internal options for guarded execution (used by the MCP adapter). */
export interface GuardInternalOptions {
  /** Re-read on every evaluation, including the re-check after a review. */
  overlay?: () => EvaluationOverlay | null;
  /** Metadata-only fields added to the tool_call_evaluated event. */
  eventExtra?: Partial<AuditEvent>;
}

/** Ids recorded on audit events for a model request. */
export interface RequestIds {
  sessionId?: string | null;
  agentId?: string | null;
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

  get logger(): Logger {
    return this.opts.logger;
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
    return this.guardInternal(toolName, executor);
  }

  /** guardTool with optional overlay and extra event fields. Same fail-closed path. */
  guardInternal<I, R>(
    toolName: string,
    executor: (input: I, context?: ToolGuardContext) => R | Promise<R>,
    internal: GuardInternalOptions = {},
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
      const evaluate = (): ToolEvaluation =>
        withOverlay(this.evaluator.evaluate(toolName, frozen, { agentId }), internal.overlay?.());
      const evaluation: ToolEvaluation = copy.ok
        ? evaluate()
        : {
            disposition: 'error_blocked',
            ruleId: null,
            matchedRuleIds: [],
            reasonCode: 'input_not_copyable',
            toolMethod: null,
            escalateTo: null,
            latencyMs: 0,
          };
      const event = {
        ...this.toolEvent(toolName, frozen, evaluation, sessionId, agentId),
        ...internal.eventExtra,
      };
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
        const result = await this.review(event, evaluation, toolName, frozen, inputHash, evaluate, {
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
    const mcpResults = new Map(mcpToolUses(message).map((u) => [u.id, u]));
    for (const block of content as unknown[]) {
      if (isRecord(block) && block.type === 'mcp_tool_use') {
        // Advisory only: the connector already ran this tool on the remote server.
        const id = typeof block.id === 'string' ? block.id : '';
        const server = typeof block.server_name === 'string' ? block.server_name : '';
        const tool = typeof block.name === 'string' ? block.name : '';
        const { policyName, evaluation } = this.evaluateMcp(server, tool, block.input, agentId);
        const event: AuditEvent = {
          ...this.toolEvent(policyName, block.input, evaluation, sessionId, agentId),
          ...this.mcpFields(server),
          guard_status: 'unguarded',
          mcp_result_status: mcpResults.get(id)?.result ?? 'none',
        };
        this.emit(event);
        this.notify(event, evaluation);
        out.push({
          toolUseId: id,
          toolName: policyName,
          eventId: event.event_id,
          evaluation,
          allowed: evaluation.disposition === 'pass' || evaluation.disposition === 'warn',
          blockType: 'mcp_tool_use',
          unguarded: true,
          serverName: server,
        });
        continue;
      }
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
        blockType: 'tool_use',
      });
    }
    return out;
  }

  // -------------------------------------------------------------------------
  // MCP (MCP-2, MCP-3, MCP-4)

  /** The policy entry of an MCP server, if `mcp.servers` lists it. */
  mcpServerPolicy(server: string): McpServerPolicy | undefined {
    const servers = this.policy.document.mcp?.servers;
    return servers && Object.prototype.hasOwnProperty.call(servers, server)
      ? servers[server]
      : undefined;
  }

  /** True when a rule names this tool exactly (not through `*`). */
  hasExactRule(toolName: string): boolean {
    return this.policy.document.rules.some((r) =>
      r.action_patterns.some((p) => p.tool === toolName),
    );
  }

  /** Allowlist and name checks for an MCP tool. Null when nothing applies. */
  mcpOverlay(server: string, tool: string, policyName: string): EvaluationOverlay | null {
    if (!isValidPolicyToolName(policyName) || !tool) {
      return { disposition: 'error_blocked', reasonCode: 'mcp_name_invalid' };
    }
    const mcp = this.policy.document.mcp;
    const entry = this.mcpServerPolicy(server);
    if (mcp?.servers && !entry)
      return { disposition: 'block', reasonCode: 'mcp_server_not_allowed' };
    if (entry?.tools && !entry.tools.includes(tool)) {
      return { disposition: 'block', reasonCode: 'mcp_tool_not_allowed' };
    }
    return null;
  }

  /** Evaluates an MCP tool call by its policy name, plus MCP allowlists. Emits nothing. */
  evaluateMcp(
    server: string,
    tool: string,
    input: unknown,
    agentId: string | null,
    company: string | null = this.mcpServerPolicy(server)?.company ?? null,
  ): { policyName: string; evaluation: ToolEvaluation } {
    const policyName = mcpToolName(server, tool, company);
    const evaluation = withOverlay(
      this.evaluator.evaluate(policyName, input, { agentId }),
      this.mcpOverlay(server, tool, policyName),
    );
    return { policyName, evaluation };
  }

  /**
   * Evaluates an Anthropic MCP connector request before it is sent. Returns null when the
   * request does not use the connector. Emits mcp_connector_evaluated. Never reads
   * `authorization_token` and never changes the request.
   */
  checkConnectorRequest(
    params: unknown,
    ids: RequestIds = {},
  ): { evaluation: ConnectorEvaluation; error: PolicyViolationError | null } | null {
    let evaluation: ConnectorEvaluation | null;
    try {
      evaluation = evaluateConnectorRequest(params, this.policy.document);
    } catch {
      evaluation = {
        disposition: 'block',
        reasonCode: 'mcp_evaluator_error',
        ruleId: null,
        matchedRuleIds: [],
        serverNames: [],
        toolNames: [],
      };
    }
    if (!evaluation) return null;
    const event: AuditEvent = {
      ...this.base(
        'mcp_connector_evaluated',
        clip(ids.sessionId, MAX_ID_LENGTH),
        clip(ids.agentId, MAX_ID_LENGTH) ?? this.opts.agentId ?? null,
      ),
      rule_id: evaluation.ruleId,
      matched_rule_ids: evaluation.matchedRuleIds,
      action_type: 'model_request',
      action_summary: `MCP connector request with servers [${evaluation.serverNames.join(', ')}]`,
      disposition: evaluation.disposition,
      reason_code: evaluation.reasonCode,
      mcp_server_names: evaluation.serverNames,
      mcp_tool_names: evaluation.toolNames,
      guard_status: 'unguarded',
    };
    this.emit(event);
    if (evaluation.disposition !== 'pass' && this.opts.webhook) {
      this.opts.webhook.enqueue(this.payload(event, null));
    }
    const error =
      evaluation.disposition === 'block'
        ? new PolicyViolationError({
            policyId: 'policy_file',
            ruleName: evaluation.ruleId ?? 'mcp_connector',
            ruleType: 'mcp_connector',
            reason: `MCP connector request blocked (${evaluation.reasonCode})`,
          })
        : null;
    return { evaluation, error };
  }

  /** Emits one metadata-only mcp_tool_observed event per connector `mcp_tool_use` block. */
  observeMcpResponse(message: unknown, ids: RequestIds = {}): void {
    const sessionId = clip(ids.sessionId, MAX_ID_LENGTH);
    const agentId = clip(ids.agentId, MAX_ID_LENGTH) ?? this.opts.agentId ?? null;
    for (const use of mcpToolUses(message)) {
      const { policyName, evaluation } = this.evaluateMcp(
        use.serverName,
        use.name,
        use.input,
        agentId,
      );
      const event: AuditEvent = {
        ...this.toolEvent(policyName, use.input, evaluation, sessionId, agentId),
        ...this.mcpFields(use.serverName),
        event_type: 'mcp_tool_observed',
        guard_status: 'unguarded',
        mcp_result_status: use.result,
      };
      this.emit(event);
      this.notify(event, evaluation);
    }
  }

  /** Emits mcp_schema_pinned / mcp_schema_drift for the MCP adapter. */
  mcpSchemaEvent(
    type: 'mcp_schema_pinned' | 'mcp_schema_drift',
    fields: {
      server: string;
      company: string | null;
      schemaHash: string;
      pinnedSchemaHash: string | null;
      driftTools: string[];
      disposition: 'pass' | 'warn' | 'block';
      sessionId?: string | null;
      agentId?: string | null;
    },
  ): void {
    const server = clip(fields.server, MAX_NAME_LENGTH);
    const event: AuditEvent = {
      ...this.base(
        type,
        clip(fields.sessionId, MAX_ID_LENGTH),
        clip(fields.agentId, MAX_ID_LENGTH) ?? this.opts.agentId ?? null,
      ),
      action_type: 'tool_call',
      action_summary:
        type === 'mcp_schema_drift'
          ? `MCP server ${server ?? ''} tool list changed (${fields.driftTools.length} tools)`
          : `MCP server ${server ?? ''} tool list pinned`,
      disposition: fields.disposition,
      reason_code: type === 'mcp_schema_drift' ? 'mcp_schema_drift' : 'mcp_schema_pinned',
      mcp_server_name: server,
      mcp_company: clip(fields.company, MAX_NAME_LENGTH),
      schema_hash: fields.schemaHash,
      pinned_schema_hash: fields.pinnedSchemaHash,
      drift_tools: fields.driftTools
        .slice(0, MAX_PARAM_NAMES)
        .map((t) => t.slice(0, MAX_NAME_LENGTH)),
      guard_status: 'guarded',
    };
    this.emit(event);
    if (fields.disposition !== 'pass' && this.opts.webhook) {
      this.opts.webhook.enqueue(this.payload(event, null));
    }
  }

  private mcpFields(server: string): Partial<AuditEvent> {
    return {
      mcp_server_name: clip(server, MAX_NAME_LENGTH),
      mcp_company: clip(this.mcpServerPolicy(server)?.company, MAX_NAME_LENGTH),
    };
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
    reevaluate: () => ToolEvaluation,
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
      const again = reevaluate();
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

/** Merges an overlay into an evaluation when the overlay is stricter. */
function withOverlay(e: ToolEvaluation, o: EvaluationOverlay | null | undefined): ToolEvaluation {
  if (!o || DISPOSITION_RANK[o.disposition] <= DISPOSITION_RANK[e.disposition]) return e;
  return {
    ...e,
    disposition: o.disposition,
    reasonCode: o.reasonCode,
    ruleId: null,
    escalateTo: null,
  };
}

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
