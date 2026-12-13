# Changelog

All notable changes to `@quotagate/sdk` are listed here. Versions follow semver.

## Unreleased

### Added: MCP support (pre-release)

See `packages/sdk/docs/mcp.md`.

- `qg.guardMcpClient(client, { server, company? })` wraps any MCP client with a `callTool`
  method. Each call goes through the same fail-closed decision path as `guardTool`: frozen and
  hashed arguments, `ToolCallDeniedError` on block, bound human review. Missing or malformed
  params fail closed (`mcp_params_malformed`). No runtime dependency on the MCP SDK.
- MCP tool naming: policy rules match `server__tool`, or `company-server__tool` with a company
  qualifier, exactly. Helpers `mcpToolName`, `parseMcpToolName`, `isValidMcpServerName`,
  `isValidMcpCompany`.
- Lint code `generic_mcp_name_unqualified` for generic server or tool names without a company
  qualifier. The list is exported as `DEFAULT_GENERIC_MCP_NAMES` and can be replaced
  (`mcp.generic_names`, the `genericNames` option, or `lintPolicy(doc, { genericNames })`).
  `lintPolicy` is now exported.
- Schema pinning: the adapter pins a hash of each server's tool names and input schemas at the
  first complete `listTools` (or uses `pinnedSchemaHash`). Drift emits a metadata-only
  `mcp_schema_drift` event. Drifted tools warn by default, and block when an exact rule names
  them or when `mcp.schema_drift: block` is set.
- Anthropic MCP connector: `wrap()` checks `mcp_servers` and `mcp_toolset` entries before the
  request is sent, and blocks or passes it unchanged. `authorization_token` is never read.
  `mcp_tool_use` and `mcp_tool_result` blocks in responses (create, parse, stream) emit
  metadata-only `mcp_tool_observed` events.
- Optional `mcp` policy section: `servers` (company, url, tools), `schema_drift`,
  `connector.disposition`, `generic_names`.
- New audit event types `mcp_connector_evaluated`, `mcp_tool_observed`, `mcp_schema_pinned`,
  `mcp_schema_drift`, and new optional metadata fields on audit events.

### Behaviour change

- In `QuotaGate.init()` mode, `wrap()` now evaluates requests that use the MCP connector. A
  request can be blocked with `PolicyViolationError` (`ruleType: 'mcp_connector'`) when the
  policy declares MCP servers, tools, rules on exposed tools, or a non-`pass`
  `default_disposition`. Without an `mcp` section, connector requests pass with a warn event.
- In `init()` mode, `client.beta.messages` is wrapped for these MCP checks only. It still
  records no spans.
- `checkToolCalls` now also returns entries for `mcp_tool_use` blocks, marked
  `unguarded: true`. Every entry carries a `blockType`.
- `PolicyViolationError.ruleType` can now be `'mcp_connector'`.
- Instances created without `init()` are unchanged.
