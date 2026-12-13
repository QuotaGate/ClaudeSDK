# Using QuotaGate with MCP (pre-release)

This guide explains how QuotaGate works with the Model Context Protocol (MCP). It covers
what QuotaGate can check, what it cannot check, and how to set it up. The features are
unreleased and live on a review branch. Read [GOVERNANCE.md](./GOVERNANCE.md) first.

QuotaGate runs deterministic checks on tool calls. It makes no guarantees. It does not
detect or stop prompt injection. It only limits what a guarded tool call can do.

## Non-execution principle (provisional)

QuotaGate evaluates and gates tool calls inside your process. QuotaGate does not run
tools. It does not hold tool credentials, host MCP servers, or proxy tool traffic through
a QuotaGate service. Your code and your MCP client run the tools.

This is a provisional product principle. It is pending counsel review. It is a
description of how the SDK is built. It is not a legal statement and does not allocate
responsibility between you and QuotaGate.

## Integration modes

There are four ways MCP tools reach a Claude application. QuotaGate covers them
differently.

| Mode                                                                       | Who runs the tool                                          | What QuotaGate does                                                                               |
| -------------------------------------------------------------------------- | ---------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| **A.** Your MCP client calls the tool, and you send results back to Claude | Your code, through MCP `callTool`                          | **Enforced** when you wrap the client with `qg.guardMcpClient()`.                                 |
| **B.** Anthropic MCP connector (`mcp_servers` + `mcp_toolset`)             | Anthropic calls the remote MCP server                      | **Not enforced.** QuotaGate can block the request before it is sent, and report calls afterwards. |
| **C.** MCP sampling or elicitation requests from a server                  | The server asks your client for a model call or user input | **Not covered**, unless you route that model call through a wrapped Anthropic client.             |
| **D.** An agent framework that calls MCP tools internally                  | Framework code                                             | **Enforced only** where the framework lets you wrap the MCP client or the tool call.              |

## Mode A: wrap your MCP client

`qg.guardMcpClient()` wraps any object with a `callTool` method. It works with the
official MCP TypeScript SDK `Client`, but QuotaGate does not depend on that package. It
uses no Claude or Anthropic types, so it works with any model.

```ts
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { QuotaGate, ToolCallDeniedError } from '@quotagate/sdk';

const qg = await QuotaGate.init({ policyFile: './policies/prod.yaml' });

const github = qg.guardMcpClient(new Client({ name: 'my-app', version: '1.0.0' }), {
  server: 'github', // your name for this server
  company: 'acme', // optional company (provider) qualifier
  context: () => ({ sessionId: currentRunId() }), // optional: object or function
});
await github.connect(transport);

try {
  const result = await github.callTool({
    name: 'create_issue',
    arguments: { repo: 'acme/app', title: 'Bug' },
  });
} catch (err) {
  if (err instanceof ToolCallDeniedError) {
    // Tell the model the call was refused. err.disposition, err.ruleId, err.eventId
  }
}
```

Every `callTool` goes through the same decision path as `guardTool`:

- `block` and `error_blocked` throw `ToolCallDeniedError`. The tool does not run.
- `require_human_review` calls `onHumanReview`. The approval is bound to a frozen copy of
  the arguments.
- `warn` and `pass` run the call on your client.
- The arguments are frozen and hashed before the decision. The tool runs with that copy.
- Missing or malformed params fail closed with reason code `mcp_params_malformed`. This
  includes a missing tool name or arguments that are not an object.

Other methods of the client pass through unchanged. `listTools` is also observed for
schema pinning (see below).

The `context` option takes the same fields as the `guardTool` context (`sessionId` and
`agentId`). Pass a function to read the current run for each call. Any
other `callTool` arguments, such as a result schema or request options, are passed to
your client unchanged.

## Naming convention

Policy rules match MCP tools by exact name. The name has this form:

```text
[<company>-]<server>__<tool>
```

- `server` is your name for the MCP server. It uses letters, digits and single
  underscores. It must not contain `-` or `__`.
- `tool` is the tool name the server reports.
- `company` is optional. It names the provider of the server. It uses lowercase letters
  and digits only, up to 32 characters.
- A single `-` separates the company. The first `__` separates the tool.

Examples:

| Server   | Company | Tool            | Policy name                 |
| -------- | ------- | --------------- | --------------------------- |
| `github` | none    | `create_issue`  | `github__create_issue`      |
| `github` | `acme`  | `create_issue`  | `acme-github__create_issue` |
| `crm`    | none    | `close_account` | `crm__close_account`        |

The whole name must fit the policy tool name limit of 64 characters. The adapter throws
at setup if the server or company name is invalid. Calls whose final name is invalid fail
closed with `mcp_name_invalid`. You can build names in code with `mcpToolName()` and split
them with `parseMcpToolName()`.

### Generic names need a company qualifier

Many servers have generic names such as `filesystem`, `db`, `search` or `github`. Two
companies can each run a server called `github`. A rule for one should not silently apply
to the other. Add a company qualifier to keep them apart.

QuotaGate reports lint code `generic_mcp_name_unqualified` when a generic server or tool
name has no company qualifier. It checks:

- policy rule tool names and declared `tools` (at `init()`, in `policy.lint`), and
- the `server` option and tool names seen by `guardMcpClient` (logged once each).

Lint findings are warnings. They do not stop the policy from loading or a call from
running.

The default list is exported as `DEFAULT_GENERIC_MCP_NAMES`. A name counts as generic when
every part split by `_` or `-` is in the list (for example `web_search`). Replace the list
with `mcp.generic_names` in the policy, the `genericNames` adapter option, or
`lintPolicy(doc, { genericNames })`.

## Policy: the `mcp` section

The `mcp` section is optional. A policy without it behaves as before. See
`examples/policies/mcp.yaml`.

```yaml
version: '1.0.0'
default_disposition: block # optional: unknown tools are blocked
tools:
  acme-github__create_issue:
  acme-github__list_issues:
rules:
  - id: no_repo_delete
    description: 'Agent may not delete repositories.'
    action_patterns:
      - type: tool_call
        tool: acme-github__delete_repo
    disposition: block
mcp:
  servers: # when present, servers not listed are not allowed
    github:
      company: acme # sets the qualifier for this server
      url: https://mcp.example.com/github # connector requests only: exact match
      tools: [create_issue, list_issues] # omit to allow every tool
  schema_drift: warn # warn (default) | block
  connector:
    disposition: block # block (default) | warn
  # generic_names: [fs, db]   # replaces the default generic-name list
```

With `mcp.servers` set, a guarded call to a server that is not listed is blocked with
`mcp_server_not_allowed`. A tool outside the server's `tools` list is blocked with
`mcp_tool_not_allowed`. If the adapter and the policy both give a company, they must
match.

### Method field

MCP tool arguments rarely include a `method` field. Write rules at the tool level, as
above. If a tool does take an operation argument, use `method_field` to point at it.

## Schema pinning and drift

MCP servers can change their tool lists and input schemas at runtime. The policy hash
does not cover them.

The adapter pins a hash of each server's tool list on the first complete `listTools`
result. It follows `nextCursor` pages before pinning. The hash covers each tool's name and
input schema. It does not cover descriptions. You can also supply a known hash with the
`pinnedSchemaHash` option. `hashMcpToolList()` computes it.

When a later list differs, QuotaGate emits one `mcp_schema_drift` event per new hash. The
event lists the changed tool names and both hashes. It never includes schemas or
descriptions. A supplied pin that does not match treats every tool as drifted.

Calls to drifted tools then get a disposition:

- `warn` by default.
- `block` for a tool named by an exact rule. Such a rule may no longer fit the tool, so
  this fails closed.
- `block` for every drifted tool when `mcp.schema_drift: block` is set.

The reason code is `mcp_schema_drift`. Pins live in memory, per wrapped client.

## Mode B: the Anthropic MCP connector

With the connector, Anthropic calls the MCP server. QuotaGate never sees the call before
it runs. So QuotaGate offers two things only:

1. **A request-level check.** `qg.wrap(anthropic)` checks `messages.create`, `parse` and
   `stream` requests, and the same methods on `client.beta.messages`, before they are
   sent. The request either passes unchanged or is blocked. QuotaGate never rewrites it.
2. **After-the-fact reporting.** `mcp_tool_use` and `mcp_tool_result` blocks in responses
   produce `mcp_tool_observed` events. This works for non-streaming, `parse` and streaming
   responses.

The request check reads only each server's `name`, `url` and `type`, and each toolset's
`default_config` and `configs`. It never reads, stores, logs or forwards
`authorization_token`.

It computes which tools each toolset exposes. A tool is exposed when its `configs` entry
enables it, or when `default_config.enabled` is not `false` and its entry does not disable
it. Then it checks:

| Check                                                                  | Reason code                   |
| ---------------------------------------------------------------------- | ----------------------------- |
| A server is not in `mcp.servers`                                       | `mcp_server_not_allowed`      |
| A server URL differs from the policy `url`                             | `mcp_server_url_mismatch`     |
| The policy lists `tools`, and the toolset exposes all tools by default | `mcp_toolset_not_restricted`  |
| An explicitly enabled tool is not in the policy `tools` list           | `mcp_tool_not_allowed`        |
| An exposed tool has a `block` or review rule, which cannot be enforced | `mcp_tool_rule_unenforceable` |
| `default_disposition` is not `pass` and an exposed tool is unknown     | `tool_not_declared`           |
| Params are missing or malformed                                        | `mcp_request_malformed`       |

A failed check follows `mcp.connector.disposition`, which is `block` by default. A blocked
request throws `PolicyViolationError` with `ruleType: 'mcp_connector'`, and nothing is
sent. Malformed params always block. A `warn` rule on an exposed tool gives a warn event.
With no `mcp.servers`, the request passes with a warn event, `mcp_connector_unguarded`.
Every check emits an `mcp_connector_evaluated` event. Non-pass results also send a
webhook.

`checkToolCalls()` also returns entries for `mcp_tool_use` blocks. They are marked
`unguarded: true` and `blockType: 'mcp_tool_use'`. The decision is advisory only, because
the tool already ran on Anthropic's side.

## What QuotaGate records

Events, webhooks, spans and logs carry metadata only:

- server names, company qualifiers, tool names, rule ids and reason codes
- schema hashes and the names of drifted tools
- whether an `mcp_tool_result` reported an error

They never carry tool arguments, tool results, schemas, descriptions or tokens.

## Limits

- **Bypass.** Only wrapped clients are enforced. A tool called through an unwrapped
  client is not checked. Connector calls run before QuotaGate sees anything.
- **Tool description injection.** Server-supplied tool descriptions reach the model as
  context. QuotaGate does not scan them.
- **Method field.** MCP arguments rarely include `method`. Use `method_field` or
  tool-level rules.
- **Schema drift.** Drift is seen only when your code calls `listTools` through the
  wrapped client, or when you supply a pin.
- **Credentials.** QuotaGate never handles MCP credentials. Your client and Anthropic do.
- **Streaming.** Decisions happen when the tool is called, not while a response streams.
  Connector results arrive in the stream after the tool ran.
- **In-process state.** Pins, rate counts and review state live in one process. Many
  worker processes each keep their own.
- **Client-side audit.** Events come from your process. A modified runtime could skip or
  change them.
