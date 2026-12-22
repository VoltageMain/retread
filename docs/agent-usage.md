# Using retread from an agent

This document describes how an autonomous agent drives retread without a human at the keyboard. It covers discovery, the JSON contract, exit codes, the MCP server, batch scripts, and complete worked flows.

## 1. Three ways in

1. CLI with `--json`. One process per action, one JSON document on stdout, one JSON error object on stderr.
2. `retread batch FILE`. Many actions in one process, with variables and error handling.
3. `retread mcp`. A long lived JSON-RPC 2.0 server over stdio that maps each tool call onto the CLI and returns the CLI JSON as tool content.

Pick the CLI for a single step, batch when a step needs the pid and addresses discovered by an earlier step in the same run, and MCP when the agent runtime already speaks MCP.

Nothing prompts. When stdin or stdout is not a terminal, retread never reads from stdin and never waits for a key. `tui` is the only interactive surface and it refuses to start without a terminal (exit code 2).

## 2. Discovery

```sh
retread schema
retread help --json
```

Both print the same document:

```json
{
  "name": "retread",
  "version": "0.1.0",
  "exit_codes": { "0": {"name": "OK", "description": "success"}, "...": {} },
  "value_types": ["u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64", "f32", "f64", "bytes", "string"],
  "scan_modes": ["exact", "not_equal", "greater", "less", "between", "changed", "unchanged", "increased", "decreased", "unknown"],
  "global_flags": [ ... ],
  "commands": { "scan": {"summary": "...", "options": [{"name": "--type", "value": "TYPE"}]}, "...": {} }
}
```

Read `commands` to learn options per subcommand; it is generated from the same table the CLI and the MCP tool schemas use.

## 3. Output contract

- Success prints exactly one JSON document to stdout and exits 0.
- Failure prints exactly one JSON object to stderr and exits nonzero. stdout may be empty or contain partial results.
- Error objects have the shape `{"error": {"code": "PERMISSION", "exit_code": 3, "message": "..."}}`.
- Addresses are lowercase hex strings such as `"0x7f2a10"`. Counts and lengths are numbers. Values are numbers for numeric types, strings for float and string types, and hex strings for `bytes`.
- `scan` returns `{"count": N, "candidate_count": M, "type": "...", "mode": "...", "snapshot": "path"|null, "results": [{"address": "0x...", "value": ..., "previous": ..., "type": "..."}]}`.
- `read` returns `{"address": "0x...", "type": "...", "count": N, "stride": N, "values": [...]}` or `hex` and `strings` for byte and string types.
- `write` returns `{"address": "0x...", "length": N, "bytes": "hex", "verified": true|false}`.

Treat any nonzero exit as a failure even when stdout is nonempty.

## 4. Exit codes

| Code | Meaning | Typical cause |
| --- | --- | --- |
| 0 | Success | |
| 1 | Runtime failure | scan result cap exceeded, target died |
| 2 | Usage | bad flag, missing required option |
| 3 | Permission | ptrace denied, `/proc` restricted |
| 4 | Not found | pid gone, symbol or pattern missing |
| 5 | Verify | bytes did not read back as written |
| 6 | IO | unmapped memory, state file failure |
| 7 | Timeout | injection did not reach its trap |
| 8 | Unsupported | instruction cannot be relocated |
| 9 | Batch | script parse or execution failure |
| 130 | Interrupted | SIGINT or SIGTERM |

## 5. MCP server

Start with `retread mcp`. It reads one JSON-RPC 2.0 request per line from stdin and writes one response per line to stdout. Nothing else is written to stdout, ever. Logs, if any, go to stderr.

### Handshake

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
```

Server info: `{"name": "retread", "version": "0.1.0"}`, protocol version `2024-11-05`, capability `tools`.

### Tool call

```json
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"scan","arguments":{"pid":4242,"type":"u32","mode":"exact","value":"9001"}}}
```

Response:

```json
{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"{\"count\":1,...}"}],"isError":false}}
```

`text` holds the same JSON the CLI would print. When the CLI fails, `isError` is `true` and the text contains the CLI error object, optionally followed by partial output on the line before it.

### Tools

| Tool | Arguments |
| --- | --- |
| `list_processes` | `filter`, `all` |
| `attach` | `pid` |
| `regions` | `pid`, `writable`, `executable`, `private`, `mapped`, `filter` |
| `read` | `pid`, `addr`, `type`, `len`, `count` |
| `scan` | `pid`, `type`, `mode`, `value`, `value2`, `snapshot`, `pointer_to`, `depth`, `max_offset`, `max_candidates`, `max_results`, `align`, `region flags` |
| `write` | `pid`, `addr`, `type`, `value`, or `bytes`, `verify` |
| `freeze` | `pid`, `addr` (string or array), `type`, `value`, `interval_ms`, `duration_ms`, `restore` |
| `patch` | `action` (`file`, `restore`, `apply`, `mem`, `mem-restore`, `mem-set`) plus the options that action needs |
| `hook` | `action` (`list`, `add`, `enable`, `disable`, `remove`), `kind`, `addr` or `symbol`, `handler` or `handler_shellcode`, `id` |
| `inject` | `pid`, one of `shellcode`, `shellcode_file`, `so`, plus `timeout_ms` |
| `batch` | `file` |
| `schema` | none |
| `version` | none |

`pid` may be omitted on any tool when the server inherited `RETREAD_PID` or when a preceding `attach` tool call set the default pid for that server session.

Errors in the request itself (unknown method, unknown tool, malformed arguments) return JSON-RPC error objects with code `-32601`, `-32602`, or `-32700`. Errors from the underlying action return `isError: true`.

## 6. Batch scripts for multi-step work

Addresses and pids discovered during a run are hard to thread through separate CLI calls. A batch script sees the results of earlier lines while it runs.

```text
set TARGET 4242
attach ${TARGET}
scan --type u32 --mode exact --value 9001 --json
set ADDR 0x7f2a10
write --addr $ADDR --type u32 --value 1 --verify --json
on_error continue
write --addr 0x1 --bytes 00
echo previous exit code was $?
exit 0
```

Rules that matter to an agent:

- `set NAME VALUE`, `$NAME`, `${NAME}`, `unset NAME`, `$?`, `$PID`.
- `include PATH` for reusable fragments; relative includes resolve next to the including file; depth is capped at 8 and cycles are rejected.
- `on_error stop` (default) or `on_error continue`.
- `exit N` ends the script with code `N`; `batch` itself returns that code.
- `batch`, `tui`, and `mcp` are rejected inside scripts.
- Each line is echoed as JSON when `--json` is set on the `batch` invocation.

## 7. Worked flows

### 7.1 Find and change a health value

```sh
retread ps --json --filter game
retread attach --pid 1234 --json
retread scan --pid 1234 --type u32 --mode exact --value 100 --json
# the player takes damage; 100 becomes 93
retread scan --pid 1234 --type u32 --mode decreased --snapshot /tmp/hp.snap --json
retread write --pid 1234 --addr 0x55d2a0 --type u32 --value 500 --verify --json
retread freeze --pid 1234 --addr 0x55d2a0 --type u32 --value 500 --duration-ms 5000 --restore --json
```

`/tmp/hp.snap` is written by the first scan when `--snapshot` is passed. Diff scans require it.

### 7.2 Hook a function and call it

```sh
retread hook add --pid 1234 --kind inline --addr 0x401120 --handler-shellcode b82a000000c3 --json
retread hook list --pid 1234 --json
retread hook disable --pid 1234 --id 1 --json
retread hook enable --pid 1234 --id 1 --json
retread hook remove --pid 1234 --id 1 --json
```

The handler shellcode `b82a000000c3` is `mov eax, 42; ret`. Hooks are stateful: the record lives in the state directory, and `remove` restores the original bytes.

### 7.3 Patch a binary on disk

```sh
retread patch file --file ./app --pattern 5245414459 --replace 524541445a --backup ./app.bak --dry-run --json
retread patch file --file ./app --pattern 5245414459 --replace 524541445a --backup ./app.bak --json
retread patch restore --file ./app --backup ./app.bak --json
```

Patterns are hex, optionally with `??` wildcards. `--dry-run` reports the offset without writing.

Patch sets:

```text
version = 1
target = ./app

[patch.banner]
pattern = 5245414459
replace = 524541445a

[patch.skip_check]
offset = 0x1a90
nop = 6
```

```sh
retread patch apply --file ./app --defs ./patches.txt --backup ./app.bak --json
```

### 7.4 Inject and observe

```sh
retread inject --pid 1234 --shellcode c74424fc78563412c3 --json
retread read --pid 1234 --addr 0x7f2a10 --type u32 --json
retread inject --pid 1234 --so ./plugin.so --json
```

The first injection stores `0x12345678` four bytes below the scratch stack pointer. A shellcode block must end in a `ret` to the trap stub that the injector places after it, or fall through to it.

## 8. Failure handling

- `3 PERMISSION`: check `/proc/sys/kernel/yama/ptrace_scope`. When it is 1 and the agent did not start the target, only root or `PR_SET_PTRACER` helps. Report the value rather than retrying.
- `4 NOT_FOUND`: the pid, symbol, or file changed. Re-run discovery.
- `5 VERIFY`: the write landed on different bytes. Re-read before writing again.
- `1 RUNTIME` with a scan cap message: raise `--max-results` or narrow with `--filter`, `--writable`, `--private`, or a smaller type.
- `7 TIMEOUT`: the injected code never reached its trap. Restore by reading the target's registers or restarting it; retread has already restored the register state and detached.
- `130 INTERRUPTED`: the process was signalled; every exit path restores registers, detaches, and restores the terminal.

## 9. Concurrency

One writer per target process at a time. retread serializes nothing across processes, so two concurrent hook installs on the same target can race in the target's own state file. Attach, mutate, and detach in one agent step, or use a batch script.
