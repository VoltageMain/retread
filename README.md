# retread

retread is a Linux x86_64 multitool for process memory work. It reads and writes process memory, scans for values and pointer chains, patches files and running processes, installs inline and GOT hooks, injects shellcode or shared objects with ptrace, and exposes all of it through a CLI, a batch script language, a terminal interface, and a JSON-RPC server for agents.

It is written in Zig 0.17.1 with no third-party dependencies. It links libc and uses Linux syscalls directly.

## Requirements

- Linux x86_64.
- Zig 0.17.1 to build.
- `ptrace` access to the target process. Same-user targets work when `kernel.yama.ptrace_scope` is 0 or 1 with a parent process. Raising the scope or running as root is the usual fix for other processes.

## Build

```sh
zig build -Doptimize=ReleaseSafe
./zig-out/bin/retread version
```

Test fixtures:

```sh
zig build test          # unit tests
zig build integration   # end to end tests against a spawned target process
```

## Quick start

```sh
# list processes and inspect a target
retread ps --filter myapp
retread attach --pid 4242
retread regions --pid 4242 --writable

# read and write memory
retread read --pid 4242 --addr 0x7f2a10 --type u32
retread write --pid 4242 --addr 0x7f2a10 --type u32 --value 9001 --verify

# find a value, then narrow it down after it changes
retread scan --pid 4242 --type u32 --mode exact --value 9001
retread scan --pid 4242 --type u32 --mode changed --snapshot /tmp/scan.snap
retread scan --pid 4242 --type u32 --mode unknown --json > /tmp/unknown.json

# find a pointer chain to an address
retread scan --pid 4242 --pointer-to 0x7f2a10 --depth 3 --json

# keep a value pinned for a while
retread freeze --pid 4242 --addr 0x7f2a10 --type u32 --value 100 --duration-ms 2000 --restore
```

## Commands

Every command accepts `--json` and prints one JSON document. Errors print a JSON object on stderr. `retread schema` and `retread help --json` print the machine readable command schema, including value types, scan modes, options, and exit codes.

| Command | Purpose |
| --- | --- |
| `ps` | List processes from `/proc`, with optional filter and `--all`. |
| `attach` | Verify ptrace access and print process identity. |
| `regions` | List memory regions with filters for writable, executable, private, and mapped. |
| `read` | Read one or more values, or raw bytes, at an address. |
| `scan` | Scan memory by value, by change between snapshots, or for pointer chains. |
| `write` | Write a typed value or raw hex bytes, with optional read-back verification. |
| `freeze` | Rewrite one or more addresses on an interval, optionally restoring the original values. |
| `patch` | Patch files by pattern or offset, restore backups, apply patch sets, and patch process memory. |
| `hook` | List, install, enable, disable, and remove inline and GOT hooks. |
| `inject` | Inject shellcode or `dlopen` a shared object with a remote syscall. |
| `batch` | Run a batch script. |
| `tui` | Interactive terminal interface. |
| `mcp` | JSON-RPC 2.0 MCP server over stdio. |
| `schema` | Machine readable command schema. |
| `version`, `help` | Version and help. |

Global flags: `--pid`, `--json`, `--verbose`, `--quiet`, `--no-color`, `--state-dir`. Hooks and memory patch records are stored under `~/.retread` unless `--state-dir` or `RETREAD_STATE_DIR` says otherwise.

### Value types

`u8`, `u16`, `u32`, `u64`, `i8`, `i16`, `i32`, `i64`, `f32`, `f64`, `bytes`, `string`.

### Scan modes

`exact`, `not_equal`, `greater`, `less`, `between`, `changed`, `unchanged`, `increased`, `decreased`, `unknown`.

Modes `changed`, `unchanged`, `increased`, and `decreased` compare against a snapshot written with `--snapshot`. `unknown` records every candidate and is followed by a diff mode with the same snapshot file.

### Exit codes

| Code | Name | Meaning |
| --- | --- | --- |
| 0 | OK | Success. |
| 1 | RUNTIME | General runtime failure. |
| 2 | USAGE | Invalid arguments. |
| 3 | PERMISSION | Permission denied, including ptrace denials. |
| 4 | NOT_FOUND | Process, symbol, pattern, or state entry not found. |
| 5 | VERIFY | Verification failed. |
| 6 | IO | File, state, or memory I/O failure. |
| 7 | TIMEOUT | Operation timed out. |
| 8 | UNSUPPORTED | Unsupported instruction, type, or operation. |
| 9 | BATCH | Batch parse or execution failure. |
| 130 | INTERRUPTED | Interrupted by SIGINT or SIGTERM. |

## Hooks

Inline hooks replace the first instructions at a target address with an absolute jump to a handler and keep the displaced instructions in a trampoline that jumps back. The trampoline is allocated within 2 GB of the target so relative instructions still reach their destinations. Hooks installed with `hook add` persist in the target after the CLI exits and are recorded in the state directory. `hook disable` restores the original bytes, `hook enable` reinstalls the jump, and `hook remove` detaches and frees the trampoline.

GOT hooks overwrite a resolved symbol's global offset table entry, which keeps the function's own code untouched.

```sh
retread hook add --pid 4242 --kind inline --addr 0x401120 --handler 0x7f2b00
retread hook add --pid 4242 --kind got --symbol puts --handler-shellcode b82a000000c3
retread hook list --pid 4242
retread hook disable --pid 4242 --id 1
retread hook remove --pid 4242 --id 1
```

## Injection

`inject --shellcode` writes machine code to a fresh page inside the target, points `rip` at it, and waits for the `int3` trap. `inject --so` calls `dlopen` through a remote syscall with the library path placed in the target. Registers and stack are restored on every path, including failures.

```sh
retread inject --pid 4242 --shellcode c74424fc78563412c3
retread inject --pid 4242 --so /opt/app/plugin.so
```

## Batch scripts

```sh
retread batch script.batch
```

```text
# attach, narrow a value, and patch it
set TARGET 4242
attach ${TARGET}
scan --type u32 --mode exact --value 9001 --json
write --addr 0x7f2a10 --type u32 --value 1 --verify --json
on_error continue
write --addr 0x1 --bytes 00
echo previous error was $?
exit 0
```

Lines are tokenized with single and double quotes, `\n`, `\t`, `\r`, `\\`, and `\"` escapes, comments start with `#`, and a trailing backslash continues a line. Variables are set with `set NAME VALUE`, expanded with `$NAME` or `${NAME}`, removed with `unset`, and `$?` holds the exit code of the last command. `$PID` expands to the current default pid. `include PATH` runs another script, relative to the including file. `on_error stop` is the default and `on_error continue` keeps going. `exit N` stops the script and exits with code `N`.

## Terminal interface

```sh
retread tui
retread tui --pid 4242
```

Panels are Regions, Scan, Results, Addresses, Hex, Patch, Hooks, and Inject. `Tab` and `Shift-Tab` move between them, `F1` or `?` toggles help, and `q` quits. In the process list, typing filters, arrows select, and `Enter` opens the process. Scan accepts a type, a mode, and a value, and keeps an in-memory baseline for diff modes. Watched addresses can be frozen; the main loop rewrites them every 250 ms while it waits for keys. Hooks and memory patches created in the session are removed on exit, and the terminal is restored on every path.

## Agent interface

`retread mcp` speaks JSON-RPC 2.0 over newline delimited stdio and exposes 13 tools: `list_processes`, `attach`, `regions`, `read`, `scan`, `write`, `freeze`, `patch`, `hook`, `inject`, `batch`, `schema`, and `version`. Tool results are JSON documents in `content[0].text`; failures set `isError` and include an error object with the CLI exit code.

See `docs/agent-usage.md` for end to end examples, and `docs/design.md` for the internals.

## Permissions and limits

- The tool never elevates privileges. It uses whatever ptrace rights the calling user already has.
- Inline hooks require that the overwritten bytes decode with the built-in x86_64 decoder; unsupported instructions fail with `UNSUPPORTED` before anything is written.
- Shellcode and hook handlers run inside the target process and share its fate.
- Memory writes go through `process_vm_writev` when possible and fall back to ptrace pokes when the target is attached.
- One-shot CLI mutations persist in the target. `batch`, `tui`, and `patch mem-restore` exist for flows that should end clean, and every hook or patch record stays in the state directory for later inspection.
- A file patch keeps a `.retread.bak` backup next to the file unless `--backup` names another path.

## License

MIT. See `LICENSE`.
