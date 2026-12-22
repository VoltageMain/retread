# retread design and implementation plan

## 1. Purpose

retread is a lightweight Linux x86_64 multitool for inspecting and changing the memory of running processes, patching files and live memory, installing in-memory hooks, and injecting code or shared objects into a target process. It is written in Zig 0.17.1 and links only the C library where the operating system interface requires it. It has no third-party dependencies.

The tool has three interfaces over one core:

- a command line interface for scripted and one-shot operations;
- a line-oriented batch language for repeatable workflows;
- an interactive terminal user interface for process selection, scanning, editing, freezing, patching, hooking, and injection.

The repository is https://github.com/VoltageMain/retread. The license is MIT.

## 2. Goals and non-goals

### 2.1 Goals

- Attach to a separate running process from outside, with explicit permission checks and clear diagnostics.
- Enumerate memory regions from `/proc/<pid>/maps`.
- Read and write target memory with `process_vm_readv` and `process_vm_writev`, falling back to `/proc/<pid>/mem` and ptrace when required.
- Suspend and resume all threads of a target while code or data is modified.
- Scan memory for typed values with exact, relational, changed, and unknown-initial modes, with region filters and snapshot diffing.
- Freeze selected addresses with a periodic writer.
- Perform a bounded multi-level pointer scan.
- Patch files by byte pattern or offset, with backups, restore, and a documented patch-set format.
- Patch live memory, apply and restore patch sets, and verify written bytes.
- Install x86_64 inline hooks with instruction relocation and a trampoline, and ELF GOT/PLT hooks.
- Inject raw shellcode and shared objects through ptrace remote execution.
- Provide a CLI, batch language, and TUI with consistent exit codes and JSON output.
- Fail closed: malformed input, unsupported instructions, permission failures, and partial operations produce errors and leave the target in a consistent state.
- Restore uncommitted changes, detach, and never leave a target suspended on error, signal, or normal session exit.

### 2.2 Non-goals for v1

- Windows and macOS support.
- A graphical user interface.
- Kernel modules, drivers, or kernel-space memory access.
- Anti-cheat or anti-debugging bypass.
- Network features, remote injection over a network, or a client/server mode.
- A general-purpose disassembler or debugger.
- Persistent daemons.

## 3. Target platform and OS isolation

v1 targets Linux x86_64. The OS-specific code lives under `src/os/linux.zig` and is selected by `src/os.zig` at compile time. The rest of the program uses the `Process`, `Region`, `ThreadSet`, and `RemoteCall` interfaces exposed by `src/os.zig`. A future port replaces the OS module without changing the scanner, patcher, hook engine, injector, CLI, batch engine, or TUI.

The x86_64-specific hook encoder and length disassembler live in `src/x86.zig` and `src/hook.zig`. They are isolated from the OS layer because instruction encoding is independent of the kernel interface.

The build links libc (`link_libc = true`) for `ptrace`, `process_vm_readv`, `process_vm_writev`, `fork`, `execve`, `waitpid`, `kill`, `sigaction`, `termios`, and file operations. The Zig standard library supplies containers, formatting, JSON parsing, and threading. No external packages are used.

## 4. Operating model and permissions

retread attaches to processes owned by the same user, or to processes the caller may trace under Linux's ptrace access rules.

- Same-user ptrace: the target's real, effective, and saved user IDs must match the caller's, and the caller must have the capability to trace it.
- Yama `ptrace_scope`:
  - `0`: classic ptrace permissions; same-user processes can be attached.
  - `1`: restricted ptrace; a process may trace only its descendants unless it has `CAP_SYS_PTRACE`. A target started by retread, or a target that calls `prctl(PR_SET_PTRACER, ...)`, is a descendant or explicitly allowed.
  - `2`: admin-only ptrace; `CAP_SYS_PTRACE` is required.
  - `3`: no ptrace at all.
- `CAP_SYS_PTRACE`: allows tracing processes outside the same-user rule, subject to the LSM policy in force.
- `process_vm_readv` and `process_vm_writev` follow the same ptrace access checks as ptrace.
- `/proc/<pid>/mem` access follows the same checks and may be blocked by `dumpable` or `PR_SET_DUMPABLE`.

retread reads `/proc/sys/kernel/yama/ptrace_scope` when an attach fails and includes the value and the required remedy in the error message. It never attempts to change kernel settings. It never uses setuid privileges.

Committed changes made by one-shot CLI commands persist in the target after retread exits. Examples are `write`, `patch mem`, `hook add`, and `inject`. This is required for those commands to be useful across invocations. Cleanup applies to partial or uncommitted work: if a command fails midway, retread restores bytes it already changed, frees memory it allocated, resumes every thread it stopped, and detaches. Interactive TUI and batch sessions restore hooks and memory patches they own when they exit unless the user explicitly keeps them. Explicit `patch restore`, `patch mem-restore`, and `hook remove` undo committed changes.

## 5. Architecture and module boundaries

```
src/
  main.zig        process entry, signal installation, top-level dispatch
  err.zig         error kinds, diagnostics, exit code mapping
  util.zig        file I/O, hex, parsing, formatting, output helpers
  os.zig          OS interface selection
  os/linux.zig    Linux process, memory, ptrace, remote syscall, terminal
  value.zig       value types, parsing, formatting, comparison
  scan.zig        region filtering, scanning, snapshots, pointer scan, freeze
  elf.zig         ELF64 parsing, loaded module lookup, symbol and GOT resolution
  patch.zig       file patching, patch-set format, memory patch sets
  x86.zig         x86_64 length disassembler and relocation
  hook.zig        inline and GOT hooks, trampolines, hook state
  inject.zig      remote mmap, shellcode injection, dlopen injection
  state.zig       persistent hook and memory patch state files
  cli.zig         argument parsing, command handlers, human and JSON output
  batch.zig       batch lexer, parser, executor
  tui.zig         raw terminal UI, screens, key handling, freeze worker
tests/
  target.zig      test target process with known memory patterns
  payload.zig     shared object payload for dlopen injection
  integration.zig integration test driver
```

Dependency direction is acyclic:

- `err`, `util`, and `value` depend only on the standard library and libc.
- `os` depends on `err` and `util`.
- `elf`, `scan`, `patch`, `x86`, `hook`, `inject`, and `state` depend on `os`, `err`, `util`, and `value` as needed.
- `cli` depends on the feature modules.
- `batch` depends on `cli` command handlers and `util`.
- `tui` depends on `cli` handlers, `scan`, `patch`, `hook`, `inject`, and `os`.
- `main` depends on `cli`, `batch`, `tui`, and `err`.

No feature module writes directly to stdout. Output goes through an `Out` value supplied by the CLI, batch, or TUI layer. This keeps JSON, quiet, verbose, and color behavior consistent.

## 6. Data model

### 6.1 Process and region

`ProcessInfo` contains `pid`, `ppid`, `uid`, `gid`, `comm`, and `cmdline`. `Region` contains `start`, `end`, `read`, `write`, `exec`, `private`, `offset`, `dev`, `inode`, and `path`. Region flags come directly from `/proc/<pid>/maps`. A region with an empty path is anonymous. `[vdso]`, `[vvar]`, `[vsyscall]`, and `[stack]` are preserved as paths and can be filtered.

### 6.2 Value

`ValueType` is one of `u8`, `u16`, `u32`, `u64`, `i8`, `i16`, `i32`, `i64`, `f32`, `f64`, `bytes`, `string`.

`Value` stores the type, a byte length, and up to 64 bytes of little-endian data. Numeric values are fixed-width. `bytes` and `string` are variable-length up to 64 bytes. `string` is compared as raw bytes; no encoding conversion is performed. Numeric parsing accepts decimal, `0x` hexadecimal for integers, and decimal or scientific notation for floats. `bytes` accepts hexadecimal with optional spaces. `string` accepts a quoted or unquoted literal.

Comparison semantics:

- `exact`: byte equality for all types.
- `not_equal`: byte inequality.
- `greater`, `less`, `between`: numeric ordering for integer and float types; rejected for `bytes` and `string`.
- `changed`, `unchanged`: byte comparison against the previous value.
- `increased`, `decreased`: numeric ordering against the previous value; rejected for `bytes` and `string`.
- `unknown`: no comparison; records candidates for a later diff scan.

Floating-point ordering follows IEEE 754. NaN compares false for ordering and is treated as changed only when its bit pattern changes.

### 6.3 Scan result and snapshot

`ScanResult` contains `address`, `value`, `previous`, `type`, and `region_index`. `previous` equals `value` on a first scan and the prior value on a diff scan.

`Snapshot` contains the value type, the mode that produced it, the scan parameters, the scanned regions, and either:

- a candidate list of `(address, previous_value)` pairs for exact and relational scans; or
- raw region bytes for an `unknown` initial scan, with a candidate count and a byte budget.

The default snapshot byte budget is 256 MiB. Exceeding it is an error, not a silent truncation. The default result cap is 100,000 entries; exceeding it is an error unless `--max-results` is raised.

### 6.4 Patch and hook records

`FilePatch` contains the target path, match offset, original bytes, replacement bytes, and backup path. `MemPatch` contains the pid, address, original bytes, patched bytes, and active flag. `PatchSet` contains a version, optional target path, and named patches.

`HookRecord` contains an id, kind (`inline` or `got`), target address, handler address, trampoline address, original bytes or original pointer, patched bytes or handler pointer, enabled flag, owned allocation address and size, and optional module and symbol names. Hook records are stored per pid in the state directory.

## 7. CLI command surface

### 7.1 Global flags

Global flags may appear before or after the subcommand.

| Flag | Meaning |
| --- | --- |
| `--pid PID` | Target process id for commands that need one. |
| `--json` | Emit machine-readable JSON on stdout. Errors are JSON on stderr. |
| `--verbose` | Emit additional progress and diagnostic lines on stderr. |
| `--quiet` | Suppress non-essential human output. Errors still go to stderr. |
| `--no-color` | Disable ANSI color in human output. Color is also disabled when stdout is not a terminal or `NO_COLOR` is set. |
| `--state-dir DIR` | Override the state directory. Default is `$RETREAD_STATE_DIR`, then `$HOME/.retread`. |
| `--help`, `-h` | Show help for the program or subcommand. |
| `--version` | Print `retread 0.1.0`. |

### 7.2 Exit codes

| Code | Name | Meaning |
| --- | --- | --- |
| 0 | OK | Command completed. |
| 1 | RUNTIME | General runtime failure. |
| 2 | USAGE | Invalid arguments, missing required flag, malformed value, or unsupported option combination. |
| 3 | PERMISSION | Permission denied by ptrace, Yama, file mode, or LSM. |
| 4 | NOT_FOUND | Process, thread, symbol, module, pattern, or state entry not found. |
| 5 | VERIFY | Read-back verification failed, or a hook/patch target did not match expected bytes. |
| 6 | IO | File or state I/O failure, or malformed patch/state file. |
| 7 | TIMEOUT | Remote call or wait exceeded its deadline. |
| 8 | UNSUPPORTED | Unsupported instruction, value type, or operation. |
| 9 | BATCH | Batch parse or execution failure. |
| 130 | INTERRUPTED | Interrupted by SIGINT or SIGTERM. |

`--json` error output has the form `{"error":{"code":"PERMISSION","exit_code":3,"message":"..."}}`.

### 7.3 Subcommands

#### `ps`

List processes from `/proc`.

```
retread ps [--filter TEXT] [--all] [--json]
```

`--filter` matches a substring in the command name or command line. `--all` includes kernel threads and processes without a readable command line. Human output is a table with PID, PPID, UID, and command. JSON output is an array of process objects.

#### `attach`

Verify that retread can attach to a process, print process information, and detach.

```
retread attach --pid PID [--json]
```

This command does not keep a session open. It is useful for checking permissions and Yama state.

#### `regions`

List memory regions.

```
retread regions --pid PID [--writable] [--executable] [--private] [--mapped] [--filter TEXT] [--json]
```

Human output is a table with start, end, size, permissions, offset, and path. JSON output is an array of region objects.

#### `read`

Read values or raw bytes at an address.

```
retread read --pid PID --addr ADDR [--type TYPE] [--len N] [--count N] [--json]
```

`--type` defaults to `u64`. For `bytes` and `string`, `--len` sets the width of each element and defaults to 16. `--count` reads consecutive elements with a stride of the type size. JSON output carries `address`, `type`, `count`, `stride`, and either `values` or `hex` plus `strings`.

#### `scan`

Scan target memory.

```
retread scan --pid PID --type TYPE --mode MODE [--value VALUE] [--value2 VALUE]
             [--snapshot FILE] [--max-results N] [--max-snapshot-bytes N]
             [--writable] [--executable] [--private] [--mapped] [--all-regions]
             [--filter TEXT] [--align N] [--json]
```

`TYPE` is one of the value types. `MODE` is one of `exact`, `not_equal`, `greater`, `less`, `between`, `changed`, `unchanged`, `increased`, `decreased`, `unknown`.

For a first scan, `--value` is required for all modes except `unknown`. `between` requires `--value` and `--value2`. For diff modes, `--snapshot` must name an existing snapshot; retread loads it, scans the same regions, compares, and writes the updated snapshot. A non-diff mode with `--snapshot` creates or replaces the snapshot. Without `--snapshot`, diff modes are rejected.

Default region filter is writable private regions. `--all-regions` scans all readable regions. `--writable`, `--executable`, `--private`, and `--mapped` add explicit filters. `--filter` matches a substring in the region path. `--align N` overrides the natural alignment; `0` or `1` means byte alignment.

Human output is a table with address, value, previous value, and type. JSON output is an object with `count`, `type`, `mode`, `results`, and `snapshot` fields.

Pointer scan:

```
retread scan --pid PID --pointer-to ADDR [--depth N] [--max-offset N]
             [--max-candidates N] [--max-results N] [--json]
```

`--pointer-to` runs a bounded pointer scan instead of a value scan. `--depth` defaults to 3 and is limited to 5. `--max-offset` defaults to 4096. `--max-candidates` defaults to 256 per level. Results are chains from a base address through zero or more offsets to the target. JSON output is an array of `{ "base": "0x...", "offsets": ["0x..."], "target": "0x..." }`.

#### `write`

Write a typed value or raw bytes to target memory.

```
retread write --pid PID --addr ADDR --type TYPE --value VALUE [--verify] [--json]
retread write --pid PID --addr ADDR --bytes HEX [--verify] [--json]
```

`--bytes` writes raw bytes and takes precedence over `--type`/`--value`. `--verify` reads the bytes back and fails with exit code 5 on mismatch.

#### `freeze`

Periodically write a value to one or more addresses.

```
retread freeze --pid PID --addr ADDR [--addr ADDR ...] --type TYPE --value VALUE
               [--interval-ms N] [--duration-ms N] [--json]
```

The default interval is 50 ms. `--duration-ms 0` runs until SIGINT or SIGTERM. On exit, retread stops writing and detaches. It does not restore the frozen value unless `--restore` is given, in which case it writes the original bytes back before exiting.

#### `patch`

File patching:

```
retread patch file --file PATH (--pattern PATTERN | --offset N)
                   (--replace HEX | --nop COUNT) [--backup PATH] [--dry-run] [--json]
retread patch restore --file PATH --backup PATH [--json]
retread patch apply --file PATH --defs FILE [--backup PATH] [--dry-run] [--json]
```

`PATTERN` is a hex byte pattern with `??` byte wildcards, for example `48 8B 05 ?? ?? ?? ?? 85 C0`. `--offset` selects an absolute file offset. `--replace` supplies replacement bytes. `--nop COUNT` writes `COUNT` bytes of `0x90`. For a pattern patch, the replacement length must equal the pattern length. For an offset patch, the replacement length may differ from the pattern length. `--backup` defaults to `<file>.retread.bak`. The backup is a full copy of the original file. `--dry-run` reports the match and bytes without writing.

`patch apply` reads a patch-set file and applies every patch to the target file. A single backup is written before the first change. If any patch fails, the original file is restored from the backup and the command fails.

Memory patching:

```
retread patch mem --pid PID --addr ADDR --bytes HEX [--verify] [--json]
retread patch mem-restore --pid PID --addr ADDR [--json]
retread patch mem-set --pid PID --defs FILE --action apply|restore|verify [--json]
```

`patch mem` records the original bytes in the state directory before writing, so `patch mem-restore` can restore them. `patch mem-set` applies, restores, or verifies all entries in a memory patch set. `--verify` reads back after writing.

#### `hook`

```
retread hook list --pid PID [--json]
retread hook add --pid PID (--addr ADDR | --symbol NAME [--library LIB])
                --kind inline|got
                (--handler ADDR | --handler-shellcode HEX)
                [--json]
retread hook enable --pid PID --id ID [--json]
retread hook disable --pid PID --id ID [--json]
retread hook remove --pid PID --id ID [--json]
```

For `inline`, the target is the function address or symbol. The handler is an address in the target or shellcode bytes that retread allocates in the target. The handler must return with `ret` or otherwise transfer control back to the caller. The trampoline address is reported and stored in the hook record.

For `got`, `--symbol` names an imported symbol in the module selected by `--library` (default: the main executable). The GOT slot is resolved from the module's ELF relocations. The handler replaces the GOT pointer.

`hook enable` writes the hook bytes or pointer. `hook disable` restores the original bytes or pointer. `hook remove` disables the hook, frees any allocation owned by retread, and removes the record.

#### `inject`

```
retread inject --pid PID --shellcode HEX [--timeout-ms N] [--json]
retread inject --pid PID --shellcode-file PATH [--timeout-ms N] [--json]
retread inject --pid PID --so PATH [--timeout-ms N] [--json]
```

Shellcode is written to an anonymous RWX mapping in the target and executed with a temporary stack. The shellcode must return with `ret` or execute `int3`. retread appends an `int3` return target and restores the target's registers after the trap. Shared object injection resolves `dlopen` in the target's libc, calls `dlopen(path, RTLD_NOW | RTLD_GLOBAL)` on a temporary stack, and reports the returned handle. The default timeout is 5000 ms.

#### `batch`

```
retread batch FILE [--json] [--verbose] [--quiet] [--no-color] [--state-dir DIR]
```

Run a batch script. See section 8.

#### `tui`

```
retread tui [--pid PID] [--json] [--state-dir DIR]
```

Start the interactive terminal interface. If `--pid` is given, attach to that process; otherwise open the process picker.

#### `version`, `help`

```
retread version
retread help [COMMAND]
```

`version` prints `retread 0.1.0`. `help` prints the top-level help or the help for one subcommand.

### 7.4 Output formats

Human output uses plain text tables and key-value lines. Color is used only for status and errors when stdout is a terminal and color is enabled. JSON output is a single JSON document followed by a newline. Addresses in JSON are lowercase hexadecimal strings with a `0x` prefix. Byte strings are lowercase hexadecimal without spaces. Numeric values are JSON numbers for integer and float types, and JSON strings for `bytes` and `string`. Errors in JSON mode go to stderr as described in section 7.2. The JSON schema for every command is emitted by `retread schema` and `retread help --json` from a single table in `src/schema.zig`, which also feeds the MCP tool schemas, so the three surfaces cannot drift. Field names, exit codes, and value type names are stable across releases; new optional fields may be added, existing ones are not renamed.

## 8. Batch language

The batch language is line-oriented. Each non-empty, non-comment line is one command.

### 8.1 Lexical rules

- Comments begin with `#` outside quotes and extend to the end of the line.
- Blank lines are ignored.
- Tokens are separated by spaces or tabs.
- Single quotes preserve text literally. Double quotes support `\n`, `\t`, `\\`, `\"`, and `\'`. Outside quotes, backslash escapes the next character.
- Variables are set with `set NAME VALUE` and removed with `unset NAME`. Variable names match `[A-Za-z_][A-Za-z0-9_]*`.
- `$NAME` and `${NAME}` expand outside single quotes. Undefined variables expand to an empty string and produce a warning in verbose mode.
- `$?` expands to the exit code of the previous command. `$PID` expands to the current batch pid, if one is set.
- A line ending with `\` continues on the next line.

### 8.2 Commands

| Command | Meaning |
| --- | --- |
| `set NAME VALUE` | Set a variable. |
| `unset NAME` | Remove a variable. |
| `echo TEXT...` | Print expanded text. |
| `sleep MS` | Sleep for a non-negative number of milliseconds. |
| `include PATH` | Execute another batch file relative to the current file. Maximum depth 8; cycles are rejected. |
| `on_error stop|continue` | Set error handling. Default is `stop`. |
| `attach PID` | Set the current pid for commands that omit `--pid`. |
| `detach` | Clear the current pid. |
| `exit [CODE]` | Stop the script with the given exit code, default 0. |
| `ps`, `regions`, `scan`, `write`, `freeze`, `patch`, `hook`, `inject`, `version`, `help` | Mirror the CLI subcommands. `--pid` is optional when a current pid is set. |

`batch` and `tui` are not allowed inside a batch script. `freeze` inside a batch runs until its duration expires or the script is interrupted.

### 8.3 Error handling

With `on_error stop`, the first failing command stops the script and the script exits with that command's exit code. With `on_error continue`, the script continues; the final exit code is the exit code of the last failing command, or 0 if none failed. Parse errors stop the script with exit code 9. `include` failures use the included file's exit code. `exit CODE` overrides the current result.

### 8.4 Example

```
# Attach and patch a flag in a test target.
on_error stop
attach $TARGET_PID
set FLAG_ADDR 0x7f0000000000
write --addr $FLAG_ADDR --type u32 --value 1 --verify
scan --type u32 --mode exact --value 1 --snapshot /tmp/retread.snap
echo "scan complete: $?"
sleep 100
patch mem --addr $FLAG_ADDR --bytes 00 00 00 00 --verify
```

## 9. TUI

### 9.1 Terminal handling

The TUI uses `termios` to enter raw mode on stdin and ANSI escape sequences for drawing. It does not use curses or any external TUI library. It saves the original terminal attributes and restores them on every exit path, including errors and signals. It switches to the alternate screen, hides the cursor, and restores both on exit. If stdin or stdout is not a terminal, the TUI fails with a usage error.

### 9.2 Layout

```
+--------------------------------------------------------------------------+
| retread 0.1.0  pid 1234  target-name                                     |
|  Regions  Scan  Results  Addresses  Hex  Patch  Hooks  Inject            |
+--------------------------------------------------------------------------+
| panel body                                                               |
|                                                                          |
+--------------------------------------------------------------------------+
| status line: last message or active prompt                               |
| key hints for the active panel                                           |
+--------------------------------------------------------------------------+
```

The first screen is the process picker. Selecting a process switches to the main screen, whose tab bar names the eight panels and highlights the active one. The body is drawn by the active panel, the status line shows the last message or the current input prompt, and the footer shows the key hints for that panel. The help overlay replaces the body while it is open. Everything is drawn into one buffer per frame with ANSI escapes and flushed once.

### 9.3 Screens and keybindings

Global keys:

| Key | Action |
| --- | --- |
| `F1` or `?` | Toggle the help overlay. |
| `Tab` | Next panel. |
| `Shift-Tab` | Previous panel. |
| `q` | Quit. Owned hooks and memory patches are removed first. |
| `Ctrl-C` | Same as `q`, through the signal handler. |
| `Esc` | Close the help overlay, or clear the process filter. |

Process picker:

| Key | Action |
| --- | --- |
| printable characters | Append to the filter. Matching is a substring test against pid, command, and command line. |
| `Backspace` | Remove the last filter character. |
| `Up`/`Down`, `PgUp`/`PgDn` | Move the selection. |
| `Enter` | Open the selected process. |
| `r` | Refresh the process list. |
| `/` | Move the current filter into the input line for editing. |

Regions panel:

| Key | Action |
| --- | --- |
| `Up`/`Down`, `PgUp`/`PgDn` | Move the selection. |
| `Enter` | Open the hex view at the region start. |
| `r` | Reload the region map. |

Scan panel:

| Key | Action |
| --- | --- |
| `t` | Cycle the value type. |
| `m` | Cycle the scan mode and clear cached values. |
| `v` | Edit the scan value. |
| `Enter` | Run the scan. In a diff mode without a baseline it takes the baseline instead. |
| `n` | Take a fresh baseline and show it in the results panel. |
| `r` | Rerun the current scan. |

Results panel:

| Key | Action |
| --- | --- |
| `Up`/`Down`, `PgUp`/`PgDn` | Move the selection. |
| `a` | Add the address to the address list with the result's value type. |
| `Enter` | Open the hex view at the address. |
| `g` | Prompt for an address and open it in the hex view. |
| `r` | Rescan with the current settings. |

Address panel:

| Key | Action |
| --- | --- |
| `Up`/`Down`, `PgUp`/`PgDn` | Move the selection. |
| `f` | Prompt for a value and freeze the selected address at it. |
| `u` | Stop freezing the selected address. |
| `x` | Remove the address from the list. |
| `Enter` | Open the hex view at the address. |

Hex panel:

| Key | Action |
| --- | --- |
| `Up`/`Down` | Move by one row of 16 bytes. |
| `Left`/`Right` | Move by one byte. |
| `PgUp`/`PgDn` | Move by one page. |
| `Home`/`End` | Jump to address zero or forward by 4096 bytes. |
| `g` | Prompt for an address. |
| `a` | Add the current address to the address list. |

Patch panel:

| Key | Action |
| --- | --- |
| `n` | Prompt for an address, then for hex bytes, and patch memory with verification. |
| `x` | Restore the selected memory patch. |
| `r` | Reload patch records. |

Hook panel:

| Key | Action |
| --- | --- |
| `n` | Prompt for a target address, then a handler address, and install an inline hook. |
| `d` / `e` | Disable or enable the selected hook. |
| `x` | Remove the selected hook. |
| `r` | Reload hook records. |

Inject panel:

| Key | Action |
| --- | --- |
| `i` | Prompt for hex shellcode or an absolute path to a shared object, then inject it. |

Help overlay lists all keybindings and closes with `Esc`, `?`, or `F1`.

### 9.4 Workflow

1. Start `retread tui` or `retread tui --pid PID`.
2. Select a process in the process picker and press Enter.
3. Inspect regions or open the scan panel.
4. Choose a type, mode, and value, then run a scan.
5. Refine results with diff scans, edit values, freeze addresses, or add them to the address list.
6. Use the patch, hook, and inject panels for direct operations.
7. Quit with `q`. Owned hooks and memory patches are restored, freezes stop, and the target is detached.

## 10. Injection design

### 10.1 Thread control

Before remote execution, retread attaches to every thread in `/proc/<pid>/task` with `PTRACE_ATTACH` and waits for each with `waitpid(tid, __WALL)`. This stops the target and prevents other threads from running while registers, stack, or code are modified. On every exit path, retread detaches every attached thread with `PTRACE_DETACH`. If a thread cannot be attached, retread detaches the threads it already attached and fails.

### 10.2 Register save and restore

retread reads the full x86_64 register set with `PTRACE_GETREGS` and stores it in a `UserRegs` value. Before remote execution it programs `rip`, `rsp`, `rax`, `rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9`, and `orig_rax`. After the remote operation it writes the saved register set back with `PTRACE_SETREGS`. The target's stack pointer and instruction pointer are restored exactly.

### 10.3 Remote syscall sequence

retread locates a `syscall` instruction in an executable region of the target. It prefers a `syscall; ret` sequence and accepts a bare `syscall`. If no gadget is found, injection fails closed.

For each remote syscall:

1. Save the current registers.
2. Set `rip` to the syscall gadget, `rax` to the syscall number, and the argument registers to the syscall arguments. Set `orig_rax` to `-1`.
3. Write the registers with `PTRACE_SETREGS`.
4. Resume with `PTRACE_SYSCALL` and wait for the syscall-entry stop (`SIGTRAP | 0x80`).
5. Resume with `PTRACE_SYSCALL` and wait for the syscall-exit stop.
6. Read `rax` as the result. Values in `[-4095, -1]` are negative errno values.
7. Restore the saved registers.

The syscall numbers used are `mmap` (9), `mprotect` (10), `munmap` (11), and `close` (3). `mmap` is called with `addr = 0`, `prot = PROT_READ | PROT_WRITE | PROT_EXEC`, `flags = MAP_PRIVATE | MAP_ANONYMOUS`, `fd = -1`, and `offset = 0`.

### 10.4 Shellcode injection

1. Attach all threads and save the main thread's registers.
2. Allocate a scratch mapping of 128 KiB with remote `mmap`. The first 64 KiB holds code and data; the second 64 KiB is a temporary stack.
3. Write the shellcode at the mapping base. Write `int3` at the next 16-byte boundary after the shellcode.
4. Align the stack top down to 16 bytes, subtract 8, and write the trap address there. Set `rsp` to that slot so a `ret` in the shellcode lands on `int3`.
5. Set `rip` to the shellcode address and resume with `PTRACE_CONT`.
6. Wait for a `SIGTRAP` stop, polling with `WNOHANG` until the timeout. A different signal or process exit is an error.
7. Read `rax` as the shellcode result, restore the saved registers, unmap the scratch mapping with remote `munmap`, and detach all threads.

If the timeout expires, retread sends `SIGSTOP` to the target, waits for the stop, attempts to restore registers, unmaps the scratch mapping, and detaches. If the target cannot be stopped, retread detaches without leaving a ptrace stop and reports the timeout.

### 10.5 Shared object injection

1. Resolve `dlopen` in the target's loaded libc by reading `/proc/<pid>/maps`, parsing the libc ELF file, and looking up `dlopen` in `.dynsym` or `.symtab`. The runtime address is the module load bias plus the symbol value.
2. Attach all threads and save registers.
3. Allocate a 128 KiB scratch mapping. Write the NUL-terminated shared object path at offset 0 and `int3` at offset 0x800. Use the second 64 KiB as a temporary stack.
4. Set `rdi` to the path address, `rsi` to `RTLD_NOW | RTLD_GLOBAL` (`0x102`), `rip` to `dlopen`, and `rsp` to the aligned temporary stack slot containing the trap address.
5. Resume with `PTRACE_CONT` and wait for `SIGTRAP` within the timeout.
6. Read `rax` as the handle. A zero handle is an error.
7. Restore registers, unmap the scratch mapping, and detach.

### 10.6 Failure modes

- Target not found or exited: exit code 4.
- Permission denied by ptrace or Yama: exit code 3 with the `ptrace_scope` value.
- No executable syscall gadget: exit code 8.
- Remote `mmap` returns a negative errno: exit code 1 with the errno name.
- `dlopen` symbol not found: exit code 4.
- `dlopen` returns zero: exit code 1.
- Timeout waiting for the trap: exit code 7 after cleanup.
- Target receives a fatal signal during execution: exit code 1; retread detaches and reports the signal.
- Partial setup failure: any allocated mapping is unmapped, registers are restored if they were changed, and all threads are detached.

## 11. Hooking design

### 11.1 Inline hook encoding

The inline hook overwrites the first 14 bytes of the target with an absolute indirect jump:

```
FF 25 00 00 00 00   jmp qword ptr [rip + 0]
<8-byte address>    absolute destination
```

This encoding does not clobber a general-purpose register. The destination is the trampoline. The trampoline contains the relocated original instructions followed by the same 14-byte absolute jump back to `target + overwritten_length`.

The overwritten length is the smallest number of whole instructions that covers at least 14 bytes. If the target function is shorter than 14 bytes before control leaves it, or if decoding fails, the hook is refused.

### 11.2 Instruction relocation

The length disassembler decodes legacy prefixes, REX prefixes, one-byte opcodes, two-byte `0F` opcodes, and three-byte `0F 38` and `0F 3A` opcodes. It handles ModRM, SIB, displacement, and immediate fields. It rejects the address-size override prefix `0x67` and the `moffs` instructions because their addressing is not relocated.

Relocatable instructions:

- RIP-relative memory operands (`mod = 00`, `rm = 101`): the 32-bit displacement is adjusted by `new_instruction_address - old_instruction_address`. If the new displacement does not fit in signed 32 bits, the hook is refused.
- Relative `call rel32` (`E8`), `jmp rel32` (`E9`), and `jcc rel32` (`0F 80` to `0F 8F`): the target is computed from the old next instruction and re-encoded relative to the new next instruction. If it does not fit in signed 32 bits, the hook is refused.
- Relative `jmp rel8` (`EB`) and `jcc rel8` (`70` to `7F`): the target is recomputed. If it does not fit in signed 8 bits, the hook is refused.
- All other decoded instructions without relative addressing are copied unchanged.

Unsupported and refused instructions include `loop`, `loope`, `loopne`, `jrcxz` (`E0` to `E3`), `xbegin`, `moffs` (`A0` to `A3`), any instruction with the `0x67` address-size prefix, and any opcode not present in the decoder tables. Refusal is an error with exit code 8; the target is not modified.

### 11.3 Trampoline allocation

The trampoline is allocated in the target with remote `mmap` as a 4 KiB RWX page. The relocated instructions and the jump back are written with `process_vm_writev`. The trampoline address is stored in the hook record. On removal, the trampoline is unmapped with remote `munmap`.

### 11.4 Thread suspension

Every inline hook operation (add, enable, disable, remove) attaches all target threads, waits for them to stop, performs the memory reads and writes, verifies the result, and detaches all threads. If any step fails, the original bytes are restored before detaching. GOT hooks use the same suspension sequence.

### 11.5 GOT/PLT hooks

For a GOT hook, retread:

1. Finds the module containing the GOT entry. The default module is the main executable; `--library` selects another loaded module by path substring.
2. Reads the module's ELF file and locates `.rela.plt` and `.rela.dyn`, `.dynsym`, and `.dynstr`.
3. Finds the relocation whose symbol name matches `--symbol`. The relocation's `r_offset` plus the module load bias is the GOT slot address.
4. Reads the current 8-byte pointer from the GOT slot and stores it as the original pointer.
5. Writes the handler address to the GOT slot and verifies it.
6. On disable or remove, writes the original pointer back and verifies it.

GOT hooks do not need a trampoline. If the handler is supplied as shellcode, retread allocates an RWX region in the target, writes the shellcode, and records the region for cleanup.

### 11.6 Lifecycle and failure modes

- `hook add` is atomic: on any failure, the target bytes or GOT slot are restored, owned allocations are unmapped, and no state record is written.
- `hook enable` requires the hook to be disabled and verifies that the target still contains the original bytes or pointer before patching.
- `hook disable` requires the hook to be enabled and verifies that the target still contains the hook bytes or handler pointer before restoring.
- `hook remove` disables the hook, frees owned allocations, and deletes the record.
- A target that has exited makes the state record stale; commands report exit code 4 and do not modify other processes.
- If the target's bytes do not match the expected original or patched bytes, retread fails with exit code 5 and does not overwrite unknown changes.
- Unsupported instructions fail with exit code 8 before any write.
- A failed trampoline allocation or write fails with exit code 1 and leaves the target unchanged.

## 12. Patching design

### 12.1 File patching

File patches operate on a full in-memory copy of the file. The file is read with a size limit of 512 MiB. Pattern scanning searches for the first match of the byte pattern, where `??` matches any byte. `--offset` selects an absolute offset. The replacement must stay within the file.

Before writing, retread copies the original file to the backup path. The backup path defaults to `<file>.retread.bak`. If the backup path already exists, retread refuses unless the user removes it or supplies a different path. The patched file is written to a temporary file in the same directory, flushed, and renamed over the target. The original file mode is preserved. On any write or rename failure, the temporary file is removed and the original file is left untouched.

`patch restore` copies the backup over the target using the same atomic write path.

### 12.2 Patch-set format

Patch sets are UTF-8 text files with `#` comments and `key = value` entries. A `version = 1` line is required. Sections are named `[patch.NAME]` for file patches or `[mem.NAME]` for memory patches. Names match `[A-Za-z0-9_.-]+`.

File patch keys:

- `pattern`: hex bytes with `??` wildcards.
- `offset`: absolute file offset, decimal or `0x` hexadecimal.
- `replace`: replacement hex bytes.
- `nop`: number of `0x90` bytes to write.

Exactly one of `pattern` or `offset` is required. Exactly one of `replace` or `nop` is required. For a pattern patch, the replacement length must equal the pattern length.

Memory patch keys:

- `address`: absolute target address, decimal or `0x` hexadecimal.
- `bytes`: replacement hex bytes.

Example:

```
version = 1
target = ./target

[patch.skip_check]
pattern = 48 8B 05 ?? ?? ?? ?? 85 C0
replace = 90 90 90 90 90 90 90 90 90

[patch.entry]
offset = 0x1234
nop = 5

[mem.disable_flag]
address = 0x7f1234567890
bytes = 00 00 00 00
```

Unknown keys, duplicate sections, missing required keys, invalid hex, and out-of-range offsets are errors. A patch set is validated completely before any change is applied.

### 12.3 Memory patching

`patch mem` reads the original bytes, records them in the state directory, writes the replacement bytes, and optionally verifies the read-back. If the write or verification fails, the original bytes are restored and the state record is removed. `patch mem-restore` reads the record, restores the original bytes, verifies them, and removes the record. `patch mem-set` applies, restores, or verifies all entries in a memory patch set. Applying a set records every original byte range before the first write; a failure restores all ranges already written.

## 13. Scanning design

### 13.1 Region selection

Regions are read from `/proc/<pid>/maps`. A region is readable if it has the `r` permission. The default filter selects readable, writable, private regions. `--all-regions` selects all readable regions. `--writable`, `--executable`, `--private`, and `--mapped` add filters. `--filter TEXT` requires the region path to contain `TEXT`. Regions larger than 64 MiB are skipped with a verbose warning unless `--max-region-size` raises the limit. Regions with zero length are skipped.

### 13.2 Scan algorithm

For each selected region, retread reads memory in 1 MiB chunks with `process_vm_readv`, falling back to `/proc/<pid>/mem` if the syscall fails with `ENOSYS`, `EPERM`, or `EFAULT`. A short read is retried for the remaining bytes; a persistent failure skips the region with a verbose warning. Values are read at offsets aligned to the value size or to `--align`.

First scan:

- For `exact`, `not_equal`, `greater`, `less`, and `between`, compare each value with the scan value(s) and append matches to the result list.
- For `unknown`, store the raw bytes of each selected region in the snapshot and count aligned candidate positions. No result list is produced until a diff scan.

Diff scan:

- If the snapshot has a candidate list, read the current value at each candidate address and compare it with the stored previous value using the diff mode. Keep matches and update `previous`.
- If the snapshot has raw region bytes, iterate every aligned position in the stored regions, read the current value, compare it with the stored bytes, and append matches. The new snapshot stores the matching candidates for subsequent scans.

`changed` means current bytes differ from previous bytes. `unchanged` means they are equal. `increased` and `decreased` compare numeric values. `unknown` as a diff mode is treated as `changed`.

### 13.3 Performance

Memory is read in 1 MiB chunks. The scanner does not allocate per candidate. Results are stored in a flat `ArrayList` with a cap. Snapshot files use buffered writes and reads. On the test machine, scanning a few megabytes takes milliseconds; scanning hundreds of megabytes is bounded by the result cap and snapshot budget. The scanner is single-threaded in v1 to keep target reads deterministic.

### 13.4 Freeze

A freeze entry contains an address, a value, and a type. The CLI freeze loop writes every interval until the duration expires or a signal arrives. The TUI runs a background writer thread with a mutex-protected entry list. The thread writes each entry with `process_vm_writev` and records the last error. Freezing stops before the process detaches.

### 13.5 Pointer scan

The pointer scan searches readable, writable, private regions for 8-byte aligned values that point to a target address within `--max-offset`. It builds chains up to `--depth` levels. Level 0 is the target address. For each level, every candidate pointer value is checked against the current frontier; a match creates a new chain with the pointer slot address prepended and the offset appended. The frontier is capped at `--max-candidates`; the result list is capped at `--max-results`. Chains are deduplicated by their address sequence. The scan is bounded and fails with a clear error if the caps are exceeded before any result is found.

## 14. Error model

All fallible functions return `err.Error!T` and take a `*err.Diag` that records an error kind and a human-readable message. The error kinds map directly to exit codes in section 7.2.

Rules:

- Validate at boundaries: CLI arguments, batch tokens, patch files, state files, ELF headers, `/proc` maps, and target memory lengths.
- No silent catch-all. Every error is either handled explicitly or propagated with context. `catch unreachable` is not used for external input.
- Fail closed. A malformed pattern, unknown opcode, truncated ELF, bad relocation, or mismatched expected bytes produces an error and no write.
- Partial operations roll back. File patches use a temporary file and rename. Memory patches and hooks restore original bytes on failure. Injection unmaps scratch memory and restores registers on failure.
- Permission errors include the operation, pid, and Yama `ptrace_scope` when relevant.
- Errors in JSON mode are emitted as a single JSON object on stderr. Human errors are prefixed with `retread: error:`.
- `--quiet` suppresses informational output but never suppresses errors.

## 15. Safety and cleanup

- Signal handling: SIGINT and SIGTERM set an atomic flag and are handled at safe points. The TUI restores terminal attributes and leaves the alternate screen. The CLI freeze loop stops writing and detaches. Batch execution stops at the next command boundary and restores session-owned changes.
- Thread suspension: every suspend operation is paired with a resume in a `defer` or an explicit cleanup path. If attaching a thread fails, already attached threads are detached. A target is never left in a ptrace stop.
- Hooks and patches: TUI and batch sessions track hooks and memory patches they create. On normal exit, error, or signal, they disable and remove owned hooks, restore owned memory patches, stop freezes, and detach. One-shot CLI mutations are committed and persist; partial mutations are rolled back.
- File patching: backups are written before modification. The target file is replaced atomically. A failed write leaves the original file intact.
- Injection: scratch mappings are unmapped on success and failure. Registers are restored after every remote call. If the target exits or crashes, retread reports the failure and detaches remaining threads.
- State files: state is written atomically with a temporary file and rename. Malformed state files are rejected with exit code 6. State records for exited processes are reported as stale and can be removed with `hook remove` or `patch mem-restore` when the target is gone.
- No kernel settings are modified. No setuid helper is installed. No network access is performed.

## 16. Testing strategy

### 16.1 Unit tests

Unit tests cover:

- value parsing, formatting, and comparison for every type and mode;
- hex and pattern parsing, including wildcards and malformed input;
- `/proc/<pid>/maps` parsing;
- batch lexer, variable expansion, quoting, include depth, and error handling;
- patch-set parsing and validation;
- snapshot serialization and deserialization;
- x86_64 length disassembler and relocation for representative instructions, including RIP-relative loads, relative calls and jumps, conditional branches, and refused instructions;
- ELF symbol and relocation parsing against a small fixture;
- JSON output escaping.

### 16.2 Integration tests

The integration test driver builds and spawns `tests/target.zig`, a small Zig binary with known memory patterns:

- typed globals for every numeric type;
- a byte array and a string;
- a pointer chain for pointer scanning;
- exported functions for inline hooking;
- a function that calls an imported libc function for GOT hooking;
- a command loop on stdin that prints addresses at startup and can read or write globals, call functions, and report results.

The driver parses the target's startup addresses and exercises:

- `ps` and `attach`;
- `regions` and region filters;
- `scan` exact, not_equal, greater, less, between, changed, unchanged, increased, decreased, and unknown initial;
- snapshot save and diff across two scans;
- `write` and read-back;
- `freeze` with a short duration;
- pointer scan;
- file patch, backup, restore, and patch-set apply;
- memory patch, verify, and restore;
- inline hook add, call through the target, disable, enable, remove, and original bytes restored;
- GOT hook add, call through the target, disable, remove, and original pointer restored;
- shellcode injection that writes a known global;
- shared object injection that writes a marker file from a constructor;
- batch script execution with variables, include, echo, sleep, and error handling;
- TUI smoke test through a pseudo-terminal if `script` or a PTY helper is available, otherwise a raw-mode parser test.

The driver checks `/proc/sys/kernel/yama/ptrace_scope`. If attach fails with a permission error, the test prints the scope value and a clear message. Tests must pass on the development machine.

### 16.3 CI

`.github/workflows/ci.yml` runs on `ubuntu-latest` with Zig 0.17.1:

1. Checkout.
2. Install Zig 0.17.1 with `mlugg/setup-zig`.
3. `zig build`.
4. `zig build test`.
5. `zig build integration`.

The integration step builds `retread`, the target fixture, and the payload library, then runs `tests/integration.zig` with their artifact paths as arguments. The driver forks the target, drives it over pipes, and asserts on JSON output and exit codes.

The workflow sets `kernel.yama.ptrace_scope=0` with sudo if permitted, and otherwise relies on parent-child tracing. It uploads no artifacts and uses no secrets.

## 17. Milestones

1. Design: this document, repository layout, build files, license, README skeleton, CI skeleton.
2. Core OS layer: process listing, maps parsing, attach/detach, memory read/write, thread suspension, error model, unit tests.
3. Values and scanning: value types, scan modes, snapshots, region filters, freeze, pointer scan, CLI `ps`, `attach`, `regions`, `scan`, `write`, `freeze`.
4. Patching: file patching, backups, restore, patch-set format, memory patching, CLI `patch`.
5. Hooking: x86_64 decoder and relocation, inline hooks, GOT hooks, hook state, CLI `hook`.
6. Injection: remote syscall, shellcode injection, dlopen injection, CLI `inject`.
7. Batch: lexer, parser, executor, CLI `batch`.
8. TUI: raw terminal, panels, keybindings, poll driven freeze writes, CLI `tui`.
9. Agent interface: `read` command, stable JSON schema in `schema.zig`, `schema` command, MCP stdio server in `mcp.zig`, `docs/agent-usage.md`.
10. Integration tests, README, design reconciliation, CI, release commit.

Each milestone keeps `zig build` and `zig build test` green and is committed with an English imperative message.

## 18. Repository layout

```
.
├── .github/workflows/ci.yml
├── .gitignore
├── LICENSE
├── README.md
├── build.zig
├── build.zig.zon
├── docs/design.md
├── src/
│   ├── main.zig
│   ├── err.zig
│   ├── util.zig
│   ├── os.zig
│   ├── os/linux.zig
│   ├── value.zig
│   ├── scan.zig
│   ├── elf.zig
│   ├── patch.zig
│   ├── x86.zig
│   ├── hook.zig
│   ├── inject.zig
│   ├── state.zig
│   ├── schema.zig
│   ├── signals.zig
│   ├── cli.zig
│   ├── batch.zig
│   ├── tui.zig
│   └── mcp.zig
├── docs/agent-usage.md
└── tests/
    ├── target.zig
    ├── payload.zig
    └── integration.zig
```

## 19. GitHub presentation

- All repository content is in English: README, design document, comments, commit messages, CLI help, and TUI strings.
- Prose is direct and technical. No em dashes, no en dashes used as punctuation, no emojis, no marketing language.
- README covers overview, features, build requirements, build commands, quick start, CLI reference summary, batch examples, TUI keybindings, permissions and limitations, testing, and license.
- `docs/design.md` is this document.
- Commit messages are imperative and scoped, for example `Add Linux process and memory layer` or `Implement inline hook relocation`.
- The default branch is `main`. Milestones are pushed to `main`. No remote other than the project repository is configured.
- CI runs build and tests on every push and pull request.
- The license is the existing MIT license in `LICENSE`.

## 20. Agent interface

An agent drives retread without a terminal, without prompts, and without parsing human output. The interface has four parts: a machine readable schema, a stable JSON output contract with deterministic exit codes, a non-interactive execution model, and an MCP stdio server.

### 20.1 Schema

`src/schema.zig` holds one table of commands, options, value types, scan modes, and exit codes. It emits that table through `retread schema` and through `retread help --json`. The MCP tool list in `src/mcp.zig` mirrors the same commands, with JSON Schema input shapes derived from the same option names. The table is the contract: if a command exists, it appears in the schema with its options.

The schema document contains:

- `name`, `version`.
- `exit_codes`: a map from numeric code to `name` and `description`.
- `value_types` and `scan_modes`: the accepted names for `--type` and `--mode`.
- `global_flags`: `--pid`, `--json`, `--verbose`, `--quiet`, `--no-color`, `--state-dir`.
- `commands`: per command, a summary and its options with the placeholder name for options that take a value.

### 20.2 Output contract

Every command accepts `--json`. On success the process prints exactly one JSON document on stdout and exits 0. On failure it prints exactly one JSON error object on stderr:

```json
{"error":{"code":"PERMISSION","exit_code":3,"message":"cannot attach to pid 4242"}}
```

`code` is the enum name from section 7.2 and `exit_code` is its numeric value. stdout may hold partial results when a multi-step command fails partway, so an agent decides success by exit code, never by output content.

Addresses are lowercase hexadecimal strings with a `0x` prefix. Counts, lengths, and strides are JSON numbers. Values are JSON numbers for integer and float types, JSON strings for `string`, and lowercase hex without spaces for `bytes`.

### 20.3 Non-interactive rules

- No command prompts. Options that a human would be asked for are required flags, and a missing flag is a usage error.
- Nothing reads stdin except `mcp` (requests), `batch` (included files), and shellcode read from `--shellcode-file`.
- `tui` refuses to start when stdin or stdout is not a terminal and exits 2.
- Freeze runs for `--duration-ms` and returns; there is no background daemon.
- Hook and patch records persist in the state directory, so a later invocation can list, disable, or remove them by id.

### 20.4 MCP server

`retread mcp` speaks JSON-RPC 2.0 over newline delimited stdio. The server:

1. Reads one request object per line, up to 8 MiB per line.
2. Handles `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`, `resources/list`, `prompts/list`, `shutdown`, and `logging/setLevel`.
3. Maps each tool call onto the CLI by building argv from the tool arguments and executing the same command path the CLI uses.
4. Captures the CLI JSON output through a temporary file in the state directory and returns it as `content[0].text`, with `isError` reflecting the CLI result.
5. Writes nothing but JSON-RPC responses to stdout.
6. Remembers the pid from a successful `attach` call, and accepts `RETREAD_PID` at startup, so later calls may omit `pid`.

Request and protocol errors use JSON-RPC codes: `-32700` parse error, `-32600` invalid request, `-32601` method not found, `-32602` invalid params or unknown tool, `-32603` internal failure. Tool failures use `isError: true` and carry the CLI error object in `text`.

### 20.5 Agent workflow

1. `retread schema` once, to learn commands, options, and exit codes.
2. Discover the target with `ps --filter`, then `attach`.
3. `regions` to choose a search space, `scan` to find values, `read` to confirm.
4. `write`, `freeze`, `patch`, `hook`, `inject` to act, each verified by reading back.
5. For multi-step work where discovered addresses feed later steps, either thread them through the agent or write a `batch` script.

`docs/agent-usage.md` is the operator facing version of this section, with worked examples, MCP transcripts, failure handling, and concurrency notes.
