const std = @import("std");
const err = @import("err.zig");
const util = @import("util.zig");
const os = @import("os.zig");
const value_mod = @import("value.zig");
const scan_mod = @import("scan.zig");
const patch_mod = @import("patch.zig");
const hook_mod = @import("hook.zig");
const inject_mod = @import("inject.zig");
const state_mod = @import("state.zig");
const elf_mod = @import("elf.zig");
const schema_mod = @import("schema.zig");
const signals = @import("signals.zig");
const batch_mod = @import("batch.zig");
const tui_mod = @import("tui.zig");
const mcp_mod = @import("mcp.zig");

pub const Allocator = std.mem.Allocator;
pub const Error = err.Error;
pub const Diag = err.Diag;
pub const Value = value_mod.Value;
pub const ValueType = value_mod.ValueType;
pub const ScanMode = value_mod.ScanMode;

pub const VERSION = "0.1.0";

pub const Context = struct {
    gpa: Allocator,
    out: *util.Out,
    state_dir: []const u8,
    default_pid: ?i32 = null,
    exit_override: ?u8 = null,
    batch_depth: u8 = 0,
};

const Parser = struct {
    args: []const []const u8,
    i: usize = 0,

    fn peek(self: *Parser) ?[]const u8 {
        if (self.i >= self.args.len) return null;
        return self.args[self.i];
    }

    fn next(self: *Parser) ?[]const u8 {
        if (self.i >= self.args.len) return null;
        const a = self.args[self.i];
        self.i += 1;
        return a;
    }

    fn takeValue(self: *Parser, flag: []const u8, diag: *Diag) Error!?[]const u8 {
        const a = self.peek() orelse return null;
        if (std.mem.eql(u8, a, flag)) {
            self.i += 1;
            const v = self.next() orelse return diag.fail(.usage, "{s} requires a value", .{flag});
            return v;
        }
        if (a.len > flag.len and std.mem.startsWith(u8, a, flag) and a[flag.len] == '=') {
            self.i += 1;
            return a[flag.len + 1 ..];
        }
        return null;
    }

    fn takeFlag(self: *Parser, flag: []const u8) bool {
        const a = self.peek() orelse return false;
        if (std.mem.eql(u8, a, flag)) {
            self.i += 1;
            return true;
        }
        return false;
    }
};

fn parsePid(s: []const u8, diag: *Diag) Error!i32 {
    const v = std.fmt.parseInt(i32, s, 10) catch return diag.fail(.usage, "invalid pid: {s}", .{s});
    if (v <= 0) return diag.fail(.usage, "pid must be positive: {s}", .{s});
    return v;
}

fn parseUsize(s: []const u8, diag: *Diag, what: []const u8) Error!usize {
    return std.fmt.parseInt(usize, s, 0) catch return diag.fail(.usage, "invalid {s}: {s}", .{ what, s });
}

fn parseU64(s: []const u8, diag: *Diag, what: []const u8) Error!u64 {
    return util.parseU64(s) catch return diag.fail(.usage, "invalid {s}: {s}", .{ what, s });
}

fn parseAddr(s: []const u8, diag: *Diag) Error!u64 {
    return util.parseAddr(s) catch return diag.fail(.usage, "invalid address: {s}", .{s});
}

fn parseType(s: []const u8, diag: *Diag) Error!ValueType {
    return ValueType.parse(s) catch return diag.fail(.usage, "invalid value type: {s}", .{s});
}

fn parseMode(s: []const u8, diag: *Diag) Error!ScanMode {
    return ScanMode.parse(s) catch return diag.fail(.usage, "invalid scan mode: {s}", .{s});
}

fn parseValue(kind: ValueType, text: []const u8, diag: *Diag) Error!Value {
    return value_mod.parseValue(kind, text, diag);
}

fn parseHex(gpa: Allocator, text: []const u8, diag: *Diag) Error![]u8 {
    return util.parseHexBytes(gpa, text) catch return diag.fail(.usage, "invalid hex bytes: {s}", .{text});
}

fn requirePid(pid: ?i32, diag: *Diag) Error!i32 {
    return pid orelse diag.fail(.usage, "missing --pid (or attach in a batch script)", .{});
}

fn jraw(gpa: Allocator, list: *std.ArrayList(u8), s: []const u8) Error!void {
    list.appendSlice(gpa, s) catch return error.OutOfMemory;
}
fn jstr(gpa: Allocator, list: *std.ArrayList(u8), s: []const u8) Error!void {
    try util.appendJsonString(gpa, list, s);
}
fn jaddr(gpa: Allocator, list: *std.ArrayList(u8), addr: u64) Error!void {
    var buf: [32]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, "0x{x}", .{addr}) catch unreachable;
    try jstr(gpa, list, s);
}
fn jnum(gpa: Allocator, list: *std.ArrayList(u8), n: anytype) Error!void {
    const s = std.fmt.allocPrint(gpa, "{d}", .{n}) catch return error.OutOfMemory;
    defer gpa.free(s);
    try jraw(gpa, list, s);
}
fn jbool(gpa: Allocator, list: *std.ArrayList(u8), b: bool) Error!void {
    try jraw(gpa, list, if (b) "true" else "false");
}
fn jvalue(gpa: Allocator, list: *std.ArrayList(u8), v: *const Value) Error!void {
    try value_mod.appendJsonValue(gpa, list, v);
}
fn jhex(gpa: Allocator, list: *std.ArrayList(u8), bytes: []const u8) Error!void {
    const s = util.formatHexAlloc(gpa, bytes) catch return error.OutOfMemory;
    defer gpa.free(s);
    try jstr(gpa, list, s);
}

const Global = struct {
    pid: ?i32 = null,
    state_dir: ?[]const u8 = null,
    help: bool = false,
    version: bool = false,
    rest: std.ArrayList([]const u8) = .empty,
};

fn parseGlobal(ctx: *Context, args: []const []const u8, diag: *Diag) Error!Global {
    var g: Global = .{};
    errdefer g.rest.deinit(ctx.gpa);
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--")) {
            i += 1;
            while (i < args.len) : (i += 1) g.rest.append(ctx.gpa, args[i]) catch return error.OutOfMemory;
            break;
        }
        if (std.mem.eql(u8, a, "--json")) {
            ctx.out.json = true;
        } else if (std.mem.eql(u8, a, "--verbose")) {
            ctx.out.verbose = true;
        } else if (std.mem.eql(u8, a, "--quiet")) {
            ctx.out.quiet = true;
        } else if (std.mem.eql(u8, a, "--no-color")) {
            ctx.out.no_color = true;
        } else if (std.mem.eql(u8, a, "--help") or std.mem.eql(u8, a, "-h")) {
            g.help = true;
        } else if (std.mem.eql(u8, a, "--version")) {
            g.version = true;
        } else if (std.mem.eql(u8, a, "--pid") or std.mem.eql(u8, a, "-p")) {
            i += 1;
            if (i >= args.len) return diag.fail(.usage, "{s} requires a value", .{a});
            g.pid = try parsePid(args[i], diag);
        } else if (std.mem.startsWith(u8, a, "--pid=")) {
            g.pid = try parsePid(a[6..], diag);
        } else if (std.mem.eql(u8, a, "--state-dir")) {
            i += 1;
            if (i >= args.len) return diag.fail(.usage, "--state-dir requires a value", .{});
            g.state_dir = args[i];
        } else if (std.mem.startsWith(u8, a, "--state-dir=")) {
            g.state_dir = a[12..];
        } else {
            g.rest.append(ctx.gpa, a) catch return error.OutOfMemory;
        }
    }
    return g;
}

pub fn execute(ctx: *Context, args: []const []const u8, diag: *Diag) Error!void {
    var g = try parseGlobal(ctx, args, diag);
    defer g.rest.deinit(ctx.gpa);
    if (g.version) {
        try printVersion(ctx);
        return;
    }
    if (g.rest.items.len == 0) {
        if (g.help) {
            try printHelp(ctx, null);
            return;
        }
        return diag.fail(.usage, "missing command; run 'retread help'", .{});
    }
    const cmd = g.rest.items[0];
    const rest = g.rest.items[1..];
    const state_dir = g.state_dir orelse ctx.state_dir;
    const pid = g.pid orelse ctx.default_pid;

    if (std.mem.eql(u8, cmd, "help")) {
        if (ctx.out.json) {
            try schema_mod.emit(ctx.out, diag);
            return;
        }
        if (rest.len > 0) {
            try printHelp(ctx, rest[0]);
        } else {
            try printHelp(ctx, null);
        }
        return;
    }
    if (std.mem.eql(u8, cmd, "schema")) {
        try schema_mod.emit(ctx.out, diag);
        return;
    }
    if (g.help) {
        try printHelp(ctx, cmd);
        return;
    }
    if (std.mem.eql(u8, cmd, "version")) {
        try printVersion(ctx);
        return;
    }
    if (std.mem.eql(u8, cmd, "ps")) {
        try cmdPs(ctx, rest, diag);
        return;
    }
    if (std.mem.eql(u8, cmd, "attach")) {
        try cmdAttach(ctx, rest, pid, diag);
        return;
    }
    if (std.mem.eql(u8, cmd, "regions")) {
        try cmdRegions(ctx, rest, pid, diag);
        return;
    }
    if (std.mem.eql(u8, cmd, "scan")) {
        try cmdScan(ctx, rest, pid, diag);
        return;
    }
    if (std.mem.eql(u8, cmd, "read")) {
        try cmdRead(ctx, rest, pid, diag);
        return;
    }
    if (std.mem.eql(u8, cmd, "write")) {
        try cmdWrite(ctx, rest, pid, diag);
        return;
    }
    if (std.mem.eql(u8, cmd, "freeze")) {
        try cmdFreeze(ctx, rest, pid, diag);
        return;
    }
    if (std.mem.eql(u8, cmd, "patch")) {
        try cmdPatch(ctx, rest, pid, state_dir, diag);
        return;
    }
    if (std.mem.eql(u8, cmd, "hook")) {
        try cmdHook(ctx, rest, pid, state_dir, diag);
        return;
    }
    if (std.mem.eql(u8, cmd, "inject")) {
        try cmdInject(ctx, rest, pid, diag);
        return;
    }
    if (std.mem.eql(u8, cmd, "batch")) {
        if (ctx.batch_depth > 0) return diag.fail(.usage, "batch cannot be nested", .{});
        if (rest.len != 1) return diag.fail(.usage, "usage: retread batch FILE", .{});
        try batch_mod.runFile(ctx, rest[0], diag);
        return;
    }
    if (std.mem.eql(u8, cmd, "tui")) {
        try cmdTui(ctx, rest, pid, diag);
        return;
    }
    if (std.mem.eql(u8, cmd, "mcp")) {
        try mcp_mod.run(ctx, diag);
        return;
    }
    return diag.fail(.usage, "unknown command: {s}", .{cmd});
}

fn printVersion(ctx: *Context) Error!void {
    if (ctx.out.json) {
        try ctx.out.print("{{\"name\":\"retread\",\"version\":\"{s}\"}}\n", .{VERSION});
    } else {
        try ctx.out.print("retread {s}\n", .{VERSION});
    }
}

fn printHelp(ctx: *Context, command: ?[]const u8) Error!void {
    if (command) |c| {
        if (std.mem.eql(u8, c, "ps")) {
            try ctx.out.write("usage: retread ps [--filter TEXT] [--all] [--json]\n\nList processes from /proc.\n");
        } else if (std.mem.eql(u8, c, "attach")) {
            try ctx.out.write("usage: retread attach --pid PID [--json]\n\nVerify attach permission and print process information.\n");
        } else if (std.mem.eql(u8, c, "regions")) {
            try ctx.out.write("usage: retread regions --pid PID [--writable] [--executable] [--private] [--mapped] [--filter TEXT] [--json]\n\nList memory regions.\n");
        } else if (std.mem.eql(u8, c, "scan")) {
            try ctx.out.write("usage: retread scan --pid PID --type TYPE --mode MODE [--value VALUE] [--value2 VALUE] [--snapshot FILE] [filters] [--json]\n       retread scan --pid PID --pointer-to ADDR [--depth N] [--max-offset N] [--json]\n\nScan memory for values or pointer chains.\n");
        } else if (std.mem.eql(u8, c, "read")) {
            try ctx.out.write("usage: retread read --pid PID --addr ADDR [--type TYPE] [--len N] [--count N] [--json]\n\nRead memory at an address.\n");
        } else if (std.mem.eql(u8, c, "write")) {
            try ctx.out.write("usage: retread write --pid PID --addr ADDR (--type TYPE --value VALUE | --bytes HEX) [--verify] [--json]\n\nWrite a typed value or raw bytes to memory.\n");
        } else if (std.mem.eql(u8, c, "freeze")) {
            try ctx.out.write("usage: retread freeze --pid PID --addr ADDR [--addr ADDR ...] --type TYPE --value VALUE [--interval-ms N] [--duration-ms N] [--restore] [--json]\n\nPeriodically write a value to one or more addresses.\n");
        } else if (std.mem.eql(u8, c, "patch")) {
            try ctx.out.write("usage: retread patch file --file PATH (--pattern PATTERN | --offset N) (--replace HEX | --nop COUNT) [--backup PATH] [--dry-run]\n       retread patch restore --file PATH --backup PATH\n       retread patch apply --file PATH --defs FILE [--backup PATH] [--dry-run]\n       retread patch mem --pid PID --addr ADDR --bytes HEX [--verify]\n       retread patch mem-restore --pid PID --addr ADDR\n       retread patch mem-set --pid PID --defs FILE --action apply|restore|verify\n");
        } else if (std.mem.eql(u8, c, "hook")) {
            try ctx.out.write("usage: retread hook list --pid PID\n       retread hook add --pid PID --kind inline|got (--addr ADDR | --symbol NAME [--library LIB]) (--handler ADDR | --handler-shellcode HEX)\n       retread hook enable|disable|remove --pid PID --id ID\n");
        } else if (std.mem.eql(u8, c, "inject")) {
            try ctx.out.write("usage: retread inject --pid PID (--shellcode HEX | --shellcode-file PATH | --so PATH) [--timeout-ms N] [--json]\n");
        } else if (std.mem.eql(u8, c, "batch")) {
            try ctx.out.write("usage: retread batch FILE [--json] [--verbose] [--quiet] [--no-color] [--state-dir DIR]\n\nRun a batch script.\n");
        } else if (std.mem.eql(u8, c, "tui")) {
            try ctx.out.write("usage: retread tui [--pid PID]\n\nStart the interactive terminal interface.\n");
        } else if (std.mem.eql(u8, c, "mcp")) {
            try ctx.out.write("usage: retread mcp\n\nRun the MCP JSON-RPC 2.0 server over stdio.\n");
        } else if (std.mem.eql(u8, c, "schema")) {
            try ctx.out.write("usage: retread schema\n\nEmit the machine-readable command and option schema.\n");
        } else if (std.mem.eql(u8, c, "version")) {
            try ctx.out.write("usage: retread version\n\nPrint the version.\n");
        } else {
            return ctx.out.print("unknown command: {s}\n", .{c});
        }
        return;
    }
    try ctx.out.write(
        \\retread 0.1.0
        \\
        \\Usage: retread [global flags] COMMAND [options]
        \\
        \\Global flags:
        \\  --pid PID          Target process id
        \\  --json             Emit JSON output
        \\  --verbose          Emit diagnostic output on stderr
        \\  --quiet            Suppress non-essential output
        \\  --no-color         Disable ANSI color
        \\  --state-dir DIR    Override the state directory
        \\  --help, -h         Show help
        \\  --version          Print the version
        \\
        \\Commands:
        \\  ps        List processes
        \\  attach    Verify attach permission and print process information
        \\  regions   List memory regions
        \\  read      Read values or raw bytes at an address
        \\  scan      Scan memory for values or pointer chains
        \\  write     Write a typed value or raw bytes to memory
        \\  freeze    Periodically write a value to addresses
        \\  patch     Patch files or memory
        \\  hook      Manage inline and GOT hooks
        \\  inject    Inject shellcode or a shared object
        \\  batch     Run a batch script
        \\  tui       Start the interactive terminal interface
        \\  schema    Emit the machine-readable schema
        \\  mcp       Run the MCP stdio server
        \\  version   Print the version
        \\  help      Show help
        \\
        \\Run 'retread help COMMAND' for command details.
        \\
    );
}

fn cmdPs(ctx: *Context, rest: []const []const u8, diag: *Diag) Error!void {
    var p: Parser = .{ .args = rest };
    var filter: ?[]const u8 = null;
    while (p.peek()) |arg| {
        if (try p.takeValue("--filter", diag)) |v| {
            filter = v;
        } else if (p.takeFlag("--all")) {
        } else {
            _ = p.next();
            return diag.fail(.usage, "ps: unknown argument {s}", .{arg});
        }
    }
    const procs = try os.listProcesses(ctx.gpa, diag);
    defer os.freeProcessInfos(ctx.gpa, procs);
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(ctx.gpa);
    if (ctx.out.json) try jraw(ctx.gpa, &list, "[");
    var first = true;
    var count: usize = 0;
    for (procs) |pr| {
        if (filter) |f| {
            if (std.mem.indexOf(u8, pr.comm, f) == null and std.mem.indexOf(u8, pr.cmdline, f) == null) continue;
        }
        count += 1;
        if (ctx.out.json) {
            if (!first) try jraw(ctx.gpa, &list, ",");
            first = false;
            try jraw(ctx.gpa, &list, "{\"pid\":");
            try jnum(ctx.gpa, &list, pr.pid);
            try jraw(ctx.gpa, &list, ",\"ppid\":");
            try jnum(ctx.gpa, &list, pr.ppid);
            try jraw(ctx.gpa, &list, ",\"uid\":");
            try jnum(ctx.gpa, &list, pr.uid);
            try jraw(ctx.gpa, &list, ",\"gid\":");
            try jnum(ctx.gpa, &list, pr.gid);
            try jraw(ctx.gpa, &list, ",\"comm\":");
            try jstr(ctx.gpa, &list, pr.comm);
            try jraw(ctx.gpa, &list, ",\"cmdline\":");
            try jstr(ctx.gpa, &list, pr.cmdline);
            try jraw(ctx.gpa, &list, "}");
        } else if (!ctx.out.quiet) {
            try ctx.out.print("{d:>7} {d:>7} {d:>6} {s}\n", .{ pr.pid, pr.ppid, pr.uid, pr.cmdline });
        }
    }
    if (ctx.out.json) {
        try jraw(ctx.gpa, &list, "]\n");
        try ctx.out.write(list.items);
    } else if (!ctx.out.quiet) {
        try ctx.out.print("{d} processes\n", .{count});
    }
}

fn cmdAttach(ctx: *Context, rest: []const []const u8, pid_opt: ?i32, diag: *Diag) Error!void {
    var p: Parser = .{ .args = rest };
    while (p.peek()) |arg| {
        _ = p.next();
        return diag.fail(.usage, "attach: unknown argument {s}", .{arg});
    }
    const pid = try requirePid(pid_opt, diag);
    var proc = os.openProcess(ctx.gpa, pid);
    defer proc.deinit();
    try proc.attachMain(diag);
    defer proc.detachMain();
    var info = try os.readProcessInfo(ctx.gpa, pid, diag);
    defer info.deinit(ctx.gpa);
    if (ctx.out.json) {
        var list: std.ArrayList(u8) = .empty;
        defer list.deinit(ctx.gpa);
        try jraw(ctx.gpa, &list, "{\"attached\":true,\"pid\":");
        try jnum(ctx.gpa, &list, info.pid);
        try jraw(ctx.gpa, &list, ",\"ppid\":");
        try jnum(ctx.gpa, &list, info.ppid);
        try jraw(ctx.gpa, &list, ",\"uid\":");
        try jnum(ctx.gpa, &list, info.uid);
        try jraw(ctx.gpa, &list, ",\"comm\":");
        try jstr(ctx.gpa, &list, info.comm);
        try jraw(ctx.gpa, &list, ",\"cmdline\":");
        try jstr(ctx.gpa, &list, info.cmdline);
        try jraw(ctx.gpa, &list, "}\n");
        try ctx.out.write(list.items);
    } else {
        try ctx.out.print("attached pid {d} ({s})\n", .{ info.pid, info.comm });
    }
}

fn cmdRegions(ctx: *Context, rest: []const []const u8, pid_opt: ?i32, diag: *Diag) Error!void {
    var p: Parser = .{ .args = rest };
    var want_w = false;
    var want_x = false;
    var want_p = false;
    var want_m = false;
    var filter: ?[]const u8 = null;
    while (p.peek()) |arg| {
        if (try p.takeValue("--filter", diag)) |v| {
            filter = v;
        } else if (p.takeFlag("--writable")) {
            want_w = true;
        } else if (p.takeFlag("--executable")) {
            want_x = true;
        } else if (p.takeFlag("--private")) {
            want_p = true;
        } else if (p.takeFlag("--mapped")) {
            want_m = true;
        } else {
            _ = p.next();
            return diag.fail(.usage, "regions: unknown argument {s}", .{arg});
        }
    }
    const pid = try requirePid(pid_opt, diag);
    var proc = os.openProcess(ctx.gpa, pid);
    defer proc.deinit();
    const regs = try proc.regions(diag);
    defer os.freeRegions(ctx.gpa, regs);
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(ctx.gpa);
    if (ctx.out.json) try jraw(ctx.gpa, &list, "[");
    var first = true;
    var count: usize = 0;
    for (regs) |r| {
        if (want_w and !r.write) continue;
        if (want_x and !r.exec) continue;
        if (want_p and !r.private) continue;
        if (want_m and r.path.len == 0) continue;
        if (filter) |f| {
            if (f.len > 0 and std.mem.indexOf(u8, r.path, f) == null) continue;
        }
        count += 1;
        if (ctx.out.json) {
            if (!first) try jraw(ctx.gpa, &list, ",");
            first = false;
            try jraw(ctx.gpa, &list, "{\"start\":");
            try jaddr(ctx.gpa, &list, r.start);
            try jraw(ctx.gpa, &list, ",\"end\":");
            try jaddr(ctx.gpa, &list, r.end);
            try jraw(ctx.gpa, &list, ",\"size\":");
            try jnum(ctx.gpa, &list, r.size());
            try jraw(ctx.gpa, &list, ",\"read\":");
            try jbool(ctx.gpa, &list, r.read);
            try jraw(ctx.gpa, &list, ",\"write\":");
            try jbool(ctx.gpa, &list, r.write);
            try jraw(ctx.gpa, &list, ",\"exec\":");
            try jbool(ctx.gpa, &list, r.exec);
            try jraw(ctx.gpa, &list, ",\"private\":");
            try jbool(ctx.gpa, &list, r.private);
            try jraw(ctx.gpa, &list, ",\"offset\":");
            try jaddr(ctx.gpa, &list, r.offset);
            try jraw(ctx.gpa, &list, ",\"dev\":");
            try jstr(ctx.gpa, &list, r.dev);
            try jraw(ctx.gpa, &list, ",\"inode\":");
            try jnum(ctx.gpa, &list, r.inode);
            try jraw(ctx.gpa, &list, ",\"path\":");
            try jstr(ctx.gpa, &list, r.path);
            try jraw(ctx.gpa, &list, "}");
        } else if (!ctx.out.quiet) {
            const perms = [4]u8{
                if (r.read) 'r' else '-',
                if (r.write) 'w' else '-',
                if (r.exec) 'x' else '-',
                if (r.private) 'p' else 's',
            };
            try ctx.out.print("0x{x:0>16}-0x{x:0>16} {s} 0x{x:0>8} {s}\n", .{ r.start, r.end, perms, r.offset, r.path });
        }
    }
    if (ctx.out.json) {
        try jraw(ctx.gpa, &list, "]\n");
        try ctx.out.write(list.items);
    } else if (!ctx.out.quiet) {
        try ctx.out.print("{d} regions\n", .{count});
    }
}

fn cmdScan(ctx: *Context, rest: []const []const u8, pid_opt: ?i32, diag: *Diag) Error!void {
    var p: Parser = .{ .args = rest };
    var kind_s: ?[]const u8 = null;
    var mode_s: ?[]const u8 = null;
    var value_s: ?[]const u8 = null;
    var value2_s: ?[]const u8 = null;
    var snapshot: ?[]const u8 = null;
    var max_results: usize = 100000;
    var max_snapshot_bytes: usize = 256 * 1024 * 1024;
    var max_region_size: u64 = 64 * 1024 * 1024;
    var filter: scan_mod.RegionFilter = .{};
    var align_req: usize = 0;
    var pointer_to: ?u64 = null;
    var depth: usize = 3;
    var max_offset: u64 = 4096;
    var max_candidates: usize = 256;
    while (p.peek()) |arg| {
        if (try p.takeValue("--type", diag)) |v| {
            kind_s = v;
        } else if (try p.takeValue("--mode", diag)) |v| {
            mode_s = v;
        } else if (try p.takeValue("--value", diag)) |v| {
            value_s = v;
        } else if (try p.takeValue("--value2", diag)) |v| {
            value2_s = v;
        } else if (try p.takeValue("--snapshot", diag)) |v| {
            snapshot = v;
        } else if (try p.takeValue("--max-results", diag)) |v| {
            max_results = try parseUsize(v, diag, "max-results");
        } else if (try p.takeValue("--max-snapshot-bytes", diag)) |v| {
            max_snapshot_bytes = try parseUsize(v, diag, "max-snapshot-bytes");
        } else if (try p.takeValue("--max-region-size", diag)) |v| {
            max_region_size = try parseU64(v, diag, "max-region-size");
        } else if (try p.takeValue("--filter", diag)) |v| {
            filter.path_substr = v;
        } else if (try p.takeValue("--align", diag)) |v| {
            align_req = try parseUsize(v, diag, "align");
        } else if (try p.takeValue("--pointer-to", diag)) |v| {
            pointer_to = try parseAddr(v, diag);
        } else if (try p.takeValue("--depth", diag)) |v| {
            depth = try parseUsize(v, diag, "depth");
        } else if (try p.takeValue("--max-offset", diag)) |v| {
            max_offset = try parseU64(v, diag, "max-offset");
        } else if (try p.takeValue("--max-candidates", diag)) |v| {
            max_candidates = try parseUsize(v, diag, "max-candidates");
        } else if (p.takeFlag("--writable")) {
            filter.writable = true;
        } else if (p.takeFlag("--executable")) {
            filter.executable = true;
        } else if (p.takeFlag("--private")) {
            filter.private = true;
        } else if (p.takeFlag("--mapped")) {
            filter.mapped = true;
        } else if (p.takeFlag("--all-regions")) {
            filter.all_regions = true;
            filter.writable = false;
            filter.private = false;
        } else {
            _ = p.next();
            return diag.fail(.usage, "scan: unknown argument {s}", .{arg});
        }
    }
    const pid = try requirePid(pid_opt, diag);
    var proc = os.openProcess(ctx.gpa, pid);
    defer proc.deinit();

    if (pointer_to) |target| {
        const chains = try scan_mod.pointerScan(&proc, target, .{ .depth = depth, .max_offset = max_offset, .max_candidates = max_candidates, .max_results = max_results, .filter = filter }, diag);
        defer {
            for (chains) |*c| c.deinit(ctx.gpa);
            ctx.gpa.free(chains);
        }
        if (ctx.out.json) {
            var list: std.ArrayList(u8) = .empty;
            defer list.deinit(ctx.gpa);
            try jraw(ctx.gpa, &list, "[");
            for (chains, 0..) |c, i| {
                if (i > 0) try jraw(ctx.gpa, &list, ",");
                try jraw(ctx.gpa, &list, "{\"base\":");
                try jaddr(ctx.gpa, &list, c.base);
                try jraw(ctx.gpa, &list, ",\"offsets\":[");
                for (c.offsets, 0..) |o, j| {
                    if (j > 0) try jraw(ctx.gpa, &list, ",");
                    var buf: [32]u8 = undefined;
                    const s = std.fmt.bufPrint(&buf, "0x{x}", .{@as(u64, @intCast(o))}) catch unreachable;
                    try jstr(ctx.gpa, &list, s);
                }
                try jraw(ctx.gpa, &list, "],\"target\":");
                try jaddr(ctx.gpa, &list, c.target);
                try jraw(ctx.gpa, &list, "}");
            }
            try jraw(ctx.gpa, &list, "]\n");
            try ctx.out.write(list.items);
        } else if (!ctx.out.quiet) {
            for (chains) |c| {
                try ctx.out.print("0x{x}", .{c.base});
                for (c.offsets) |o| try ctx.out.print(" + 0x{x}", .{@as(u64, @intCast(o))});
                try ctx.out.print(" -> 0x{x}\n", .{c.target});
            }
            try ctx.out.print("{d} pointer chains\n", .{chains.len});
        }
        return;
    }

    const kind = try parseType(kind_s orelse return diag.fail(.usage, "scan requires --type", .{}), diag);
    const mode = try parseMode(mode_s orelse return diag.fail(.usage, "scan requires --mode", .{}), diag);
    var params: scan_mod.ScanParams = .{
        .kind = kind,
        .mode = mode,
        .filter = filter,
        .alignment = align_req,
        .max_results = max_results,
        .max_snapshot_bytes = max_snapshot_bytes,
        .max_region_size = max_region_size,
    };
    if (value_s) |vs| params.value = try parseValue(kind, vs, diag);
    if (value2_s) |vs| params.value2 = try parseValue(kind, vs, diag);
    var snap = try scan_mod.scan(&proc, params, snapshot, diag);
    defer snap.deinit();
    if (ctx.out.json) {
        var list: std.ArrayList(u8) = .empty;
        defer list.deinit(ctx.gpa);
        try jraw(ctx.gpa, &list, "{\"count\":");
        try jnum(ctx.gpa, &list, snap.results.items.len);
        try jraw(ctx.gpa, &list, ",\"candidate_count\":");
        try jnum(ctx.gpa, &list, snap.candidate_count);
        try jraw(ctx.gpa, &list, ",\"type\":");
        try jstr(ctx.gpa, &list, kind.name());
        try jraw(ctx.gpa, &list, ",\"mode\":");
        try jstr(ctx.gpa, &list, mode.name());
        try jraw(ctx.gpa, &list, ",\"snapshot\":");
        if (snapshot) |s| try jstr(ctx.gpa, &list, s) else try jraw(ctx.gpa, &list, "null");
        try jraw(ctx.gpa, &list, ",\"results\":[");
        for (snap.results.items, 0..) |res, i| {
            if (i > 0) try jraw(ctx.gpa, &list, ",");
            try jraw(ctx.gpa, &list, "{\"address\":");
            try jaddr(ctx.gpa, &list, res.address);
            try jraw(ctx.gpa, &list, ",\"value\":");
            try jvalue(ctx.gpa, &list, &res.value);
            try jraw(ctx.gpa, &list, ",\"previous\":");
            try jvalue(ctx.gpa, &list, &res.previous);
            try jraw(ctx.gpa, &list, ",\"type\":");
            try jstr(ctx.gpa, &list, kind.name());
            try jraw(ctx.gpa, &list, "}");
        }
        try jraw(ctx.gpa, &list, "]}\n");
        try ctx.out.write(list.items);
    } else if (!ctx.out.quiet) {
        if (mode == .unknown and snap.results.items.len == 0) {
            try ctx.out.print("candidates: {d}\n", .{snap.candidate_count});
        } else {
            try ctx.out.print("ADDRESS             VALUE                PREVIOUS             TYPE\n", .{});
            for (snap.results.items) |res| {
                const vs = try value_mod.formatValueAlloc(ctx.gpa, &res.value, diag);
                defer ctx.gpa.free(vs);
                const ps = try value_mod.formatValueAlloc(ctx.gpa, &res.previous, diag);
                defer ctx.gpa.free(ps);
                try ctx.out.print("0x{x:0>16}  {s:<20} {s:<20} {s}\n", .{ res.address, vs, ps, kind.name() });
            }
            try ctx.out.print("{d} results\n", .{snap.results.items.len});
        }
    }
}


fn cmdRead(ctx: *Context, rest: []const []const u8, pid_opt: ?i32, diag: *Diag) Error!void {
    var p: Parser = .{ .args = rest };
    var addr: ?u64 = null;
    var kind_s: ?[]const u8 = null;
    var len: usize = 0;
    var count: usize = 1;
    while (p.peek()) |arg| {
        if (try p.takeValue("--addr", diag)) |v| {
            addr = try parseAddr(v, diag);
        } else if (try p.takeValue("--type", diag)) |v| {
            kind_s = v;
        } else if (try p.takeValue("--len", diag)) |v| {
            len = try parseUsize(v, diag, "len");
        } else if (try p.takeValue("--count", diag)) |v| {
            count = try parseUsize(v, diag, "count");
        } else {
            _ = p.next();
            return diag.fail(.usage, "read: unknown argument {s}", .{arg});
        }
    }
    const pid = try requirePid(pid_opt, diag);
    const a = addr orelse return diag.fail(.usage, "read requires --addr", .{});
    const kind = try parseType(kind_s orelse "u64", diag);
    if (count == 0) return diag.fail(.usage, "read count must be positive", .{});
    var proc = os.openProcess(ctx.gpa, pid);
    defer proc.deinit();

    const stride: usize = blk: {
        if (kind.fixedSize() != 0) break :blk kind.fixedSize();
        const n = if (len > 0) len else 16;
        break :blk n;
    };
    if (stride > value_mod.MAX_VALUE_LEN) return diag.fail(.usage, "read length exceeds {d}", .{value_mod.MAX_VALUE_LEN});

    var values: std.ArrayList(Value) = .empty;
    defer values.deinit(ctx.gpa);
    var bytes_list: std.ArrayList([]u8) = .empty;
    defer {
        for (bytes_list.items) |b| ctx.gpa.free(b);
        bytes_list.deinit(ctx.gpa);
    }
    var i: usize = 0;
    while (i < count) : (i += 1) {
        const cur_addr = a + @as(u64, @intCast(i * stride));
        if (kind == .bytes or kind == .string) {
            const raw = ctx.gpa.alloc(u8, stride) catch return error.OutOfMemory;
            errdefer ctx.gpa.free(raw);
            proc.readMem(cur_addr, raw, diag) catch |e| {
                ctx.gpa.free(raw);
                return e;
            };
            bytes_list.append(ctx.gpa, raw) catch return error.OutOfMemory;
        } else {
            const v = value_mod.readValue(&proc, cur_addr, kind, stride, diag) catch |e| return e;
            values.append(ctx.gpa, v) catch return error.OutOfMemory;
        }
    }

    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(ctx.gpa);
    if (ctx.out.json) {
        try jraw(ctx.gpa, &list, "{\"address\":");
        try jaddr(ctx.gpa, &list, a);
        try jraw(ctx.gpa, &list, ",\"type\":");
        try jstr(ctx.gpa, &list, kind.name());
        try jraw(ctx.gpa, &list, ",\"count\":");
        try jnum(ctx.gpa, &list, count);
        try jraw(ctx.gpa, &list, ",\"stride\":");
        try jnum(ctx.gpa, &list, stride);
        if (kind == .bytes or kind == .string) {
            try jraw(ctx.gpa, &list, ",\"hex\":[");
            for (bytes_list.items, 0..) |b, k| {
                if (k > 0) try jraw(ctx.gpa, &list, ",");
                try jhex(ctx.gpa, &list, b);
            }
            try jraw(ctx.gpa, &list, "]");
            if (kind == .string) {
                try jraw(ctx.gpa, &list, ",\"strings\":[");
                for (bytes_list.items, 0..) |b, k| {
                    if (k > 0) try jraw(ctx.gpa, &list, ",");
                    try jstr(ctx.gpa, &list, std.mem.sliceTo(b, 0));
                }
                try jraw(ctx.gpa, &list, "]");
            }
        } else {
            try jraw(ctx.gpa, &list, ",\"values\":[");
            for (values.items, 0..) |v, k| {
                if (k > 0) try jraw(ctx.gpa, &list, ",");
                var copy = v;
                try jvalue(ctx.gpa, &list, &copy);
            }
            try jraw(ctx.gpa, &list, "]");
        }
        try jraw(ctx.gpa, &list, "}\n");
        try ctx.out.write(list.items);
        return;
    }
    if (kind == .bytes or kind == .string) {
        for (bytes_list.items, 0..) |b, k| {
            const hex = util.formatHexAlloc(ctx.gpa, b) catch return error.OutOfMemory;
            defer ctx.gpa.free(hex);
            try ctx.out.print("0x{x} {s}", .{ a + @as(u64, @intCast(k * stride)), hex });
            if (kind == .string) try ctx.out.print(" {s}", .{std.mem.sliceTo(b, 0)});
            try ctx.out.write("\n");
        }
        return;
    }
    for (values.items, 0..) |v, k| {
        var copy = v;
        const text = value_mod.formatValueAlloc(ctx.gpa, &copy, diag) catch return error.OutOfMemory;
        defer ctx.gpa.free(text);
        try ctx.out.print("0x{x} {s}\n", .{ a + @as(u64, @intCast(k * stride)), text });
    }
}

fn cmdWrite(ctx: *Context, rest: []const []const u8, pid_opt: ?i32, diag: *Diag) Error!void {
    var p: Parser = .{ .args = rest };
    var addr: ?u64 = null;
    var kind_s: ?[]const u8 = null;
    var value_s: ?[]const u8 = null;
    var bytes_s: ?[]const u8 = null;
    var verify = false;
    while (p.peek()) |arg| {
        if (try p.takeValue("--addr", diag)) |v| {
            addr = try parseAddr(v, diag);
        } else if (try p.takeValue("--type", diag)) |v| {
            kind_s = v;
        } else if (try p.takeValue("--value", diag)) |v| {
            value_s = v;
        } else if (try p.takeValue("--bytes", diag)) |v| {
            bytes_s = v;
        } else if (p.takeFlag("--verify")) {
            verify = true;
        } else {
            _ = p.next();
            return diag.fail(.usage, "write: unknown argument {s}", .{arg});
        }
    }
    const pid = try requirePid(pid_opt, diag);
    const a = addr orelse return diag.fail(.usage, "write requires --addr", .{});
    var proc = os.openProcess(ctx.gpa, pid);
    defer proc.deinit();
    var data: []u8 = undefined;
    var owned = false;
    if (bytes_s) |bs| {
        data = try parseHex(ctx.gpa, bs, diag);
        owned = true;
    } else {
        const kind = try parseType(kind_s orelse return diag.fail(.usage, "write requires --type and --value, or --bytes", .{}), diag);
        const vs = value_s orelse return diag.fail(.usage, "write requires --value", .{});
        const v = try parseValue(kind, vs, diag);
        data = ctx.gpa.dupe(u8, v.bytes[0..v.size()]) catch return error.OutOfMemory;
        owned = true;
    }
    defer if (owned) ctx.gpa.free(data);
    if (data.len == 0) return diag.fail(.usage, "write data is empty", .{});
    const orig = try patch_mod.writeMemSafe(&proc, a, data, verify, diag);
    ctx.gpa.free(orig);
    if (ctx.out.json) {
        var list: std.ArrayList(u8) = .empty;
        defer list.deinit(ctx.gpa);
        try jraw(ctx.gpa, &list, "{\"address\":");
        try jaddr(ctx.gpa, &list, a);
        try jraw(ctx.gpa, &list, ",\"length\":");
        try jnum(ctx.gpa, &list, data.len);
        try jraw(ctx.gpa, &list, ",\"bytes\":");
        try jhex(ctx.gpa, &list, data);
        try jraw(ctx.gpa, &list, ",\"verified\":");
        try jbool(ctx.gpa, &list, verify);
        try jraw(ctx.gpa, &list, "}\n");
        try ctx.out.write(list.items);
    } else if (!ctx.out.quiet) {
        try ctx.out.print("wrote {d} bytes at 0x{x}\n", .{ data.len, a });
    }
}

fn cmdFreeze(ctx: *Context, rest: []const []const u8, pid_opt: ?i32, diag: *Diag) Error!void {
    var p: Parser = .{ .args = rest };
    var addrs: std.ArrayList(u64) = .empty;
    defer addrs.deinit(ctx.gpa);
    var kind_s: ?[]const u8 = null;
    var value_s: ?[]const u8 = null;
    var interval_ms: u64 = 50;
    var duration_ms: u64 = 0;
    var restore = false;
    while (p.peek()) |arg| {
        if (try p.takeValue("--addr", diag)) |v| {
            addrs.append(ctx.gpa, try parseAddr(v, diag)) catch return error.OutOfMemory;
        } else if (try p.takeValue("--type", diag)) |v| {
            kind_s = v;
        } else if (try p.takeValue("--value", diag)) |v| {
            value_s = v;
        } else if (try p.takeValue("--interval-ms", diag)) |v| {
            interval_ms = try parseU64(v, diag, "interval-ms");
        } else if (try p.takeValue("--duration-ms", diag)) |v| {
            duration_ms = try parseU64(v, diag, "duration-ms");
        } else if (p.takeFlag("--restore")) {
            restore = true;
        } else {
            _ = p.next();
            return diag.fail(.usage, "freeze: unknown argument {s}", .{arg});
        }
    }
    const pid = try requirePid(pid_opt, diag);
    if (addrs.items.len == 0) return diag.fail(.usage, "freeze requires at least one --addr", .{});
    const kind = try parseType(kind_s orelse return diag.fail(.usage, "freeze requires --type", .{}), diag);
    const v = try parseValue(kind, value_s orelse return diag.fail(.usage, "freeze requires --value", .{}), diag);
    if (interval_ms == 0) interval_ms = 1;
    var proc = os.openProcess(ctx.gpa, pid);
    defer proc.deinit();
    const originals = ctx.gpa.alloc([]u8, addrs.items.len) catch return error.OutOfMemory;
    var orig_count: usize = 0;
    defer {
        for (originals[0..orig_count]) |o| ctx.gpa.free(o);
        ctx.gpa.free(originals);
    }
    if (restore) {
        for (addrs.items, 0..) |a, i| {
            originals[i] = ctx.gpa.alloc(u8, v.size()) catch return error.OutOfMemory;
            orig_count = i + 1;
            try proc.readMem(a, originals[i], diag);
        }
    }
    const entries = ctx.gpa.alloc(scan_mod.FreezeEntry, addrs.items.len) catch return error.OutOfMemory;
    defer ctx.gpa.free(entries);
    for (addrs.items, 0..) |a, i| entries[i] = .{ .addr = a, .value = v };
    const start = util.nowMs();
    var writes: u64 = 0;
    while (true) {
        for (entries) |e| {
            proc.writeMem(e.addr, e.value.bytes[0..e.value.size()], diag) catch |err_| {
                if (restore) {
                    for (addrs.items, 0..) |a, i| proc.writeMem(a, originals[i], diag) catch {};
                }
                return err_;
            };
            writes += 1;
        }
        if (signals.isInterrupted()) break;
        if (duration_ms != 0 and util.nowMs() - start >= duration_ms) break;
        util.sleepMs(interval_ms);
    }
    if (restore) {
        for (addrs.items, 0..) |a, i| try proc.writeMem(a, originals[i], diag);
    }
    if (ctx.out.json) {
        var list: std.ArrayList(u8) = .empty;
        defer list.deinit(ctx.gpa);
        try jraw(ctx.gpa, &list, "{\"addresses\":[");
        for (addrs.items, 0..) |a, i| {
            if (i > 0) try jraw(ctx.gpa, &list, ",");
            try jaddr(ctx.gpa, &list, a);
        }
        try jraw(ctx.gpa, &list, "],\"interval_ms\":");
        try jnum(ctx.gpa, &list, interval_ms);
        try jraw(ctx.gpa, &list, ",\"duration_ms\":");
        try jnum(ctx.gpa, &list, duration_ms);
        try jraw(ctx.gpa, &list, ",\"writes\":");
        try jnum(ctx.gpa, &list, writes);
        try jraw(ctx.gpa, &list, ",\"restored\":");
        try jbool(ctx.gpa, &list, restore);
        try jraw(ctx.gpa, &list, "}\n");
        try ctx.out.write(list.items);
    } else if (!ctx.out.quiet) {
        try ctx.out.print("froze {d} addresses ({d} writes)\n", .{ addrs.items.len, writes });
    }
    if (signals.isInterrupted()) return error.Interrupted;
}

fn readDefs(ctx: *Context, path: []const u8, diag: *Diag) Error!patch_mod.PatchSet {
    const data = try util.readFileAlloc(ctx.gpa, path, 64 * 1024 * 1024, diag);
    defer ctx.gpa.free(data);
    return patch_mod.parsePatchSet(ctx.gpa, data, diag);
}

fn cmdPatch(ctx: *Context, rest: []const []const u8, pid_opt: ?i32, state_dir: []const u8, diag: *Diag) Error!void {
    if (rest.len == 0) return diag.fail(.usage, "patch requires a subcommand: file, restore, apply, mem, mem-restore, mem-set", .{});
    const sub = rest[0];
    const args = rest[1..];
    var p: Parser = .{ .args = args };
    if (std.mem.eql(u8, sub, "file")) {
        var file: ?[]const u8 = null;
        var pattern_s: ?[]const u8 = null;
        var offset: ?u64 = null;
        var replace_s: ?[]const u8 = null;
        var nop: ?u64 = null;
        var backup: ?[]const u8 = null;
        var dry = false;
        while (p.peek()) |arg| {
            if (try p.takeValue("--file", diag)) |v| file = v
            else if (try p.takeValue("--pattern", diag)) |v| pattern_s = v
            else if (try p.takeValue("--offset", diag)) |v| offset = try parseU64(v, diag, "offset")
            else if (try p.takeValue("--replace", diag)) |v| replace_s = v
            else if (try p.takeValue("--nop", diag)) |v| nop = try parseU64(v, diag, "nop")
            else if (try p.takeValue("--backup", diag)) |v| backup = v
            else if (p.takeFlag("--dry-run")) dry = true
            else {
                _ = p.next();
                return diag.fail(.usage, "patch file: unknown argument {s}", .{arg});
            }
        }
        const f = file orelse return diag.fail(.usage, "patch file requires --file", .{});
        var pat: ?patch_mod.Pattern = null;
        defer if (pat) |*x| x.deinit(ctx.gpa);
        if (pattern_s) |ps| pat = try patch_mod.parsePattern(ctx.gpa, ps, diag);
        var repl: ?[]u8 = null;
        defer if (repl) |r| ctx.gpa.free(r);
        if (replace_s) |rs| repl = try parseHex(ctx.gpa, rs, diag);
        var res = try patch_mod.patchFile(ctx.gpa, .{ .file = f, .pattern = pat, .offset = offset, .replace = repl, .nop = nop, .backup = backup, .dry_run = dry }, diag);
        defer res.deinit();
        if (ctx.out.json) {
            var list: std.ArrayList(u8) = .empty;
            defer list.deinit(ctx.gpa);
            try jraw(ctx.gpa, &list, "{\"file\":");
            try jstr(ctx.gpa, &list, f);
            try jraw(ctx.gpa, &list, ",\"offset\":");
            try jaddr(ctx.gpa, &list, res.offset);
            try jraw(ctx.gpa, &list, ",\"original_hex\":");
            try jhex(ctx.gpa, &list, res.original);
            try jraw(ctx.gpa, &list, ",\"replacement_hex\":");
            try jhex(ctx.gpa, &list, res.replacement);
            try jraw(ctx.gpa, &list, ",\"backup\":");
            try jstr(ctx.gpa, &list, res.backup_path);
            try jraw(ctx.gpa, &list, ",\"dry_run\":");
            try jbool(ctx.gpa, &list, res.dry_run);
            try jraw(ctx.gpa, &list, "}\n");
            try ctx.out.write(list.items);
        } else if (!ctx.out.quiet) {
            try ctx.out.print("patched {s} at 0x{x} ({d} bytes){s}\n", .{ f, res.offset, res.replacement.len, if (res.dry_run) " [dry run]" else "" });
        }
        return;
    }
    if (std.mem.eql(u8, sub, "restore")) {
        var file: ?[]const u8 = null;
        var backup: ?[]const u8 = null;
        while (p.peek()) |arg| {
            if (try p.takeValue("--file", diag)) |v| file = v
            else if (try p.takeValue("--backup", diag)) |v| backup = v
            else {
                _ = p.next();
                return diag.fail(.usage, "patch restore: unknown argument {s}", .{arg});
            }
        }
        const f = file orelse return diag.fail(.usage, "patch restore requires --file", .{});
        const b = backup orelse return diag.fail(.usage, "patch restore requires --backup", .{});
        try patch_mod.restoreFile(ctx.gpa, f, b, diag);
        if (ctx.out.json) {
            var list: std.ArrayList(u8) = .empty;
            defer list.deinit(ctx.gpa);
            try jraw(ctx.gpa, &list, "{\"file\":");
            try jstr(ctx.gpa, &list, f);
            try jraw(ctx.gpa, &list, ",\"backup\":");
            try jstr(ctx.gpa, &list, b);
            try jraw(ctx.gpa, &list, ",\"restored\":true}\n");
            try ctx.out.write(list.items);
        } else if (!ctx.out.quiet) {
            try ctx.out.print("restored {s} from {s}\n", .{ f, b });
        }
        return;
    }
    if (std.mem.eql(u8, sub, "apply")) {
        var file: ?[]const u8 = null;
        var defs: ?[]const u8 = null;
        var backup: ?[]const u8 = null;
        var dry = false;
        while (p.peek()) |arg| {
            if (try p.takeValue("--file", diag)) |v| file = v
            else if (try p.takeValue("--defs", diag)) |v| defs = v
            else if (try p.takeValue("--backup", diag)) |v| backup = v
            else if (p.takeFlag("--dry-run")) dry = true
            else {
                _ = p.next();
                return diag.fail(.usage, "patch apply: unknown argument {s}", .{arg});
            }
        }
        const dpath = defs orelse return diag.fail(.usage, "patch apply requires --defs", .{});
        var set = try readDefs(ctx, dpath, diag);
        defer set.deinit();
        const f = file orelse set.target orelse return diag.fail(.usage, "patch apply requires --file or target in patch set", .{});
        var res = try patch_mod.applyFilePatchSet(ctx.gpa, f, &set, backup, dry, diag);
        defer res.deinit();
        if (ctx.out.json) {
            var list: std.ArrayList(u8) = .empty;
            defer list.deinit(ctx.gpa);
            try jraw(ctx.gpa, &list, "{\"file\":");
            try jstr(ctx.gpa, &list, f);
            try jraw(ctx.gpa, &list, ",\"applied\":");
            try jnum(ctx.gpa, &list, res.applied);
            try jraw(ctx.gpa, &list, ",\"backup\":");
            try jstr(ctx.gpa, &list, res.backup_path);
            try jraw(ctx.gpa, &list, ",\"dry_run\":");
            try jbool(ctx.gpa, &list, res.dry_run);
            try jraw(ctx.gpa, &list, "}\n");
            try ctx.out.write(list.items);
        } else if (!ctx.out.quiet) {
            try ctx.out.print("applied {d} patches to {s}{s}\n", .{ res.applied, f, if (res.dry_run) " [dry run]" else "" });
        }
        return;
    }
    if (std.mem.eql(u8, sub, "mem")) {
        var addr: ?u64 = null;
        var bytes_s: ?[]const u8 = null;
        var verify = false;
        while (p.peek()) |arg| {
            if (try p.takeValue("--addr", diag)) |v| addr = try parseAddr(v, diag)
            else if (try p.takeValue("--bytes", diag)) |v| bytes_s = v
            else if (p.takeFlag("--verify")) verify = true
            else {
                _ = p.next();
                return diag.fail(.usage, "patch mem: unknown argument {s}", .{arg});
            }
        }
        const pid = try requirePid(pid_opt, diag);
        const a = addr orelse return diag.fail(.usage, "patch mem requires --addr", .{});
        const bs = bytes_s orelse return diag.fail(.usage, "patch mem requires --bytes", .{});
        const bytes = try parseHex(ctx.gpa, bs, diag);
        defer ctx.gpa.free(bytes);
        var proc = os.openProcess(ctx.gpa, pid);
        defer proc.deinit();
        var rec = try patch_mod.patchMem(ctx.gpa, &proc, state_dir, a, bytes, verify, diag);
        defer rec.deinit(ctx.gpa);
        if (ctx.out.json) {
            var list: std.ArrayList(u8) = .empty;
            defer list.deinit(ctx.gpa);
            try jraw(ctx.gpa, &list, "{\"id\":");
            try jnum(ctx.gpa, &list, rec.id);
            try jraw(ctx.gpa, &list, ",\"address\":");
            try jaddr(ctx.gpa, &list, rec.address);
            try jraw(ctx.gpa, &list, ",\"original_hex\":");
            try jstr(ctx.gpa, &list, rec.original_hex);
            try jraw(ctx.gpa, &list, ",\"patched_hex\":");
            try jstr(ctx.gpa, &list, rec.patched_hex);
            try jraw(ctx.gpa, &list, "}\n");
            try ctx.out.write(list.items);
        } else if (!ctx.out.quiet) {
            try ctx.out.print("patched memory at 0x{x} ({d} bytes)\n", .{ a, bytes.len });
        }
        return;
    }
    if (std.mem.eql(u8, sub, "mem-restore")) {
        var addr: ?u64 = null;
        while (p.peek()) |arg| {
            if (try p.takeValue("--addr", diag)) |v| addr = try parseAddr(v, diag)
            else {
                _ = p.next();
                return diag.fail(.usage, "patch mem-restore: unknown argument {s}", .{arg});
            }
        }
        const pid = try requirePid(pid_opt, diag);
        const a = addr orelse return diag.fail(.usage, "patch mem-restore requires --addr", .{});
        var proc = os.openProcess(ctx.gpa, pid);
        defer proc.deinit();
        try patch_mod.restoreMemPatch(ctx.gpa, &proc, state_dir, a, diag);
        if (ctx.out.json) {
            var list: std.ArrayList(u8) = .empty;
            defer list.deinit(ctx.gpa);
            try jraw(ctx.gpa, &list, "{\"address\":");
            try jaddr(ctx.gpa, &list, a);
            try jraw(ctx.gpa, &list, ",\"restored\":true}\n");
            try ctx.out.write(list.items);
        } else if (!ctx.out.quiet) {
            try ctx.out.print("restored memory at 0x{x}\n", .{a});
        }
        return;
    }
    if (std.mem.eql(u8, sub, "mem-set")) {
        var defs: ?[]const u8 = null;
        var action: ?[]const u8 = null;
        while (p.peek()) |arg| {
            if (try p.takeValue("--defs", diag)) |v| defs = v
            else if (try p.takeValue("--action", diag)) |v| action = v
            else {
                _ = p.next();
                return diag.fail(.usage, "patch mem-set: unknown argument {s}", .{arg});
            }
        }
        const pid = try requirePid(pid_opt, diag);
        const dpath = defs orelse return diag.fail(.usage, "patch mem-set requires --defs", .{});
        const act = action orelse return diag.fail(.usage, "patch mem-set requires --action", .{});
        var set = try readDefs(ctx, dpath, diag);
        defer set.deinit();
        var proc = os.openProcess(ctx.gpa, pid);
        defer proc.deinit();
        const n = try patch_mod.applyMemPatchSet(ctx.gpa, &proc, state_dir, &set, act, diag);
        if (ctx.out.json) {
            var list: std.ArrayList(u8) = .empty;
            defer list.deinit(ctx.gpa);
            try jraw(ctx.gpa, &list, "{\"action\":");
            try jstr(ctx.gpa, &list, act);
            try jraw(ctx.gpa, &list, ",\"count\":");
            try jnum(ctx.gpa, &list, n);
            try jraw(ctx.gpa, &list, "}\n");
            try ctx.out.write(list.items);
        } else if (!ctx.out.quiet) {
            try ctx.out.print("{s}: {d} memory patches\n", .{ act, n });
        }
        return;
    }
    return diag.fail(.usage, "unknown patch subcommand: {s}", .{sub});
}

fn cmdHook(ctx: *Context, rest: []const []const u8, pid_opt: ?i32, state_dir: []const u8, diag: *Diag) Error!void {
    if (rest.len == 0) return diag.fail(.usage, "hook requires a subcommand: list, add, enable, disable, remove", .{});
    const sub = rest[0];
    const args = rest[1..];
    var p: Parser = .{ .args = args };
    const pid = try requirePid(pid_opt, diag);
    if (std.mem.eql(u8, sub, "list")) {
        while (p.peek()) |arg| {
            _ = p.next();
            return diag.fail(.usage, "hook list: unknown argument {s}", .{arg});
        }
        const hooks = try state_mod.loadHooks(ctx.gpa, state_dir, pid, diag);
        defer state_mod.freeHooks(ctx.gpa, hooks);
        if (ctx.out.json) {
            var list: std.ArrayList(u8) = .empty;
            defer list.deinit(ctx.gpa);
            try jraw(ctx.gpa, &list, "[");
            for (hooks, 0..) |h, i| {
                if (i > 0) try jraw(ctx.gpa, &list, ",");
                try jraw(ctx.gpa, &list, "{\"id\":");
                try jnum(ctx.gpa, &list, h.id);
                try jraw(ctx.gpa, &list, ",\"kind\":");
                try jstr(ctx.gpa, &list, @tagName(h.kind));
                try jraw(ctx.gpa, &list, ",\"target\":");
                try jaddr(ctx.gpa, &list, if (h.kind == .@"inline") h.target else h.got_addr);
                try jraw(ctx.gpa, &list, ",\"handler\":");
                try jaddr(ctx.gpa, &list, h.handler);
                try jraw(ctx.gpa, &list, ",\"trampoline\":");
                try jaddr(ctx.gpa, &list, h.trampoline);
                try jraw(ctx.gpa, &list, ",\"enabled\":");
                try jbool(ctx.gpa, &list, h.enabled);
                try jraw(ctx.gpa, &list, ",\"symbol\":");
                try jstr(ctx.gpa, &list, h.symbol);
                try jraw(ctx.gpa, &list, "}");
            }
            try jraw(ctx.gpa, &list, "]\n");
            try ctx.out.write(list.items);
        } else if (!ctx.out.quiet) {
            try ctx.out.print("ID  KIND    TARGET              HANDLER             ENABLED\n", .{});
            for (hooks) |h| {
                const t = if (h.kind == .@"inline") h.target else h.got_addr;
                try ctx.out.print("{d:<3} {s:<7} 0x{x:0>16}  0x{x:0>16}  {s}\n", .{ h.id, @tagName(h.kind), t, h.handler, if (h.enabled) "yes" else "no" });
            }
            try ctx.out.print("{d} hooks\n", .{hooks.len});
        }
        return;
    }
    if (std.mem.eql(u8, sub, "add")) {
        var kind_s: ?[]const u8 = null;
        var addr: ?u64 = null;
        var symbol: ?[]const u8 = null;
        var library: ?[]const u8 = null;
        var handler_addr: ?u64 = null;
        var handler_hex: ?[]const u8 = null;
        while (p.peek()) |arg| {
            if (try p.takeValue("--kind", diag)) |v| kind_s = v
            else if (try p.takeValue("--addr", diag)) |v| addr = try parseAddr(v, diag)
            else if (try p.takeValue("--symbol", diag)) |v| symbol = v
            else if (try p.takeValue("--library", diag)) |v| library = v
            else if (try p.takeValue("--handler", diag)) |v| handler_addr = try parseAddr(v, diag)
            else if (try p.takeValue("--handler-shellcode", diag)) |v| handler_hex = v
            else {
                _ = p.next();
                return diag.fail(.usage, "hook add: unknown argument {s}", .{arg});
            }
        }
        const kind = kind_s orelse return diag.fail(.usage, "hook add requires --kind inline|got", .{});
        if ((handler_addr == null) == (handler_hex == null)) return diag.fail(.usage, "hook add requires exactly one of --handler or --handler-shellcode", .{});
        var sc: ?[]u8 = null;
        defer if (sc) |s| ctx.gpa.free(s);
        var spec: hook_mod.HandlerSpec = undefined;
        if (handler_addr) |ha| {
            spec = .{ .addr = ha };
        } else {
            sc = try parseHex(ctx.gpa, handler_hex.?, diag);
            spec = .{ .shellcode = sc.? };
        }
        var proc = os.openProcess(ctx.gpa, pid);
        defer proc.deinit();
        var rec: state_mod.HookRecord = undefined;
        if (std.mem.eql(u8, kind, "inline")) {
            const target = try hook_mod.resolveTarget(ctx.gpa, pid, addr, symbol, library, diag);
            rec = try hook_mod.installInline(ctx.gpa, &proc, state_dir, target, spec, diag);
        } else if (std.mem.eql(u8, kind, "got")) {
            const sym = symbol orelse return diag.fail(.usage, "GOT hook requires --symbol", .{});
            rec = try hook_mod.installGot(ctx.gpa, &proc, state_dir, library, sym, spec, diag);
        } else {
            return diag.fail(.usage, "hook kind must be inline or got", .{});
        }
        defer rec.deinit(ctx.gpa);
        if (ctx.out.json) {
            var list: std.ArrayList(u8) = .empty;
            defer list.deinit(ctx.gpa);
            try jraw(ctx.gpa, &list, "{\"id\":");
            try jnum(ctx.gpa, &list, rec.id);
            try jraw(ctx.gpa, &list, ",\"kind\":");
            try jstr(ctx.gpa, &list, @tagName(rec.kind));
            try jraw(ctx.gpa, &list, ",\"target\":");
            try jaddr(ctx.gpa, &list, if (rec.kind == .@"inline") rec.target else rec.got_addr);
            try jraw(ctx.gpa, &list, ",\"handler\":");
            try jaddr(ctx.gpa, &list, rec.handler);
            try jraw(ctx.gpa, &list, ",\"trampoline\":");
            try jaddr(ctx.gpa, &list, rec.trampoline);
            try jraw(ctx.gpa, &list, ",\"enabled\":");
            try jbool(ctx.gpa, &list, rec.enabled);
            try jraw(ctx.gpa, &list, "}\n");
            try ctx.out.write(list.items);
        } else if (!ctx.out.quiet) {
            try ctx.out.print("installed {s} hook {d} at 0x{x} (handler 0x{x}, trampoline 0x{x})\n", .{ @tagName(rec.kind), rec.id, if (rec.kind == .@"inline") rec.target else rec.got_addr, rec.handler, rec.trampoline });
        }
        return;
    }
    if (std.mem.eql(u8, sub, "enable") or std.mem.eql(u8, sub, "disable") or std.mem.eql(u8, sub, "remove")) {
        var id: ?u32 = null;
        while (p.peek()) |arg| {
            if (try p.takeValue("--id", diag)) |v| {
                id = std.fmt.parseInt(u32, v, 10) catch return diag.fail(.usage, "invalid hook id: {s}", .{v});
            } else {
                _ = p.next();
                return diag.fail(.usage, "hook {s}: unknown argument {s}", .{ sub, arg });
            }
        }
        const hid = id orelse return diag.fail(.usage, "hook {s} requires --id", .{sub});
        var proc = os.openProcess(ctx.gpa, pid);
        defer proc.deinit();
        if (std.mem.eql(u8, sub, "enable")) {
            try hook_mod.enableHook(ctx.gpa, &proc, state_dir, hid, diag);
        } else if (std.mem.eql(u8, sub, "disable")) {
            try hook_mod.disableHook(ctx.gpa, &proc, state_dir, hid, diag);
        } else {
            try hook_mod.removeHook(ctx.gpa, &proc, state_dir, hid, diag);
        }
        if (ctx.out.json) {
            var list: std.ArrayList(u8) = .empty;
            defer list.deinit(ctx.gpa);
            try jraw(ctx.gpa, &list, "{\"id\":");
            try jnum(ctx.gpa, &list, hid);
            try jraw(ctx.gpa, &list, ",\"action\":");
            try jstr(ctx.gpa, &list, sub);
            try jraw(ctx.gpa, &list, ",\"ok\":true}\n");
            try ctx.out.write(list.items);
        } else if (!ctx.out.quiet) {
            try ctx.out.print("hook {d}: {s}\n", .{ hid, sub });
        }
        return;
    }
    return diag.fail(.usage, "unknown hook subcommand: {s}", .{sub});
}

fn cmdInject(ctx: *Context, rest: []const []const u8, pid_opt: ?i32, diag: *Diag) Error!void {
    var p: Parser = .{ .args = rest };
    var shellcode_s: ?[]const u8 = null;
    var shellcode_file: ?[]const u8 = null;
    var so_path: ?[]const u8 = null;
    var timeout_ms: u64 = 5000;
    while (p.peek()) |arg| {
        if (try p.takeValue("--shellcode", diag)) |v| shellcode_s = v
        else if (try p.takeValue("--shellcode-file", diag)) |v| shellcode_file = v
        else if (try p.takeValue("--so", diag)) |v| so_path = v
        else if (try p.takeValue("--timeout-ms", diag)) |v| timeout_ms = try parseU64(v, diag, "timeout-ms")
        else {
            _ = p.next();
            return diag.fail(.usage, "inject: unknown argument {s}", .{arg});
        }
    }
    const pid = try requirePid(pid_opt, diag);
    const count: usize = @as(usize, if (shellcode_s != null) 1 else 0) + @as(usize, if (shellcode_file != null) 1 else 0) + @as(usize, if (so_path != null) 1 else 0);
    if (count != 1) return diag.fail(.usage, "inject requires exactly one of --shellcode, --shellcode-file, or --so", .{});
    var proc = os.openProcess(ctx.gpa, pid);
    defer proc.deinit();
    var res: inject_mod.InjectResult = undefined;
    if (so_path) |sp| {
        res = try inject_mod.injectSo(ctx.gpa, &proc, sp, timeout_ms, diag);
    } else {
        var bytes: []u8 = undefined;
        if (shellcode_s) |hs| {
            bytes = try parseHex(ctx.gpa, hs, diag);
        } else {
            bytes = try util.readFileAlloc(ctx.gpa, shellcode_file.?, 1024 * 1024, diag);
        }
        defer ctx.gpa.free(bytes);
        res = try inject_mod.injectShellcode(ctx.gpa, &proc, bytes, timeout_ms, diag);
    }
    if (ctx.out.json) {
        var list: std.ArrayList(u8) = .empty;
        defer list.deinit(ctx.gpa);
        try jraw(ctx.gpa, &list, "{\"method\":");
        try jstr(ctx.gpa, &list, @tagName(res.method));
        try jraw(ctx.gpa, &list, ",\"address\":");
        try jaddr(ctx.gpa, &list, res.address);
        try jraw(ctx.gpa, &list, ",\"result\":");
        try jaddr(ctx.gpa, &list, res.result);
        try jraw(ctx.gpa, &list, ",\"handle\":");
        try jaddr(ctx.gpa, &list, res.handle);
        try jraw(ctx.gpa, &list, ",\"bytes_written\":");
        try jnum(ctx.gpa, &list, res.bytes_written);
        try jraw(ctx.gpa, &list, "}\n");
        try ctx.out.write(list.items);
    } else if (!ctx.out.quiet) {
        try ctx.out.print("injected {s} at 0x{x} (result 0x{x})\n", .{ @tagName(res.method), res.address, res.result });
    }
}

fn cmdTui(ctx: *Context, rest: []const []const u8, pid_opt: ?i32, diag: *Diag) Error!void {
    var p: Parser = .{ .args = rest };
    while (p.peek()) |arg| {
        _ = p.next();
        return diag.fail(.usage, "tui: unknown argument {s}", .{arg});
    }
    try tui_mod.run(ctx, pid_opt, diag);
}
