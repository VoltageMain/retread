const std = @import("std");
const sys = std.c;
const err = @import("err.zig");
const util = @import("util.zig");
const cli = @import("cli.zig");

pub const Error = err.Error;
pub const Diag = err.Diag;
const Allocator = std.mem.Allocator;

const PROTOCOL_VERSION = "2024-11-05";
const MAX_LINE_BYTES = 8 * 1024 * 1024;
const MAX_CAPTURE_BYTES = 32 * 1024 * 1024;

fn append(list: *std.ArrayList(u8), gpa: Allocator, s: []const u8) Error!void {
    list.appendSlice(gpa, s) catch return error.OutOfMemory;
}

fn appendFmt(list: *std.ArrayList(u8), gpa: Allocator, comptime fmt: []const u8, args: anytype) Error!void {
    const s = std.fmt.allocPrint(gpa, fmt, args) catch return error.OutOfMemory;
    defer gpa.free(s);
    try append(list, gpa, s);
}

fn appendStr(list: *std.ArrayList(u8), gpa: Allocator, s: []const u8) Error!void {
    try util.appendJsonString(gpa, list, s);
}

fn appendId(list: *std.ArrayList(u8), gpa: Allocator, id: ?std.json.Value) Error!void {
    if (id) |v| {
        switch (v) {
            .integer => |n| try appendFmt(list, gpa, "{d}", .{n}),
            .float => |f| try appendFmt(list, gpa, "{d}", .{f}),
            .number_string => |s| try append(list, gpa, s),
            .string => |s| try appendStr(list, gpa, s),
            else => try append(list, gpa, "null"),
        }
    } else {
        try append(list, gpa, "null");
    }
}

fn writeLine(bytes: []const u8) void {
    util.writeAll(1, bytes) catch {};
}

fn sendResult(gpa: Allocator, id: ?std.json.Value, result: []const u8) void {
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    append(&list, gpa, "{\"jsonrpc\":\"2.0\",\"id\":") catch return;
    appendId(&list, gpa, id) catch return;
    append(&list, gpa, ",\"result\":") catch return;
    append(&list, gpa, result) catch return;
    append(&list, gpa, "}\n") catch return;
    writeLine(list.items);
}

fn sendResultCompact(gpa: Allocator, id: ?std.json.Value, result: []const u8) void {
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    append(&list, gpa, "{\"jsonrpc\":\"2.0\",\"id\":") catch return;
    appendId(&list, gpa, id) catch return;
    append(&list, gpa, ",\"result\":") catch return;
    for (result) |ch| {
        if (ch == '\n' or ch == '\r') continue;
        list.append(gpa, ch) catch return;
    }
    append(&list, gpa, "}\n") catch return;
    writeLine(list.items);
}

fn sendError(gpa: Allocator, id: ?std.json.Value, code: i32, message: []const u8) void {
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    append(&list, gpa, "{\"jsonrpc\":\"2.0\",\"id\":") catch return;
    appendId(&list, gpa, id) catch return;
    appendFmt(&list, gpa, ",\"error\":{{\"code\":{d},\"message\":", .{code}) catch return;
    appendStr(&list, gpa, message) catch return;
    append(&list, gpa, "}}\n") catch return;
    writeLine(list.items);
}

const Args = struct {
    map: ?std.json.ObjectMap = null,

    fn value(self: Args, key: []const u8) ?std.json.Value {
        const m = self.map orelse return null;
        return m.get(key);
    }

    fn str(self: Args, key: []const u8) ?[]const u8 {
        const v = self.value(key) orelse return null;
        return switch (v) {
            .string => |s| s,
            .number_string => |s| s,
            else => null,
        };
    }

    fn int(self: Args, key: []const u8) ?i64 {
        const v = self.value(key) orelse return null;
        return switch (v) {
            .integer => |n| n,
            .float => |f| @intFromFloat(f),
            .string => |s| std.fmt.parseInt(i64, s, 0) catch null,
            else => null,
        };
    }

    fn boolean(self: Args, key: []const u8) bool {
        const v = self.value(key) orelse return false;
        return switch (v) {
            .bool => |b| b,
            .integer => |n| n != 0,
            .string => |s| std.mem.eql(u8, s, "true"),
            else => false,
        };
    }

    fn array(self: Args, key: []const u8) ?std.json.Array {
        const v = self.value(key) orelse return null;
        return switch (v) {
            .array => |a| a,
            else => null,
        };
    }
};

const Cli = struct {
    a: Allocator,
    items: std.ArrayList([]const u8) = .empty,

    fn add(self: *Cli, s: []const u8) Error!void {
        self.items.append(self.a, s) catch return error.OutOfMemory;
    }

    fn addFmt(self: *Cli, comptime fmt: []const u8, args: anytype) Error!void {
        const s = std.fmt.allocPrint(self.a, fmt, args) catch return error.OutOfMemory;
        try self.add(s);
    }

    fn flag(self: *Cli, name: []const u8, on: bool) Error!void {
        if (on) try self.add(name);
    }

    fn opt(self: *Cli, name: []const u8, value: ?[]const u8) Error!void {
        if (value) |v| {
            try self.add(name);
            try self.add(v);
        }
    }
};

const Capture = struct {
    text: []u8,
    ok: bool,
};

fn capture(ctx: *cli.Context, a: Allocator, argv: []const []const u8, seq: usize, diag: *Diag) Error!Capture {
    const path = std.fmt.allocPrint(a, "{s}/mcp-out-{d}.tmp", .{ ctx.state_dir, seq }) catch return error.OutOfMemory;
    const path_z = a.dupeSentinel(u8, path, 0) catch return error.OutOfMemory;
    const fd = sys.open(path_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, @as(c_uint, 0o600));
    if (fd < 0) return diag.fail(.io, "cannot create capture file {s}", .{path});
    const old_out = ctx.out.out_fd;
    ctx.out.out_fd = fd;
    const saved_json = ctx.out.json;
    const saved_exit = ctx.exit_override;
    ctx.out.json = true;
    ctx.exit_override = null;
    const exec_result = cli.execute(ctx, argv, diag);
    const exit_code = ctx.exit_override;
    ctx.exit_override = saved_exit;
    ctx.out.out_fd = old_out;
    ctx.out.json = saved_json;
    _ = sys.close(fd);
    const data = util.readFileAlloc(a, path, MAX_CAPTURE_BYTES, diag) catch |e| {
        _ = sys.unlink(path_z.ptr);
        if (exec_result) |_| return e else |_| {}
        return e;
    };
    _ = sys.unlink(path_z.ptr);
    var ok = if (exec_result) |_| true else |_| false;
    if (ok) {
        if (exit_code) |code| {
            if (code != 0) {
                ok = false;
                diag.set(.batch, "script requested exit code {d}", .{code}) catch {};
            }
        }
    }
    return .{ .text = data, .ok = ok };
}

fn sendCapture(gpa: Allocator, id: ?std.json.Value, cap: Capture, diag: *Diag) void {
    var err_buf: std.ArrayList(u8) = .empty;
    defer err_buf.deinit(gpa);
    if (!cap.ok) {
        append(&err_buf, gpa, "{\"error\":{\"code\":") catch return;
        appendStr(&err_buf, gpa, diag.kind.name()) catch return;
        appendFmt(&err_buf, gpa, ",\"exit_code\":{d},\"message\":", .{diag.kind.exitCode()}) catch return;
        appendStr(&err_buf, gpa, diag.message()) catch return;
        append(&err_buf, gpa, "}}") catch return;
    }
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(gpa);
    append(&body, gpa, cap.text) catch return;
    if (!cap.ok) {
        if (body.items.len > 0) append(&body, gpa, "\n") catch return;
        append(&body, gpa, err_buf.items) catch return;
    }
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    append(&list, gpa, "{\"content\":[{\"type\":\"text\",\"text\":") catch return;
    appendStr(&list, gpa, body.items) catch return;
    appendFmt(&list, gpa, "}}],\"isError\":{s}}}", .{if (cap.ok) "false" else "true"}) catch return;
    sendResult(gpa, id, list.items);
}

fn toolScan(cl: *Cli, args: Args, ctx: *cli.Context, diag: *Diag) Error!void {
    const kind = args.str("type") orelse return diag.fail(.usage, "scan requires type", .{});
    try cl.add("scan");
    try cl.add("--type");
    try cl.add(kind);
    if (args.str("mode")) |mode| {
        try cl.add("--mode");
        try cl.add(mode);
    }
    if (args.str("value")) |v| {
        try cl.add("--value");
        try cl.add(v);
    }
    if (args.str("value2")) |v| {
        try cl.add("--value2");
        try cl.add(v);
    }
    if (args.str("snapshot")) |s| {
        try cl.add("--snapshot");
        try cl.add(s);
    }
    if (args.str("pointer_to")) |p| {
        try cl.add("--pointer-to");
        try cl.add(p);
    }
    if (args.int("depth")) |d| try cl.addFmt("--depth={d}", .{d});
    if (args.int("max_offset")) |m| try cl.addFmt("--max-offset={d}", .{m});
    if (args.int("max_candidates")) |m| try cl.addFmt("--max-candidates={d}", .{m});
    if (args.int("max_results")) |m| try cl.addFmt("--max-results={d}", .{m});
    if (args.int("align")) |a| try cl.addFmt("--align={d}", .{a});
    if (args.str("filter")) |f| {
        try cl.add("--filter");
        try cl.add(f);
    }
    try cl.flag("--writable", args.boolean("writable"));
    try cl.flag("--executable", args.boolean("executable"));
    try cl.flag("--private", args.boolean("private"));
    try cl.flag("--mapped", args.boolean("mapped"));
    try cl.flag("--all-regions", args.boolean("all_regions"));
    _ = ctx;
}

fn toolWrite(cl: *Cli, args: Args, diag: *Diag) Error!void {
    const addr = args.str("addr") orelse return diag.fail(.usage, "write requires addr", .{});
    try cl.add("write");
    try cl.add("--addr");
    try cl.add(addr);
    if (args.str("bytes")) |bytes| {
        try cl.add("--bytes");
        try cl.add(bytes);
    } else {
        const kind = args.str("type") orelse return diag.fail(.usage, "write requires type with value, or bytes", .{});
        const value = args.str("value") orelse return diag.fail(.usage, "write requires value", .{});
        try cl.add("--type");
        try cl.add(kind);
        try cl.add("--value");
        try cl.add(value);
    }
    try cl.flag("--verify", args.boolean("verify"));
}

fn toolFreeze(cl: *Cli, args: Args, diag: *Diag) Error!void {
    try cl.add("freeze");
    if (args.array("addr")) |arr| {
        var it = arr.items;
        if (it.len == 0) return diag.fail(.usage, "freeze requires addr", .{});
        for (arr.items) |item| {
            switch (item) {
                .string => |s| {
                    try cl.add("--addr");
                    try cl.add(s);
                },
                .integer => |n| {
                    try cl.add("--addr");
                    try cl.addFmt("0x{x}", .{@as(u64, @intCast(n))});
                },
                else => return diag.fail(.usage, "freeze addr entries must be strings or integers", .{}),
            }
        }
        _ = &it;
    } else if (args.str("addr")) |addr| {
        try cl.add("--addr");
        try cl.add(addr);
    } else {
        return diag.fail(.usage, "freeze requires addr", .{});
    }
    const kind = args.str("type") orelse return diag.fail(.usage, "freeze requires type", .{});
    const value = args.str("value") orelse return diag.fail(.usage, "freeze requires value", .{});
    try cl.add("--type");
    try cl.add(kind);
    try cl.add("--value");
    try cl.add(value);
    if (args.int("interval_ms")) |v| try cl.addFmt("--interval-ms={d}", .{v});
    if (args.int("duration_ms")) |v| try cl.addFmt("--duration-ms={d}", .{v});
    try cl.flag("--restore", args.boolean("restore"));
}

fn toolPatch(cl: *Cli, args: Args, diag: *Diag) Error!void {
    const action = args.str("action") orelse "mem";
    try cl.add("patch");
    if (std.mem.eql(u8, action, "file")) {
        try cl.add("file");
        try cl.add("--file");
        try cl.add(args.str("file") orelse return diag.fail(.usage, "patch file requires file", .{}));
        if (args.str("pattern")) |p| {
            try cl.add("--pattern");
            try cl.add(p);
        } else if (args.int("offset")) |o| {
            try cl.addFmt("--offset={d}", .{o});
        } else {
            return diag.fail(.usage, "patch file requires pattern or offset", .{});
        }
        try cl.opt("--replace", args.str("replace"));
        if (args.int("nop")) |n| try cl.addFmt("--nop={d}", .{n});
        try cl.opt("--backup", args.str("backup"));
        try cl.flag("--dry-run", args.boolean("dry_run"));
        return;
    }
    if (std.mem.eql(u8, action, "restore")) {
        try cl.add("restore");
        try cl.add("--file");
        try cl.add(args.str("file") orelse return diag.fail(.usage, "patch restore requires file", .{}));
        try cl.add("--backup");
        try cl.add(args.str("backup") orelse return diag.fail(.usage, "patch restore requires backup", .{}));
        return;
    }
    if (std.mem.eql(u8, action, "apply")) {
        try cl.add("apply");
        try cl.add("--file");
        try cl.add(args.str("file") orelse return diag.fail(.usage, "patch apply requires file", .{}));
        try cl.add("--defs");
        try cl.add(args.str("defs") orelse return diag.fail(.usage, "patch apply requires defs", .{}));
        try cl.opt("--backup", args.str("backup"));
        try cl.flag("--dry-run", args.boolean("dry_run"));
        return;
    }
    if (std.mem.eql(u8, action, "mem")) {
        try cl.add("mem");
        try cl.add("--addr");
        try cl.add(args.str("addr") orelse return diag.fail(.usage, "patch mem requires addr", .{}));
        try cl.add("--bytes");
        try cl.add(args.str("bytes") orelse return diag.fail(.usage, "patch mem requires bytes", .{}));
        try cl.flag("--verify", args.boolean("verify"));
        return;
    }
    if (std.mem.eql(u8, action, "mem-restore")) {
        try cl.add("mem-restore");
        try cl.add("--addr");
        try cl.add(args.str("addr") orelse return diag.fail(.usage, "patch mem-restore requires addr", .{}));
        return;
    }
    if (std.mem.eql(u8, action, "mem-set")) {
        try cl.add("mem-set");
        try cl.add("--defs");
        try cl.add(args.str("defs") orelse return diag.fail(.usage, "patch mem-set requires defs", .{}));
        try cl.add("--action");
        try cl.add(args.str("mode") orelse "apply");
        return;
    }
    return diag.fail(.usage, "unknown patch action: {s}", .{action});
}

fn toolHook(cl: *Cli, args: Args, diag: *Diag) Error!void {
    const action = args.str("action") orelse "list";
    try cl.add("hook");
    try cl.add(action);
    if (std.mem.eql(u8, action, "add")) {
        const kind = args.str("kind") orelse "inline";
        try cl.add("--kind");
        try cl.add(kind);
        if (args.str("addr")) |addr| {
            try cl.add("--addr");
            try cl.add(addr);
        } else if (args.str("symbol")) |sym| {
            try cl.add("--symbol");
            try cl.add(sym);
            try cl.opt("--library", args.str("library"));
        } else {
            return diag.fail(.usage, "hook add requires addr or symbol", .{});
        }
        if (args.str("handler")) |h| {
            try cl.add("--handler");
            try cl.add(h);
        } else if (args.str("handler_shellcode")) |hs| {
            try cl.add("--handler-shellcode");
            try cl.add(hs);
        } else {
            return diag.fail(.usage, "hook add requires handler or handler_shellcode", .{});
        }
        return;
    }
    if (std.mem.eql(u8, action, "enable") or std.mem.eql(u8, action, "disable") or std.mem.eql(u8, action, "remove")) {
        const id = args.int("id") orelse return diag.fail(.usage, "hook {s} requires id", .{action});
        try cl.addFmt("--id={d}", .{id});
        return;
    }
    if (!std.mem.eql(u8, action, "list")) return diag.fail(.usage, "unknown hook action: {s}", .{action});
}

fn toolInject(cl: *Cli, args: Args, diag: *Diag) Error!void {
    try cl.add("inject");
    if (args.str("shellcode")) |s| {
        try cl.add("--shellcode");
        try cl.add(s);
    } else if (args.str("shellcode_file")) |f| {
        try cl.add("--shellcode-file");
        try cl.add(f);
    } else if (args.str("so")) |f| {
        try cl.add("--so");
        try cl.add(f);
    } else {
        return diag.fail(.usage, "inject requires shellcode, shellcode_file, or so", .{});
    }
    if (args.int("timeout_ms")) |t| try cl.addFmt("--timeout-ms={d}", .{t});
}

fn buildArgv(cl: *Cli, name: []const u8, args: Args, ctx: *cli.Context, diag: *Diag) Error!void {
    try cl.add("--json");
    if (args.int("pid")) |pid| {
        try cl.add("--pid");
        try cl.addFmt("{d}", .{pid});
    }
    if (std.mem.eql(u8, name, "list_processes")) {
        try cl.add("ps");
        try cl.opt("--filter", args.str("filter"));
        try cl.flag("--all", args.boolean("all"));
        return;
    }
    if (std.mem.eql(u8, name, "attach")) {
        try cl.add("attach");
        return;
    }
    if (std.mem.eql(u8, name, "regions")) {
        try cl.add("regions");
        try cl.flag("--writable", args.boolean("writable"));
        try cl.flag("--executable", args.boolean("executable"));
        try cl.flag("--private", args.boolean("private"));
        try cl.flag("--mapped", args.boolean("mapped"));
        try cl.opt("--filter", args.str("filter"));
        return;
    }
    if (std.mem.eql(u8, name, "read")) {
        try cl.add("read");
        try cl.add("--addr");
        try cl.add(args.str("addr") orelse return diag.fail(.usage, "read requires addr", .{}));
        try cl.opt("--type", args.str("type"));
        if (args.int("len")) |v| try cl.addFmt("--len={d}", .{v});
        if (args.int("count")) |v| try cl.addFmt("--count={d}", .{v});
        return;
    }
    if (std.mem.eql(u8, name, "scan")) return toolScan(cl, args, ctx, diag);
    if (std.mem.eql(u8, name, "write")) return toolWrite(cl, args, diag);
    if (std.mem.eql(u8, name, "freeze")) return toolFreeze(cl, args, diag);
    if (std.mem.eql(u8, name, "patch")) return toolPatch(cl, args, diag);
    if (std.mem.eql(u8, name, "hook")) return toolHook(cl, args, diag);
    if (std.mem.eql(u8, name, "inject")) return toolInject(cl, args, diag);
    if (std.mem.eql(u8, name, "batch")) {
        try cl.add("batch");
        try cl.add(args.str("file") orelse return diag.fail(.usage, "batch requires file", .{}));
        return;
    }
    if (std.mem.eql(u8, name, "schema")) {
        try cl.add("schema");
        return;
    }
    if (std.mem.eql(u8, name, "version")) {
        try cl.add("version");
        return;
    }
    return diag.fail(.usage, "unknown tool: {s}", .{name});
}

const tools_json =
    \\{"tools":[
    \\{"name":"list_processes","description":"List processes visible in /proc with pid, command, and command line.","inputSchema":{"type":"object","properties":{"filter":{"type":"string","description":"Case sensitive substring match on command or command line."},"all":{"type":"boolean","description":"Include processes from all users."}}}},
    \\{"name":"attach","description":"Verify ptrace access to a process and return its identity.","inputSchema":{"type":"object","properties":{"pid":{"type":"integer"}},"required":["pid"]}},
    \\{"name":"regions","description":"List memory regions of a process.","inputSchema":{"type":"object","properties":{"pid":{"type":"integer"},"writable":{"type":"boolean"},"executable":{"type":"boolean"},"private":{"type":"boolean"},"mapped":{"type":"boolean"},"filter":{"type":"string"}},"required":["pid"]}},
    \\{"name":"read","description":"Read values or raw bytes at an address in a process.","inputSchema":{"type":"object","properties":{"pid":{"type":"integer"},"addr":{"type":"string"},"type":{"type":"string"},"len":{"type":"integer"},"count":{"type":"integer"}},"required":["pid","addr"]}},
    \\{"name":"scan","description":"Scan process memory for a value, a change, or a pointer chain. JSON results are returned as MCP text content.","inputSchema":{"type":"object","properties":{"pid":{"type":"integer"},"type":{"type":"string","enum":["u8","u16","u32","u64","i8","i16","i32","i64","f32","f64","bytes","string"]},"mode":{"type":"string","enum":["exact","not_equal","greater","less","between","changed","unchanged","increased","decreased","unknown"]},"value":{"type":"string"},"value2":{"type":"string"},"snapshot":{"type":"string"},"pointer_to":{"type":"string"},"depth":{"type":"integer"},"max_offset":{"type":"integer"},"max_candidates":{"type":"integer"},"max_results":{"type":"integer"},"align":{"type":"integer"},"filter":{"type":"string"},"writable":{"type":"boolean"},"executable":{"type":"boolean"},"private":{"type":"boolean"},"mapped":{"type":"boolean"},"all_regions":{"type":"boolean"}},"required":["pid","type"]}},
    \\{"name":"write","description":"Write a typed value or raw hex bytes to process memory.","inputSchema":{"type":"object","properties":{"pid":{"type":"integer"},"addr":{"type":"string"},"type":{"type":"string"},"value":{"type":"string"},"bytes":{"type":"string"},"verify":{"type":"boolean"}},"required":["pid","addr"]}},
    \\{"name":"freeze","description":"Periodically rewrite a value to one or more addresses.","inputSchema":{"type":"object","properties":{"pid":{"type":"integer"},"addr":{"description":"Address string or array of address strings."},"type":{"type":"string"},"value":{"type":"string"},"interval_ms":{"type":"integer"},"duration_ms":{"type":"integer"},"restore":{"type":"boolean"}},"required":["pid","addr","type","value"]}},
    \\{"name":"patch","description":"Patch a file, restore a file backup, apply a patch set, or patch process memory.","inputSchema":{"type":"object","properties":{"pid":{"type":"integer"},"action":{"type":"string","enum":["file","restore","apply","mem","mem-restore","mem-set"]},"file":{"type":"string"},"pattern":{"type":"string"},"offset":{"type":"integer"},"replace":{"type":"string"},"nop":{"type":"integer"},"backup":{"type":"string"},"dry_run":{"type":"boolean"},"defs":{"type":"string"},"mode":{"type":"string","enum":["apply","restore","verify"]},"addr":{"type":"string"},"bytes":{"type":"string"},"verify":{"type":"boolean"}},"required":["action"]}},
    \\{"name":"hook","description":"List, install, enable, disable, or remove inline and GOT hooks.","inputSchema":{"type":"object","properties":{"pid":{"type":"integer"},"action":{"type":"string","enum":["list","add","enable","disable","remove"]},"kind":{"type":"string","enum":["inline","got"]},"addr":{"type":"string"},"symbol":{"type":"string"},"library":{"type":"string"},"handler":{"type":"string"},"handler_shellcode":{"type":"string"},"id":{"type":"integer"}},"required":["pid","action"]}},
    \\{"name":"inject","description":"Inject shellcode or dlopen a shared object in a process.","inputSchema":{"type":"object","properties":{"pid":{"type":"integer"},"shellcode":{"type":"string"},"shellcode_file":{"type":"string"},"so":{"type":"string"},"timeout_ms":{"type":"integer"}},"required":["pid"]}},
    \\{"name":"batch","description":"Run a batch script file and return the collected JSON output.","inputSchema":{"type":"object","properties":{"file":{"type":"string"}},"required":["file"]}},
    \\{"name":"schema","description":"Return the machine readable CLI schema.","inputSchema":{"type":"object","properties":{}}},
    \\{"name":"version","description":"Return the retread version.","inputSchema":{"type":"object","properties":{}}}
    \\]}
;

fn handleToolsCall(ctx: *cli.Context, gpa: Allocator, id: ?std.json.Value, params: ?std.json.Value, seq: usize) void {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var diag: Diag = .{};
    const p = params orelse {
        sendError(gpa, id, -32602, "tools/call requires params");
        return;
    };
    if (p != .object) {
        sendError(gpa, id, -32602, "tools/call params must be an object");
        return;
    }
    const name = switch (p.object.get("name") orelse {
        sendError(gpa, id, -32602, "tools/call requires a tool name");
        return;
    }) {
        .string => |s| s,
        else => {
            sendError(gpa, id, -32602, "tool name must be a string");
            return;
        },
    };
    var args: Args = .{};
    if (p.object.get("arguments")) |av| {
        if (av == .object) args.map = av.object;
    }
    var cli_args: Cli = .{ .a = a };
    buildArgv(&cli_args, name, args, ctx, &diag) catch {
        sendError(gpa, id, -32602, diag.message());
        return;
    };
    const cap = capture(ctx, a, cli_args.items.items, seq, &diag) catch {
        sendError(gpa, id, -32603, diag.message());
        return;
    };
    sendCapture(gpa, id, cap, &diag);
    if (cap.ok) {
        if (std.mem.eql(u8, name, "attach")) {
            if (args.int("pid")) |pid| {
                if (pid > 0) ctx.default_pid = @intCast(pid);
            }
        }
    }
}

fn handleMessage(ctx: *cli.Context, gpa: Allocator, line: []const u8, seq: usize) void {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const parsed = std.json.parseFromSliceLeaky(std.json.Value, a, line, .{}) catch {
        sendError(gpa, null, -32700, "parse error");
        return;
    };
    if (parsed != .object) {
        sendError(gpa, null, -32600, "invalid request");
        return;
    }
    const obj = parsed.object;
    const id: ?std.json.Value = obj.get("id");
    const method = switch (obj.get("method") orelse {
        sendError(gpa, id, -32600, "missing method");
        return;
    }) {
        .string => |s| s,
        else => {
            sendError(gpa, id, -32600, "method must be a string");
            return;
        },
    };
    const is_notification = id == null or id.? == .null;

    if (std.mem.eql(u8, method, "initialize")) {
        if (is_notification) return;
        var list: std.ArrayList(u8) = .empty;
        defer list.deinit(gpa);
        appendFmt(&list, gpa, "{{\"protocolVersion\":\"{s}\",\"capabilities\":{{\"tools\":{{\"listChanged\":false}}}},\"serverInfo\":{{\"name\":\"retread\",\"version\":\"{s}\"}}}}", .{ PROTOCOL_VERSION, cli.VERSION }) catch return;
        sendResult(gpa, id, list.items);
        return;
    }
    if (std.mem.eql(u8, method, "notifications/initialized") or std.mem.eql(u8, method, "initialized")) return;
    if (std.mem.eql(u8, method, "notifications/cancelled")) return;
    if (std.mem.eql(u8, method, "ping")) {
        if (is_notification) return;
        sendResult(gpa, id, "{}");
        return;
    }
    if (std.mem.eql(u8, method, "logging/setLevel")) {
        if (is_notification) return;
        sendResult(gpa, id, "{}");
        return;
    }
    if (std.mem.eql(u8, method, "tools/list")) {
        if (is_notification) return;
        sendResultCompact(gpa, id, tools_json);
        return;
    }
    if (std.mem.eql(u8, method, "tools/call")) {
        if (is_notification) return;
        handleToolsCall(ctx, gpa, id, obj.get("params"), seq);
        return;
    }
    if (std.mem.eql(u8, method, "resources/list")) {
        if (is_notification) return;
        sendResult(gpa, id, "{\"resources\":[]}");
        return;
    }
    if (std.mem.eql(u8, method, "prompts/list")) {
        if (is_notification) return;
        sendResult(gpa, id, "{\"prompts\":[]}");
        return;
    }
    if (std.mem.eql(u8, method, "shutdown")) {
        if (is_notification) return;
        sendResult(gpa, id, "{}");
        return;
    }
    if (is_notification) return;
    sendError(gpa, id, -32601, "method not found");
}

pub fn run(ctx: *cli.Context, diag: *Diag) Error!void {
    util.mkdirP(ctx.state_dir, diag) catch {};
    if (ctx.default_pid == null) {
        if (util.getEnv("RETREAD_PID")) |value| {
            if (std.fmt.parseInt(i32, value, 10)) |pid| {
                if (pid > 0) ctx.default_pid = pid;
            } else |_| {}
        }
    }
    var buffer: std.ArrayList(u8) = .empty;
    defer buffer.deinit(ctx.gpa);
    var seq: usize = 0;
    var chunk: [8192]u8 = undefined;
    var eof = false;
    while (!eof) {
        const n = util.readFd(0, &chunk) catch |e| {
            if (e == error.Interrupted) break;
            return e;
        };
        if (n == 0) eof = true;
        buffer.appendSlice(ctx.gpa, chunk[0..n]) catch return error.OutOfMemory;
        if (buffer.items.len > MAX_LINE_BYTES) return diag.fail(.usage, "request exceeds {d} bytes", .{MAX_LINE_BYTES});
        while (std.mem.indexOfScalar(u8, buffer.items, '\n')) |idx| {
            const line = buffer.items[0..idx];
            const trimmed = std.mem.trim(u8, line, " \t\r");
            if (trimmed.len > 0) {
                seq += 1;
                handleMessage(ctx, ctx.gpa, trimmed, seq);
            }
            const rest = buffer.items.len - (idx + 1);
            std.mem.copyForwards(u8, buffer.items[0..rest], buffer.items[idx + 1 ..]);
            buffer.shrinkRetainingCapacity(rest);
        }
        if (eof and buffer.items.len > 0) {
            const trimmed = std.mem.trim(u8, buffer.items, " \t\r\n");
            if (trimmed.len > 0) {
                seq += 1;
                handleMessage(ctx, ctx.gpa, trimmed, seq);
            }
            buffer.clearRetainingCapacity();
        }
    }
}

test "json-rpc id echo" {
    const gpa = std.testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    var parsed = try std.json.parseFromSlice(std.json.Value, gpa, "{\"id\":42}", .{});
    defer parsed.deinit();
    try appendId(&list, gpa, parsed.value.object.get("id"));
    try std.testing.expectEqualStrings("42", list.items);
}
