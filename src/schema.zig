const std = @import("std");
const err = @import("err.zig");
const util = @import("util.zig");

pub const Allocator = std.mem.Allocator;
pub const Error = err.Error;
pub const Diag = err.Diag;

fn raw(list: *std.ArrayList(u8), gpa: Allocator, s: []const u8) Error!void {
    list.appendSlice(gpa, s) catch return error.OutOfMemory;
}

fn str(list: *std.ArrayList(u8), gpa: Allocator, s: []const u8) Error!void {
    try util.appendJsonString(gpa, list, s);
}

fn opt(list: *std.ArrayList(u8), gpa: Allocator, name: []const u8, value: ?[]const u8, desc: []const u8) Error!void {
    try raw(list, gpa, "{\"name\":");
    try str(list, gpa, name);
    if (value) |v| {
        try raw(list, gpa, ",\"value\":");
        try str(list, gpa, v);
    }
    try raw(list, gpa, ",\"description\":");
    try str(list, gpa, desc);
    try raw(list, gpa, "}");
}

fn command(list: *std.ArrayList(u8), gpa: Allocator, name: []const u8, summary: []const u8, options: []const []const u8) Error!void {
    _ = name;
    try raw(list, gpa, "{\"summary\":");
    try str(list, gpa, summary);
    try raw(list, gpa, ",\"options\":[");
    for (options, 0..) |o, i| {
        if (i > 0) try raw(list, gpa, ",");
        try raw(list, gpa, o);
    }
    try raw(list, gpa, "]}");
}

pub fn jsonAlloc(gpa: Allocator, diag: *Diag) Error![]u8 {
    _ = diag;
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    try raw(&list, gpa, "{\"name\":\"retread\",\"version\":\"0.1.0\",\"exit_codes\":{");
    const codes = [_]struct { code: u8, name: []const u8, desc: []const u8 }{
        .{ .code = 0, .name = "OK", .desc = "success" },
        .{ .code = 1, .name = "RUNTIME", .desc = "general runtime failure" },
        .{ .code = 2, .name = "USAGE", .desc = "invalid arguments or unsupported option combination" },
        .{ .code = 3, .name = "PERMISSION", .desc = "permission denied" },
        .{ .code = 4, .name = "NOT_FOUND", .desc = "process, symbol, pattern, or state entry not found" },
        .{ .code = 5, .name = "VERIFY", .desc = "verification failed or target bytes did not match" },
        .{ .code = 6, .name = "IO", .desc = "file or state I/O failure" },
        .{ .code = 7, .name = "TIMEOUT", .desc = "operation timed out" },
        .{ .code = 8, .name = "UNSUPPORTED", .desc = "unsupported instruction, type, or operation" },
        .{ .code = 9, .name = "BATCH", .desc = "batch parse or execution failure" },
        .{ .code = 130, .name = "INTERRUPTED", .desc = "interrupted by signal" },
    };
    for (codes, 0..) |c, i| {
        if (i > 0) try raw(&list, gpa, ",");
        var buf: [16]u8 = undefined;
        const k = std.fmt.bufPrint(&buf, "{d}", .{c.code}) catch unreachable;
        try str(&list, gpa, k);
        try raw(&list, gpa, ":{\"name\":");
        try str(&list, gpa, c.name);
        try raw(&list, gpa, ",\"description\":");
        try str(&list, gpa, c.desc);
        try raw(&list, gpa, "}");
    }
    try raw(&list, gpa, "},\"value_types\":[\"u8\",\"u16\",\"u32\",\"u64\",\"i8\",\"i16\",\"i32\",\"i64\",\"f32\",\"f64\",\"bytes\",\"string\"],");
    try raw(&list, gpa, "\"scan_modes\":[\"exact\",\"not_equal\",\"greater\",\"less\",\"between\",\"changed\",\"unchanged\",\"increased\",\"decreased\",\"unknown\"],");
    try raw(&list, gpa, "\"global_flags\":[");
    try opt(&list, gpa, "--pid", "PID", "Target process id.");
    try raw(&list, gpa, ",");
    try opt(&list, gpa, "--json", null, "Emit JSON output.");
    try raw(&list, gpa, ",");
    try opt(&list, gpa, "--verbose", null, "Emit diagnostic output on stderr.");
    try raw(&list, gpa, ",");
    try opt(&list, gpa, "--quiet", null, "Suppress non-essential output.");
    try raw(&list, gpa, ",");
    try opt(&list, gpa, "--no-color", null, "Disable ANSI color.");
    try raw(&list, gpa, ",");
    try opt(&list, gpa, "--state-dir", "DIR", "Override the state directory.");
    try raw(&list, gpa, "],\"commands\":{");

    try raw(&list, gpa, "\"ps\":");
    try command(&list, gpa, "ps", "List processes.", &.{
        "{\"name\":\"--filter\",\"value\":\"TEXT\"}",
        "{\"name\":\"--all\"}",
    });
    try raw(&list, gpa, ",\"attach\":");
    try command(&list, gpa, "attach", "Verify attach permission and print process information.", &.{
        "{\"name\":\"--pid\",\"value\":\"PID\"}",
    });
    try raw(&list, gpa, ",\"regions\":");
    try command(&list, gpa, "regions", "List memory regions.", &.{
        "{\"name\":\"--pid\",\"value\":\"PID\"}",
        "{\"name\":\"--writable\"}",
        "{\"name\":\"--executable\"}",
        "{\"name\":\"--private\"}",
        "{\"name\":\"--mapped\"}",
        "{\"name\":\"--filter\",\"value\":\"TEXT\"}",
    });
    try raw(&list, gpa, ",\"read\":");
    try command(&list, gpa, "read", "Read values or bytes from process memory.", &.{
        "{\"name\":\"--pid\",\"value\":\"PID\"}",
        "{\"name\":\"--addr\",\"value\":\"ADDR\"}",
        "{\"name\":\"--type\",\"value\":\"TYPE\"}",
        "{\"name\":\"--len\",\"value\":\"N\"}",
        "{\"name\":\"--count\",\"value\":\"N\"}",
    });
    try raw(&list, gpa, ",\"scan\":");
    try command(&list, gpa, "scan", "Scan memory for values or pointers.", &.{
        "{\"name\":\"--pid\",\"value\":\"PID\"}",
        "{\"name\":\"--type\",\"value\":\"TYPE\"}",
        "{\"name\":\"--mode\",\"value\":\"MODE\"}",
        "{\"name\":\"--value\",\"value\":\"VALUE\"}",
        "{\"name\":\"--value2\",\"value\":\"VALUE\"}",
        "{\"name\":\"--snapshot\",\"value\":\"FILE\"}",
        "{\"name\":\"--max-results\",\"value\":\"N\"}",
        "{\"name\":\"--max-snapshot-bytes\",\"value\":\"N\"}",
        "{\"name\":\"--max-region-size\",\"value\":\"N\"}",
        "{\"name\":\"--writable\"}",
        "{\"name\":\"--executable\"}",
        "{\"name\":\"--private\"}",
        "{\"name\":\"--mapped\"}",
        "{\"name\":\"--all-regions\"}",
        "{\"name\":\"--filter\",\"value\":\"TEXT\"}",
        "{\"name\":\"--align\",\"value\":\"N\"}",
        "{\"name\":\"--pointer-to\",\"value\":\"ADDR\"}",
        "{\"name\":\"--depth\",\"value\":\"N\"}",
        "{\"name\":\"--max-offset\",\"value\":\"N\"}",
        "{\"name\":\"--max-candidates\",\"value\":\"N\"}",
    });
    try raw(&list, gpa, ",\"write\":");
    try command(&list, gpa, "write", "Write a typed value or raw bytes to memory.", &.{
        "{\"name\":\"--pid\",\"value\":\"PID\"}",
        "{\"name\":\"--addr\",\"value\":\"ADDR\"}",
        "{\"name\":\"--type\",\"value\":\"TYPE\"}",
        "{\"name\":\"--value\",\"value\":\"VALUE\"}",
        "{\"name\":\"--bytes\",\"value\":\"HEX\"}",
        "{\"name\":\"--verify\"}",
    });
    try raw(&list, gpa, ",\"freeze\":");
    try command(&list, gpa, "freeze", "Periodically write a value to one or more addresses.", &.{
        "{\"name\":\"--pid\",\"value\":\"PID\"}",
        "{\"name\":\"--addr\",\"value\":\"ADDR\"}",
        "{\"name\":\"--type\",\"value\":\"TYPE\"}",
        "{\"name\":\"--value\",\"value\":\"VALUE\"}",
        "{\"name\":\"--interval-ms\",\"value\":\"N\"}",
        "{\"name\":\"--duration-ms\",\"value\":\"N\"}",
        "{\"name\":\"--restore\"}",
    });
    try raw(&list, gpa, ",\"patch\":");
    try command(&list, gpa, "patch", "Patch files or memory. Subcommands: file, restore, apply, mem, mem-restore, mem-set.", &.{
        "{\"name\":\"--file\",\"value\":\"PATH\"}",
        "{\"name\":\"--pattern\",\"value\":\"PATTERN\"}",
        "{\"name\":\"--offset\",\"value\":\"N\"}",
        "{\"name\":\"--replace\",\"value\":\"HEX\"}",
        "{\"name\":\"--nop\",\"value\":\"N\"}",
        "{\"name\":\"--backup\",\"value\":\"PATH\"}",
        "{\"name\":\"--defs\",\"value\":\"PATH\"}",
        "{\"name\":\"--addr\",\"value\":\"ADDR\"}",
        "{\"name\":\"--bytes\",\"value\":\"HEX\"}",
        "{\"name\":\"--action\",\"value\":\"apply|restore|verify\"}",
        "{\"name\":\"--dry-run\"}",
        "{\"name\":\"--verify\"}",
    });
    try raw(&list, gpa, ",\"hook\":");
    try command(&list, gpa, "hook", "Manage inline and GOT hooks. Subcommands: list, add, enable, disable, remove.", &.{
        "{\"name\":\"--pid\",\"value\":\"PID\"}",
        "{\"name\":\"--id\",\"value\":\"N\"}",
        "{\"name\":\"--kind\",\"value\":\"inline|got\"}",
        "{\"name\":\"--addr\",\"value\":\"ADDR\"}",
        "{\"name\":\"--symbol\",\"value\":\"NAME\"}",
        "{\"name\":\"--library\",\"value\":\"NAME\"}",
        "{\"name\":\"--handler\",\"value\":\"ADDR\"}",
        "{\"name\":\"--handler-shellcode\",\"value\":\"HEX\"}",
    });
    try raw(&list, gpa, ",\"inject\":");
    try command(&list, gpa, "inject", "Inject shellcode or a shared object.", &.{
        "{\"name\":\"--pid\",\"value\":\"PID\"}",
        "{\"name\":\"--shellcode\",\"value\":\"HEX\"}",
        "{\"name\":\"--shellcode-file\",\"value\":\"PATH\"}",
        "{\"name\":\"--so\",\"value\":\"PATH\"}",
        "{\"name\":\"--timeout-ms\",\"value\":\"N\"}",
    });
    try raw(&list, gpa, ",\"batch\":");
    try command(&list, gpa, "batch", "Run a batch script.", &.{
        "{\"name\":\"FILE\"}",
    });
    try raw(&list, gpa, ",\"tui\":");
    try command(&list, gpa, "tui", "Start the interactive terminal interface.", &.{
        "{\"name\":\"--pid\",\"value\":\"PID\"}",
    });
    try raw(&list, gpa, ",\"schema\":");
    try command(&list, gpa, "schema", "Emit this machine-readable schema.", &.{});
    try raw(&list, gpa, ",\"version\":");
    try command(&list, gpa, "version", "Print the version.", &.{});
    try raw(&list, gpa, ",\"help\":");
    try command(&list, gpa, "help", "Print help or the schema with --json.", &.{});
    try raw(&list, gpa, ",\"mcp\":");
    try command(&list, gpa, "mcp", "Run the MCP stdio server.", &.{});
    try raw(&list, gpa, "}}");
    return list.toOwnedSlice(gpa) catch return error.OutOfMemory;
}

pub fn emit(out: *util.Out, diag: *Diag) Error!void {
    const s = try jsonAlloc(out.gpa, diag);
    defer out.gpa.free(s);
    try out.write(s);
    try out.write("\n");
}
