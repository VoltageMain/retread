const std = @import("std");
const err = @import("err.zig");
const util = @import("util.zig");
const cli = @import("cli.zig");
const signals = @import("signals.zig");

pub fn main(init: std.process.Init) !void {
    signals.install();
    const gpa = init.gpa;
    var args_list: std.ArrayList([]const u8) = .empty;
    defer args_list.deinit(gpa);
    var it = init.minimal.args.iterate();
    while (it.next()) |arg| {
        args_list.append(gpa, arg) catch std.process.exit(1);
    }
    const argv: []const []const u8 = if (args_list.items.len > 0) args_list.items[1..] else args_list.items;
    var out: util.Out = .{ .gpa = gpa };
    var diag: err.Diag = .{};
    const state_dir = util.stateDirAlloc(gpa, null) catch std.process.exit(1);
    defer gpa.free(state_dir);
    var ctx: cli.Context = .{ .gpa = gpa, .out = &out, .state_dir = state_dir };
    cli.execute(&ctx, argv, &diag) catch |e| {
        if (ctx.exit_override) |code| std.process.exit(code);
        const kind = if (diag.len > 0) diag.kind else err.Kind.fromError(e);
        const msg = if (diag.len > 0) diag.message() else @errorName(e);
        out.reportError(kind, msg);
        std.process.exit(kind.exitCode());
    };
    if (ctx.exit_override) |code| std.process.exit(code);
}

test {
    _ = @import("err.zig");
    _ = @import("util.zig");
    _ = @import("os.zig");
    _ = @import("value.zig");
    _ = @import("scan.zig");
    _ = @import("elf.zig");
    _ = @import("state.zig");
    _ = @import("patch.zig");
    _ = @import("x86.zig");
    _ = @import("hook.zig");
    _ = @import("inject.zig");
    _ = @import("schema.zig");
    _ = @import("batch.zig");
    _ = @import("tui.zig");
    _ = @import("mcp.zig");
    _ = @import("cli.zig");
}
