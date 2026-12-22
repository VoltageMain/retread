const std = @import("std");

var interrupted = std.atomic.Value(bool).init(false);

fn handler(_: std.posix.SIG) callconv(.c) void {
    interrupted.store(true, .seq_cst);
}

pub fn install() void {
    var act: std.posix.Sigaction = .{
        .handler = .{ .handler = handler },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(.INT, &act, null);
    std.posix.sigaction(.TERM, &act, null);
}

pub fn isInterrupted() bool {
    return interrupted.load(.seq_cst);
}

pub fn reset() void {
    interrupted.store(false, .seq_cst);
}
