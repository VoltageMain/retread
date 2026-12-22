const std = @import("std");

pub const Error = error{
    Runtime,
    Usage,
    Permission,
    NotFound,
    Verify,
    Io,
    Timeout,
    Unsupported,
    Batch,
    Interrupted,
    OutOfMemory,
};

pub const Kind = enum {
    runtime,
    usage,
    permission,
    not_found,
    verify,
    io,
    timeout,
    unsupported,
    batch,
    interrupted,

    pub fn exitCode(self: Kind) u8 {
        return switch (self) {
            .runtime => 1,
            .usage => 2,
            .permission => 3,
            .not_found => 4,
            .verify => 5,
            .io => 6,
            .timeout => 7,
            .unsupported => 8,
            .batch => 9,
            .interrupted => 130,
        };
    }

    pub fn name(self: Kind) []const u8 {
        return switch (self) {
            .runtime => "RUNTIME",
            .usage => "USAGE",
            .permission => "PERMISSION",
            .not_found => "NOT_FOUND",
            .verify => "VERIFY",
            .io => "IO",
            .timeout => "TIMEOUT",
            .unsupported => "UNSUPPORTED",
            .batch => "BATCH",
            .interrupted => "INTERRUPTED",
        };
    }

    pub fn fromError(err: Error) Kind {
        return switch (err) {
            error.Runtime => .runtime,
            error.Usage => .usage,
            error.Permission => .permission,
            error.NotFound => .not_found,
            error.Verify => .verify,
            error.Io => .io,
            error.Timeout => .timeout,
            error.Unsupported => .unsupported,
            error.Batch => .batch,
            error.Interrupted => .interrupted,
            error.OutOfMemory => .runtime,
        };
    }

    pub fn toError(self: Kind) Error {
        return switch (self) {
            .runtime => error.Runtime,
            .usage => error.Usage,
            .permission => error.Permission,
            .not_found => error.NotFound,
            .verify => error.Verify,
            .io => error.Io,
            .timeout => error.Timeout,
            .unsupported => error.Unsupported,
            .batch => error.Batch,
            .interrupted => error.Interrupted,
        };
    }
};

pub const Diag = struct {
    kind: Kind = .runtime,
    buf: [1024]u8 = undefined,
    len: usize = 0,

    pub fn clear(self: *Diag) void {
        self.len = 0;
        self.kind = .runtime;
    }

    pub fn message(self: *const Diag) []const u8 {
        return self.buf[0..self.len];
    }

    pub fn set(self: *Diag, kind: Kind, comptime fmt: []const u8, args: anytype) Error {
        self.kind = kind;
        const written = std.fmt.bufPrint(&self.buf, fmt, args) catch blk: {
            const keep = self.buf.len - 3;
            self.buf[keep] = '.';
            self.buf[keep + 1] = '.';
            self.buf[keep + 2] = '.';
            break :blk self.buf[0..self.buf.len];
        };
        self.len = written.len;
        return kind.toError();
    }

    pub fn fail(self: *Diag, kind: Kind, comptime fmt: []const u8, args: anytype) Error {
        return self.set(kind, fmt, args);
    }

    pub fn failWith(self: *Diag, kind: Kind, msg: []const u8) Error {
        return self.set(kind, "{s}", .{msg});
    }

    pub fn fromError(self: *Diag, err: Error) Error {
        const kind = Kind.fromError(err);
        if (self.len == 0) {
            _ = self.set(kind, "{s}", .{@errorName(err)});
        }
        return err;
    }
};

test "exit codes are stable" {
    try std.testing.expectEqual(@as(u8, 0), @as(u8, 0));
    try std.testing.expectEqual(@as(u8, 2), Kind.usage.exitCode());
    try std.testing.expectEqual(@as(u8, 3), Kind.permission.exitCode());
    try std.testing.expectEqual(@as(u8, 5), Kind.verify.exitCode());
    try std.testing.expectEqual(@as(u8, 8), Kind.unsupported.exitCode());
    try std.testing.expectEqual(@as(u8, 130), Kind.interrupted.exitCode());
}

test "diagnostic records kind and message" {
    var d: Diag = .{};
    const e = d.fail(.permission, "attach {d}: {s}", .{ 42, "denied" });
    try std.testing.expect(e == error.Permission);
    try std.testing.expectEqual(Kind.permission, d.kind);
    try std.testing.expectEqualStrings("attach 42: denied", d.message());
}
