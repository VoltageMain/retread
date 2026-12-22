const std = @import("std");
const err = @import("err.zig");
const c = std.c;

pub const Allocator = std.mem.Allocator;
pub const Error = err.Error;
pub const Diag = err.Diag;

pub fn errnoName(e: c.E) []const u8 {
    return @tagName(e);
}

pub fn mapErrno(e: c.E, diag: *Diag, comptime what: []const u8, path: []const u8) Error {
    return switch (e) {
        .ACCES, .PERM => diag.fail(.permission, what ++ " {s}: permission denied", .{path}),
        .NOENT, .SRCH => diag.fail(.not_found, what ++ " {s}: not found", .{path}),
        .NOMEM => diag.fail(.runtime, what ++ " {s}: out of memory", .{path}),
        .INVAL => diag.fail(.usage, what ++ " {s}: invalid argument", .{path}),
        .BUSY => diag.fail(.timeout, what ++ " {s}: resource busy", .{path}),
        else => diag.fail(.io, what ++ " {s}: {s}", .{ path, errnoName(e) }),
    };
}

pub fn writeAll(fd: i32, bytes: []const u8) Error!void {
    var off: usize = 0;
    while (off < bytes.len) {
        const n = c.write(fd, bytes.ptr + off, bytes.len - off);
        if (n < 0) {
            const e = c.errno(n);
            if (e == .INTR) continue;
            return error.Io;
        }
        if (n == 0) return error.Io;
        off += @intCast(n);
    }
}

pub fn readFd(fd: i32, buf: []u8) Error!usize {
    while (true) {
        const n = c.read(fd, buf.ptr, buf.len);
        if (n < 0) {
            const e = c.errno(n);
            if (e == .INTR) continue;
            return error.Io;
        }
        return @intCast(n);
    }
}

pub fn readFileAlloc(gpa: Allocator, path: []const u8, max_bytes: usize, diag: *Diag) Error![]u8 {
    const path_z = gpa.dupeSentinel(u8, path, 0) catch return error.OutOfMemory;
    defer gpa.free(path_z);
    const fd = c.open(path_z.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, @as(c_uint, 0));
    if (fd < 0) return mapErrno(c.errno(fd), diag, "open", path);
    defer _ = c.close(fd);

    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    var buf: [65536]u8 = undefined;
    while (true) {
        const n = c.read(fd, &buf, buf.len);
        if (n < 0) {
            const e = c.errno(n);
            if (e == .INTR) continue;
            return mapErrno(e, diag, "read", path);
        }
        if (n == 0) break;
        const un: usize = @intCast(n);
        if (list.items.len + un > max_bytes) {
            return diag.fail(.io, "read {s}: file exceeds {d} byte limit", .{ path, max_bytes });
        }
        list.appendSlice(gpa, buf[0..un]) catch return error.OutOfMemory;
    }
    return list.toOwnedSlice(gpa) catch return error.OutOfMemory;
}

pub fn fileExists(path: []const u8) bool {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    if (path.len >= buf.len) return false;
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    return c.access(@ptrCast(&buf), 0) == 0;
}

pub fn fileMode(path: []const u8, diag: *Diag) Error!u16 {
    const path_z = std.heap.page_allocator.dupeSentinel(u8, path, 0) catch return error.OutOfMemory;
    defer std.heap.page_allocator.free(path_z);
    var stx: std.os.linux.Statx = undefined;
    const rc = c.statx(std.os.linux.AT.FDCWD, path_z.ptr, 0, .{ .MODE = true }, &stx);
    if (rc < 0) return mapErrno(c.errno(rc), diag, "stat", path);
    return stx.mode;
}

pub fn writeFileAtomic(gpa: Allocator, path: []const u8, data: []const u8, mode: ?u16, diag: *Diag) Error!void {
    const pid = c.getpid();
    const tmp_path = std.fmt.allocPrint(gpa, "{s}.retread.tmp.{d}", .{ path, pid }) catch return error.OutOfMemory;
    defer gpa.free(tmp_path);
    const tmp_z = gpa.dupeSentinel(u8, tmp_path, 0) catch return error.OutOfMemory;
    defer gpa.free(tmp_z);

    const fd = c.open(tmp_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, @as(c_uint, 0o644));
    if (fd < 0) return mapErrno(c.errno(fd), diag, "create", tmp_path);
    var closed = false;
    defer if (!closed) {
        _ = c.close(fd);
    };

    var off: usize = 0;
    while (off < data.len) {
        const n = c.write(fd, data.ptr + off, data.len - off);
        if (n < 0) {
            const e = c.errno(n);
            if (e == .INTR) continue;
            _ = c.unlink(tmp_z.ptr);
            return mapErrno(e, diag, "write", tmp_path);
        }
        if (n == 0) {
            _ = c.unlink(tmp_z.ptr);
            return diag.fail(.io, "write {s}: short write", .{tmp_path});
        }
        off += @intCast(n);
    }
    if (c.fsync(fd) < 0) {
        const e = c.errno(-1);
        _ = c.close(fd);
        closed = true;
        _ = c.unlink(tmp_z.ptr);
        return mapErrno(e, diag, "fsync", tmp_path);
    }
    if (c.close(fd) < 0) {
        closed = true;
        _ = c.unlink(tmp_z.ptr);
        return diag.fail(.io, "close {s} failed", .{tmp_path});
    }
    closed = true;
    if (mode) |m| {
        _ = c.chmod(tmp_z.ptr, @intCast(m & 0o7777));
    }
    const path_z = gpa.dupeSentinel(u8, path, 0) catch return error.OutOfMemory;
    defer gpa.free(path_z);
    if (c.rename(tmp_z.ptr, path_z.ptr) < 0) {
        const e = c.errno(-1);
        _ = c.unlink(tmp_z.ptr);
        return mapErrno(e, diag, "rename", path);
    }
}

pub fn copyFile(gpa: Allocator, src: []const u8, dst: []const u8, diag: *Diag) Error!void {
    const data = try readFileAlloc(gpa, src, 512 * 1024 * 1024, diag);
    defer gpa.free(data);
    const mode = fileMode(src, diag) catch null;
    try writeFileAtomic(gpa, dst, data, mode, diag);
}

pub fn getEnv(name: []const u8) ?[]const u8 {
    var buf: [256]u8 = undefined;
    if (name.len + 1 > buf.len) return null;
    @memcpy(buf[0..name.len], name);
    buf[name.len] = 0;
    const p = c.getenv(@ptrCast(&buf)) orelse return null;
    return std.mem.span(p);
}

pub fn getEnvAlloc(gpa: Allocator, name: []const u8) Error!?[]u8 {
    const v = getEnv(name) orelse return null;
    return gpa.dupe(u8, v) catch return error.OutOfMemory;
}

pub fn homeDir() []const u8 {
    return getEnv("HOME") orelse "/tmp";
}

pub fn stateDirAlloc(gpa: Allocator, override: ?[]const u8) Error![]u8 {
    if (override) |d| return gpa.dupe(u8, d) catch return error.OutOfMemory;
    if (getEnv("RETREAD_STATE_DIR")) |d| return gpa.dupe(u8, d) catch return error.OutOfMemory;
    return std.fmt.allocPrint(gpa, "{s}/.retread", .{homeDir()}) catch return error.OutOfMemory;
}

pub fn joinPath(gpa: Allocator, a: []const u8, b: []const u8) Error![]u8 {
    if (a.len == 0) return gpa.dupe(u8, b) catch return error.OutOfMemory;
    if (b.len == 0) return gpa.dupe(u8, a) catch return error.OutOfMemory;
    if (a[a.len - 1] == '/') return std.fmt.allocPrint(gpa, "{s}{s}", .{ a, b }) catch return error.OutOfMemory;
    return std.fmt.allocPrint(gpa, "{s}/{s}", .{ a, b }) catch return error.OutOfMemory;
}

pub fn basename(path: []const u8) []const u8 {
    if (std.mem.lastIndexOfScalar(u8, path, '/')) |i| return path[i + 1 ..];
    return path;
}

pub fn dirname(path: []const u8) []const u8 {
    if (std.mem.lastIndexOfScalar(u8, path, '/')) |i| {
        if (i == 0) return "/";
        return path[0..i];
    }
    return ".";
}

pub fn mkdirP(path: []const u8, diag: *Diag) Error!void {
    if (path.len == 0) return;
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    if (path.len >= buf.len) return diag.fail(.io, "path too long: {s}", .{path});
    @memcpy(buf[0..path.len], path);
    var i: usize = 0;
    while (i <= path.len) : (i += 1) {
        if (i == path.len or buf[i] == '/') {
            if (i == 0) continue;
            const saved = if (i < path.len) buf[i] else 0;
            buf[i] = 0;
            const rc = c.mkdir(@ptrCast(&buf), 0o755);
            if (rc < 0) {
                const e = c.errno(rc);
                if (e != .EXIST) {
                    if (i < path.len) buf[i] = saved;
                    return mapErrno(e, diag, "mkdir", path);
                }
            }
            if (i < path.len) buf[i] = saved;
        }
    }
}

pub fn sleepMs(ms: u64) void {
    var req: c.timespec = .{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * 1_000_000),
    };
    while (c.nanosleep(&req, &req) < 0) {
        if (c.errno(-1) != .INTR) break;
    }
}

pub fn nowMs() u64 {
    var ts: c.timespec = undefined;
    if (c.clock_gettime(.MONOTONIC, &ts) < 0) return 0;
    return @as(u64, @intCast(ts.sec)) * 1000 + @as(u64, @intCast(ts.nsec)) / 1_000_000;
}

pub fn parseU64(s: []const u8) Error!u64 {
    if (s.len == 0) return error.Usage;
    var t = s;
    var base: u8 = 10;
    if (t.len >= 2 and t[0] == '0' and (t[1] == 'x' or t[1] == 'X')) {
        base = 16;
        t = t[2..];
    }
    if (t.len == 0) return error.Usage;
    return std.fmt.parseInt(u64, t, base) catch return error.Usage;
}

pub fn parseI64(s: []const u8) Error!i64 {
    if (s.len == 0) return error.Usage;
    var neg = false;
    var t = s;
    if (t[0] == '-') {
        neg = true;
        t = t[1..];
    } else if (t[0] == '+') {
        t = t[1..];
    }
    const mag = try parseU64(t);
    if (neg) {
        if (mag > @as(u64, @intCast(std.math.maxInt(i64))) + 1) return error.Usage;
        if (mag == @as(u64, @intCast(std.math.maxInt(i64))) + 1) return std.math.minInt(i64);
        return -@as(i64, @intCast(mag));
    }
    if (mag > std.math.maxInt(i64)) return error.Usage;
    return @intCast(mag);
}

pub fn parseAddr(s: []const u8) Error!u64 {
    return parseU64(s);
}

pub fn hexVal(ch: u8) ?u8 {
    return switch (ch) {
        '0'...'9' => ch - '0',
        'a'...'f' => ch - 'a' + 10,
        'A'...'F' => ch - 'A' + 10,
        else => null,
    };
}

pub fn parseHexBytes(gpa: Allocator, s: []const u8) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var hi: ?u8 = null;
    var i: usize = 0;
    var t = s;
    if (t.len >= 2 and t[0] == '0' and (t[1] == 'x' or t[1] == 'X')) t = t[2..];
    while (i < t.len) : (i += 1) {
        const ch = t[i];
        if (ch == ' ' or ch == '\t' or ch == '\n' or ch == '\r' or ch == '_' or ch == ',') {
            if (hi != null) return error.Usage;
            continue;
        }
        const v = hexVal(ch) orelse return error.Usage;
        if (hi) |h| {
            out.append(gpa, (h << 4) | v) catch return error.OutOfMemory;
            hi = null;
        } else {
            hi = v;
        }
    }
    if (hi != null) return error.Usage;
    return out.toOwnedSlice(gpa) catch return error.OutOfMemory;
}

pub fn formatHexAlloc(gpa: Allocator, bytes: []const u8) Error![]u8 {
    const out = gpa.alloc(u8, bytes.len * 2) catch return error.OutOfMemory;
    const digits = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        out[i * 2] = digits[b >> 4];
        out[i * 2 + 1] = digits[b & 0xf];
    }
    return out;
}

pub fn formatHexBuf(buf: []u8, bytes: []const u8) []const u8 {
    const digits = "0123456789abcdef";
    const n = @min(buf.len / 2, bytes.len);
    for (bytes[0..n], 0..) |b, i| {
        buf[i * 2] = digits[b >> 4];
        buf[i * 2 + 1] = digits[b & 0xf];
    }
    return buf[0 .. n * 2];
}

pub fn appendJsonString(gpa: Allocator, list: *std.ArrayList(u8), s: []const u8) Error!void {
    list.append(gpa, '"') catch return error.OutOfMemory;
    for (s) |ch| {
        switch (ch) {
            '"' => list.appendSlice(gpa, "\\\"") catch return error.OutOfMemory,
            '\\' => list.appendSlice(gpa, "\\\\") catch return error.OutOfMemory,
            '\n' => list.appendSlice(gpa, "\\n") catch return error.OutOfMemory,
            '\r' => list.appendSlice(gpa, "\\r") catch return error.OutOfMemory,
            '\t' => list.appendSlice(gpa, "\\t") catch return error.OutOfMemory,
            0...8, 11, 12, 14...31 => {
                var tmp: [6]u8 = undefined;
                const esc = std.fmt.bufPrint(&tmp, "\\u{x:0>4}", .{ch}) catch unreachable;
                list.appendSlice(gpa, esc) catch return error.OutOfMemory;
            },
            else => list.append(gpa, ch) catch return error.OutOfMemory,
        }
    }
    list.append(gpa, '"') catch return error.OutOfMemory;
}

pub fn jsonStringAlloc(gpa: Allocator, s: []const u8) Error![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    try appendJsonString(gpa, &list, s);
    return list.toOwnedSlice(gpa) catch return error.OutOfMemory;
}

pub const Out = struct {
    gpa: Allocator,
    json: bool = false,
    verbose: bool = false,
    quiet: bool = false,
    no_color: bool = false,
    out_fd: i32 = 1,
    err_fd: i32 = 2,

    pub fn write(self: *Out, bytes: []const u8) Error!void {
        try writeAll(self.out_fd, bytes);
    }

    pub fn print(self: *Out, comptime fmt: []const u8, args: anytype) Error!void {
        const s = std.fmt.allocPrint(self.gpa, fmt, args) catch return error.OutOfMemory;
        defer self.gpa.free(s);
        try self.write(s);
    }

    pub fn errWrite(self: *Out, bytes: []const u8) Error!void {
        try writeAll(self.err_fd, bytes);
    }

    pub fn errPrint(self: *Out, comptime fmt: []const u8, args: anytype) Error!void {
        const s = std.fmt.allocPrint(self.gpa, fmt, args) catch return error.OutOfMemory;
        defer self.gpa.free(s);
        try self.errWrite(s);
    }

    pub fn info(self: *Out, comptime fmt: []const u8, args: anytype) Error!void {
        if (!self.verbose or self.quiet) return;
        try self.errPrint(fmt, args);
    }

    pub fn warn(self: *Out, comptime fmt: []const u8, args: anytype) Error!void {
        if (self.quiet) return;
        try self.errPrint(fmt, args);
    }

    pub fn useColor(self: *const Out, fd: i32) bool {
        if (self.no_color) return false;
        if (getEnv("NO_COLOR") != null) return false;
        return c.isatty(fd) != 0;
    }

    pub fn reportError(self: *Out, kind: err.Kind, msg: []const u8) void {
        if (self.json) {
            var list: std.ArrayList(u8) = .empty;
            defer list.deinit(self.gpa);
            list.appendSlice(self.gpa, "{\"error\":{\"code\":\"") catch return;
            list.appendSlice(self.gpa, kind.name()) catch return;
            list.appendSlice(self.gpa, "\",\"exit_code\":") catch return;
            var tmp: [16]u8 = undefined;
            const code = std.fmt.bufPrint(&tmp, "{d}", .{kind.exitCode()}) catch return;
            list.appendSlice(self.gpa, code) catch return;
            list.appendSlice(self.gpa, ",\"message\":") catch return;
            appendJsonString(self.gpa, &list, msg) catch return;
            list.appendSlice(self.gpa, "}}\n") catch return;
            writeAll(self.err_fd, list.items) catch {};
        } else {
            if (self.useColor(self.err_fd)) {
                writeAll(self.err_fd, "\x1b[31m") catch {};
                writeAll(self.err_fd, "retread: error: ") catch {};
                writeAll(self.err_fd, msg) catch {};
                writeAll(self.err_fd, "\x1b[0m\n") catch {};
            } else {
                writeAll(self.err_fd, "retread: error: ") catch {};
                writeAll(self.err_fd, msg) catch {};
                writeAll(self.err_fd, "\n") catch {};
            }
        }
    }
};

test "parse hex bytes" {
    const gpa = std.testing.allocator;
    const b = try parseHexBytes(gpa, "0x48 8b 05");
    defer gpa.free(b);
    try std.testing.expectEqualSlices(u8, &.{ 0x48, 0x8b, 0x05 }, b);
    try std.testing.expectError(error.Usage, parseHexBytes(gpa, "48 8"));
    try std.testing.expectError(error.Usage, parseHexBytes(gpa, "zz"));
}

test "parse integers" {
    try std.testing.expectEqual(@as(u64, 255), try parseU64("0xff"));
    try std.testing.expectEqual(@as(u64, 42), try parseU64("42"));
    try std.testing.expectEqual(@as(i64, -5), try parseI64("-5"));
    try std.testing.expectError(error.Usage, parseU64(""));
    try std.testing.expectError(error.Usage, parseU64("-1"));
}

test "json escaping" {
    const gpa = std.testing.allocator;
    const s = try jsonStringAlloc(gpa, "a\"b\\c\n");
    defer gpa.free(s);
    try std.testing.expectEqualStrings("\"a\\\"b\\\\c\\n\"", s);
}
