const std = @import("std");
const err = @import("err.zig");
const util = @import("util.zig");
const os = @import("os.zig");

pub const Allocator = std.mem.Allocator;
pub const Error = err.Error;
pub const Diag = err.Diag;

pub const MAX_VALUE_LEN: usize = 64;

pub const ValueType = enum {
    u8,
    u16,
    u32,
    u64,
    i8,
    i16,
    i32,
    i64,
    f32,
    f64,
    bytes,
    string,

    pub fn name(self: ValueType) []const u8 {
        return switch (self) {
            .u8 => "u8",
            .u16 => "u16",
            .u32 => "u32",
            .u64 => "u64",
            .i8 => "i8",
            .i16 => "i16",
            .i32 => "i32",
            .i64 => "i64",
            .f32 => "f32",
            .f64 => "f64",
            .bytes => "bytes",
            .string => "string",
        };
    }

    pub fn parse(s: []const u8) Error!ValueType {
        return std.meta.stringToEnum(ValueType, s) orelse error.Usage;
    }

    pub fn fixedSize(self: ValueType) usize {
        return switch (self) {
            .u8, .i8 => 1,
            .u16, .i16 => 2,
            .u32, .i32, .f32 => 4,
            .u64, .i64, .f64 => 8,
            .bytes, .string => 0,
        };
    }

    pub fn isNumeric(self: ValueType) bool {
        return self != .bytes and self != .string;
    }
};

pub const Value = struct {
    kind: ValueType,
    len: u8 = 0,
    bytes: [MAX_VALUE_LEN]u8 = @splat(0),

    pub fn size(self: Value) usize {
        const fixed = self.kind.fixedSize();
        return if (fixed != 0) fixed else self.len;
    }

    pub fn slice(self: *const Value) []const u8 {
        return self.bytes[0..self.size()];
    }
};

pub const ScanMode = enum {
    exact,
    not_equal,
    greater,
    less,
    between,
    changed,
    unchanged,
    increased,
    decreased,
    unknown,

    pub fn name(self: ScanMode) []const u8 {
        return switch (self) {
            .exact => "exact",
            .not_equal => "not_equal",
            .greater => "greater",
            .less => "less",
            .between => "between",
            .changed => "changed",
            .unchanged => "unchanged",
            .increased => "increased",
            .decreased => "decreased",
            .unknown => "unknown",
        };
    }

    pub fn parse(s: []const u8) Error!ScanMode {
        return std.meta.stringToEnum(ScanMode, s) orelse error.Usage;
    }

    pub fn needsValue(self: ScanMode) bool {
        return switch (self) {
            .exact, .not_equal, .greater, .less, .between => true,
            else => false,
        };
    }

    pub fn isDiff(self: ScanMode) bool {
        return switch (self) {
            .changed, .unchanged, .increased, .decreased => true,
            else => false,
        };
    }
};

fn writeLittle(bytes: []u8, v: u64) void {
    var x = v;
    for (bytes) |*b| {
        b.* = @truncate(x & 0xff);
        x >>= 8;
    }
}

fn readLittle(bytes: []const u8) u64 {
    var v: u64 = 0;
    var i: usize = bytes.len;
    while (i > 0) {
        i -= 1;
        v = (v << 8) | bytes[i];
    }
    return v;
}

pub fn parseValue(kind: ValueType, text: []const u8, diag: *Diag) Error!Value {
    var v: Value = .{ .kind = kind };
    switch (kind) {
        .u8, .u16, .u32, .u64 => {
            const n = util.parseU64(text) catch return diag.fail(.usage, "invalid {s} value: {s}", .{ kind.name(), text });
            const max: u64 = switch (kind) {
                .u8 => std.math.maxInt(u8),
                .u16 => std.math.maxInt(u16),
                .u32 => std.math.maxInt(u32),
                .u64 => std.math.maxInt(u64),
                else => unreachable,
            };
            if (n > max) return diag.fail(.usage, "value {s} out of range for {s}", .{ text, kind.name() });
            v.len = @intCast(kind.fixedSize());
            writeLittle(v.bytes[0..v.len], n);
        },
        .i8, .i16, .i32, .i64 => {
            const n = util.parseI64(text) catch return diag.fail(.usage, "invalid {s} value: {s}", .{ kind.name(), text });
            const min: i64 = switch (kind) {
                .i8 => std.math.minInt(i8),
                .i16 => std.math.minInt(i16),
                .i32 => std.math.minInt(i32),
                .i64 => std.math.minInt(i64),
                else => unreachable,
            };
            const max: i64 = switch (kind) {
                .i8 => std.math.maxInt(i8),
                .i16 => std.math.maxInt(i16),
                .i32 => std.math.maxInt(i32),
                .i64 => std.math.maxInt(i64),
                else => unreachable,
            };
            if (n < min or n > max) return diag.fail(.usage, "value {s} out of range for {s}", .{ text, kind.name() });
            v.len = @intCast(kind.fixedSize());
            writeLittle(v.bytes[0..v.len], @bitCast(n));
        },
        .f32 => {
            const f = std.fmt.parseFloat(f32, text) catch return diag.fail(.usage, "invalid f32 value: {s}", .{text});
            v.len = 4;
            writeLittle(v.bytes[0..4], @as(u32, @bitCast(f)));
        },
        .f64 => {
            const f = std.fmt.parseFloat(f64, text) catch return diag.fail(.usage, "invalid f64 value: {s}", .{text});
            v.len = 8;
            writeLittle(v.bytes[0..8], @as(u64, @bitCast(f)));
        },
        .bytes => {
            const b = util.parseHexBytes(std.heap.page_allocator, text) catch return diag.fail(.usage, "invalid bytes value: {s}", .{text});
            defer std.heap.page_allocator.free(b);
            if (b.len == 0 or b.len > MAX_VALUE_LEN) return diag.fail(.usage, "bytes value must be 1 to {d} bytes", .{MAX_VALUE_LEN});
            v.len = @intCast(b.len);
            @memcpy(v.bytes[0..b.len], b);
        },
        .string => {
            var t = text;
            if (t.len >= 2 and ((t[0] == '"' and t[t.len - 1] == '"') or (t[0] == '\'' and t[t.len - 1] == '\''))) {
                t = t[1 .. t.len - 1];
            }
            if (t.len == 0 or t.len > MAX_VALUE_LEN) return diag.fail(.usage, "string value must be 1 to {d} bytes", .{MAX_VALUE_LEN});
            v.len = @intCast(t.len);
            @memcpy(v.bytes[0..t.len], t);
        },
    }
    return v;
}

pub fn formatValueAlloc(gpa: Allocator, value: *const Value, diag: *Diag) Error![]u8 {
    _ = diag;
    return switch (value.kind) {
        .u8 => std.fmt.allocPrint(gpa, "{d}", .{std.mem.readInt(u8, value.bytes[0..1], .little)}) catch return error.OutOfMemory,
        .u16 => std.fmt.allocPrint(gpa, "{d}", .{std.mem.readInt(u16, value.bytes[0..2], .little)}) catch return error.OutOfMemory,
        .u32 => std.fmt.allocPrint(gpa, "{d}", .{std.mem.readInt(u32, value.bytes[0..4], .little)}) catch return error.OutOfMemory,
        .u64 => std.fmt.allocPrint(gpa, "{d}", .{std.mem.readInt(u64, value.bytes[0..8], .little)}) catch return error.OutOfMemory,
        .i8 => std.fmt.allocPrint(gpa, "{d}", .{std.mem.readInt(i8, value.bytes[0..1], .little)}) catch return error.OutOfMemory,
        .i16 => std.fmt.allocPrint(gpa, "{d}", .{std.mem.readInt(i16, value.bytes[0..2], .little)}) catch return error.OutOfMemory,
        .i32 => std.fmt.allocPrint(gpa, "{d}", .{std.mem.readInt(i32, value.bytes[0..4], .little)}) catch return error.OutOfMemory,
        .i64 => std.fmt.allocPrint(gpa, "{d}", .{std.mem.readInt(i64, value.bytes[0..8], .little)}) catch return error.OutOfMemory,
        .f32 => std.fmt.allocPrint(gpa, "{d}", .{@as(f32, @bitCast(std.mem.readInt(u32, value.bytes[0..4], .little)))}) catch return error.OutOfMemory,
        .f64 => std.fmt.allocPrint(gpa, "{d}", .{@as(f64, @bitCast(std.mem.readInt(u64, value.bytes[0..8], .little)))}) catch return error.OutOfMemory,
        .bytes => util.formatHexAlloc(gpa, value.bytes[0..value.len]),
        .string => blk: {
            var list: std.ArrayList(u8) = .empty;
            errdefer list.deinit(gpa);
            list.append(gpa, '"') catch return error.OutOfMemory;
            for (value.bytes[0..value.len]) |ch| {
                switch (ch) {
                    '"' => list.appendSlice(gpa, "\\\"") catch return error.OutOfMemory,
                    '\\' => list.appendSlice(gpa, "\\\\") catch return error.OutOfMemory,
                    '\n' => list.appendSlice(gpa, "\\n") catch return error.OutOfMemory,
                    '\r' => list.appendSlice(gpa, "\\r") catch return error.OutOfMemory,
                    '\t' => list.appendSlice(gpa, "\\t") catch return error.OutOfMemory,
                    else => list.append(gpa, ch) catch return error.OutOfMemory,
                }
            }
            list.append(gpa, '"') catch return error.OutOfMemory;
            break :blk list.toOwnedSlice(gpa) catch return error.OutOfMemory;
        },
    };
}

pub fn appendJsonValue(gpa: Allocator, list: *std.ArrayList(u8), value: *const Value) Error!void {
    switch (value.kind) {
        .u8, .u16, .u32, .u64, .i8, .i16, .i32, .i64, .f32, .f64 => {
            const s = try formatValueAlloc(gpa, value, undefinedDiag());
            defer gpa.free(s);
            list.appendSlice(gpa, s) catch return error.OutOfMemory;
        },
        .bytes => {
            const s = util.formatHexAlloc(gpa, value.bytes[0..value.len]) catch return error.OutOfMemory;
            defer gpa.free(s);
            try util.appendJsonString(gpa, list, s);
        },
        .string => {
            try util.appendJsonString(gpa, list, value.bytes[0..value.len]);
        },
    }
}

var dummy_diag: Diag = .{};
fn undefinedDiag() *Diag {
    dummy_diag.clear();
    return &dummy_diag;
}

fn asI64(value: *const Value) i64 {
    return switch (value.kind) {
        .u8 => @intCast(std.mem.readInt(u8, value.bytes[0..1], .little)),
        .u16 => @intCast(std.mem.readInt(u16, value.bytes[0..2], .little)),
        .u32 => @intCast(std.mem.readInt(u32, value.bytes[0..4], .little)),
        .u64 => @bitCast(std.mem.readInt(u64, value.bytes[0..8], .little)),
        .i8 => std.mem.readInt(i8, value.bytes[0..1], .little),
        .i16 => std.mem.readInt(i16, value.bytes[0..2], .little),
        .i32 => std.mem.readInt(i32, value.bytes[0..4], .little),
        .i64 => std.mem.readInt(i64, value.bytes[0..8], .little),
        else => 0,
    };
}

fn asU64(value: *const Value) u64 {
    return switch (value.kind) {
        .u8 => std.mem.readInt(u8, value.bytes[0..1], .little),
        .u16 => std.mem.readInt(u16, value.bytes[0..2], .little),
        .u32 => std.mem.readInt(u32, value.bytes[0..4], .little),
        .u64 => std.mem.readInt(u64, value.bytes[0..8], .little),
        .i8 => @bitCast(@as(i64, std.mem.readInt(i8, value.bytes[0..1], .little))),
        .i16 => @bitCast(@as(i64, std.mem.readInt(i16, value.bytes[0..2], .little))),
        .i32 => @bitCast(@as(i64, std.mem.readInt(i32, value.bytes[0..4], .little))),
        .i64 => @bitCast(std.mem.readInt(i64, value.bytes[0..8], .little)),
        else => 0,
    };
}

fn asF64(value: *const Value) f64 {
    return switch (value.kind) {
        .f32 => @floatCast(@as(f32, @bitCast(std.mem.readInt(u32, value.bytes[0..4], .little)))),
        .f64 => @bitCast(std.mem.readInt(u64, value.bytes[0..8], .little)),
        else => @floatFromInt(asI64(value)),
    };
}

fn isUnsigned(kind: ValueType) bool {
    return switch (kind) {
        .u8, .u16, .u32, .u64 => true,
        else => false,
    };
}

fn isFloat(kind: ValueType) bool {
    return kind == .f32 or kind == .f64;
}

fn bytesEqual(a: *const Value, b: *const Value) bool {
    if (a.kind != b.kind) return false;
    if (a.size() != b.size()) return false;
    return std.mem.eql(u8, a.bytes[0..a.size()], b.bytes[0..b.size()]);
}

pub fn compare(mode: ScanMode, current: *const Value, previous: *const Value, target: *const Value, target2: ?*const Value, diag: *Diag) Error!bool {
    switch (mode) {
        .exact => return bytesEqual(current, target),
        .not_equal => return !bytesEqual(current, target),
        .changed => return !bytesEqual(current, previous),
        .unchanged => return bytesEqual(current, previous),
        .unknown => return true,
        .greater, .less, .between, .increased, .decreased => {},
    }
    if (!current.kind.isNumeric()) {
        return diag.fail(.unsupported, "mode {s} is not supported for {s}", .{ mode.name(), current.kind.name() });
    }
    if (isFloat(current.kind)) {
        const c = asF64(current);
        const t = asF64(target);
        return switch (mode) {
            .greater => c > t,
            .less => c < t,
            .between => blk: {
                const t2 = asF64(target2.?);
                break :blk c >= t and c <= t2;
            },
            .increased => c > asF64(previous),
            .decreased => c < asF64(previous),
            else => unreachable,
        };
    }
    if (isUnsigned(current.kind)) {
        const c = asU64(current);
        const t = asU64(target);
        return switch (mode) {
            .greater => c > t,
            .less => c < t,
            .between => blk: {
                const t2 = asU64(target2.?);
                break :blk c >= t and c <= t2;
            },
            .increased => c > asU64(previous),
            .decreased => c < asU64(previous),
            else => unreachable,
        };
    }
    const c = asI64(current);
    const t = asI64(target);
    return switch (mode) {
        .greater => c > t,
        .less => c < t,
        .between => blk: {
            const t2 = asI64(target2.?);
            break :blk c >= t and c <= t2;
        },
        .increased => c > asI64(previous),
        .decreased => c < asI64(previous),
        else => unreachable,
    };
}

pub fn readValue(proc: *os.Process, addr: u64, kind: ValueType, len: usize, diag: *Diag) Error!Value {
    var v: Value = .{ .kind = kind };
    const n = if (kind.fixedSize() != 0) kind.fixedSize() else len;
    if (n == 0 or n > MAX_VALUE_LEN) return diag.fail(.usage, "invalid value length {d}", .{n});
    v.len = @intCast(n);
    try proc.readMem(addr, v.bytes[0..n], diag);
    return v;
}

pub fn writeValue(proc: *os.Process, addr: u64, value: *const Value, diag: *Diag) Error!void {
    try proc.writeMem(addr, value.bytes[0..value.size()], diag);
}

test "parse and format values" {
    var d: Diag = .{};
    const u = try parseValue(.u32, "0x11223344", &d);
    try std.testing.expectEqual(@as(u8, 4), u.len);
    try std.testing.expectEqualSlices(u8, &.{ 0x44, 0x33, 0x22, 0x11 }, u.bytes[0..4]);
    const s = try formatValueAlloc(std.testing.allocator, &u, &d);
    defer std.testing.allocator.free(s);
    try std.testing.expectEqualStrings("287454020", s);
    const neg = try parseValue(.i16, "-2", &d);
    try std.testing.expectEqualSlices(u8, &.{ 0xfe, 0xff }, neg.bytes[0..2]);
    const f = try parseValue(.f32, "1.5", &d);
    try std.testing.expectEqual(@as(u32, 0x3fc00000), std.mem.readInt(u32, f.bytes[0..4], .little));
    try std.testing.expectError(error.Usage, parseValue(.u8, "256", &d));
}

test "compare modes" {
    var d: Diag = .{};
    const a = try parseValue(.u32, "10", &d);
    const b = try parseValue(.u32, "20", &d);
    const c = try parseValue(.u32, "15", &d);
    try std.testing.expect(try compare(.exact, &a, &a, &a, null, &d));
    try std.testing.expect(try compare(.not_equal, &a, &a, &b, null, &d));
    try std.testing.expect(try compare(.greater, &b, &a, &a, null, &d));
    try std.testing.expect(try compare(.less, &a, &a, &b, null, &d));
    try std.testing.expect(try compare(.between, &c, &a, &a, &b, &d));
    try std.testing.expect(try compare(.changed, &b, &a, &a, null, &d));
    try std.testing.expect(try compare(.unchanged, &a, &a, &a, null, &d));
    try std.testing.expect(try compare(.increased, &b, &a, &a, null, &d));
    try std.testing.expect(try compare(.decreased, &a, &b, &a, null, &d));
}
