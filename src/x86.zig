const std = @import("std");
const err = @import("err.zig");

pub const Error = err.Error;
pub const Diag = err.Diag;

pub const DecodeError = error{ Unsupported, Truncated };

pub const Insn = struct {
    len: usize = 0,
    rip_rel_disp_off: ?usize = null,
    rel_off: ?usize = null,
    rel_size: u8 = 0,
};

const Prefix = struct {
    pos: usize = 0,
    has_66: bool = false,
    rex_w: bool = false,
};

fn need(bytes: []const u8, pos: usize, n: usize) DecodeError!void {
    if (pos + n > bytes.len) return error.Truncated;
}

fn parsePrefixes(bytes: []const u8) DecodeError!Prefix {
    var p: Prefix = .{};
    var pos: usize = 0;
    while (pos < bytes.len) {
        const b = bytes[pos];
        switch (b) {
            0x66 => {
                p.has_66 = true;
                pos += 1;
            },
            0x67 => return error.Unsupported,
            0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65 => pos += 1,
            0x40...0x4F => {
                p.rex_w = (b & 0x08) != 0;
                pos += 1;
            },
            else => break,
        }
    }
    p.pos = pos;
    return p;
}

fn immZ(has_66: bool, rex_w: bool) usize {
    if (has_66 and !rex_w) return 2;
    return 4;
}

const ModrmResult = struct { pos: usize, reg: u3 };

fn decodeModrm(bytes: []const u8, pos_in: usize, insn: *Insn) DecodeError!ModrmResult {
    try need(bytes, pos_in, 1);
    const b = bytes[pos_in];
    var pos = pos_in + 1;
    const mod = b >> 6;
    const reg: u3 = @intCast((b >> 3) & 7);
    const rm = b & 7;
    if (mod != 3) {
        if (rm == 4) {
            try need(bytes, pos, 1);
            const sib = bytes[pos];
            pos += 1;
            const base = sib & 7;
            if (mod == 0 and base == 5) {
                try need(bytes, pos, 4);
                pos += 4;
            } else if (mod == 1) {
                try need(bytes, pos, 1);
                pos += 1;
            } else if (mod == 2) {
                try need(bytes, pos, 4);
                pos += 4;
            }
        } else if (mod == 0 and rm == 5) {
            try need(bytes, pos, 4);
            insn.rip_rel_disp_off = pos;
            pos += 4;
        } else if (mod == 1) {
            try need(bytes, pos, 1);
            pos += 1;
        } else if (mod == 2) {
            try need(bytes, pos, 4);
            pos += 4;
        }
    }
    return .{ .pos = pos, .reg = reg };
}

fn addImm(bytes: []const u8, pos_in: usize, n: usize) DecodeError!usize {
    try need(bytes, pos_in, n);
    return pos_in + n;
}

fn decodeOneByte(bytes: []const u8, pos_in: usize, p: Prefix, insn: *Insn) DecodeError!usize {
    try need(bytes, pos_in, 1);
    const op = bytes[pos_in];
    var pos = pos_in + 1;
    switch (op) {
        0x00...0x05, 0x08...0x0D, 0x10...0x15, 0x18...0x1D, 0x20...0x25, 0x28...0x2D, 0x30...0x35, 0x38...0x3D => {
            const low = op & 7;
            if (low <= 3) {
                const m = try decodeModrm(bytes, pos, insn);
                pos = m.pos;
            } else if (low == 4) {
                pos = try addImm(bytes, pos, 1);
            } else {
                pos = try addImm(bytes, pos, immZ(p.has_66, p.rex_w));
            }
        },
        0x06, 0x07, 0x0E, 0x16, 0x17, 0x1E, 0x1F, 0x27, 0x2F, 0x37, 0x3F => {},
        0x0F => return error.Unsupported,
        0x50...0x5F, 0x60, 0x61, 0x6C...0x6F, 0x90...0x99, 0x9B...0x9F, 0xA4...0xA7, 0xAA...0xAF, 0xC3, 0xC9, 0xCB, 0xCC, 0xCE, 0xCF, 0xD0...0xD3, 0xD6, 0xD7, 0xEC...0xEF, 0xF1, 0xF4, 0xF5, 0xF8...0xFD => {
            if (op >= 0xD0 and op <= 0xD3) {
                const m = try decodeModrm(bytes, pos, insn);
                pos = m.pos;
            }
        },
        0x62 => return error.Unsupported,
        0x63 => {
            const m = try decodeModrm(bytes, pos, insn);
            pos = m.pos;
        },
        0x68 => pos = try addImm(bytes, pos, immZ(p.has_66, p.rex_w)),
        0x69 => {
            const m = try decodeModrm(bytes, pos, insn);
            pos = try addImm(bytes, m.pos, immZ(p.has_66, p.rex_w));
        },
        0x6A => pos = try addImm(bytes, pos, 1),
        0x6B => {
            const m = try decodeModrm(bytes, pos, insn);
            pos = try addImm(bytes, m.pos, 1);
        },
        0x70...0x7F => {
            insn.rel_off = pos;
            insn.rel_size = 1;
            pos = try addImm(bytes, pos, 1);
        },
        0x80, 0x82, 0x83 => {
            const m = try decodeModrm(bytes, pos, insn);
            pos = try addImm(bytes, m.pos, 1);
        },
        0x81 => {
            const m = try decodeModrm(bytes, pos, insn);
            pos = try addImm(bytes, m.pos, immZ(p.has_66, p.rex_w));
        },
        0x84...0x8F => {
            const m = try decodeModrm(bytes, pos, insn);
            pos = m.pos;
        },
        0x9A => return error.Unsupported,
        0xA0...0xA3 => return error.Unsupported,
        0xA8 => pos = try addImm(bytes, pos, 1),
        0xA9 => pos = try addImm(bytes, pos, immZ(p.has_66, p.rex_w)),
        0xB0...0xB7 => pos = try addImm(bytes, pos, 1),
        0xB8...0xBF => {
            const n: usize = if (p.rex_w) 8 else if (p.has_66) 2 else 4;
            pos = try addImm(bytes, pos, n);
        },
        0xC0, 0xC1 => {
            const m = try decodeModrm(bytes, pos, insn);
            pos = try addImm(bytes, m.pos, 1);
        },
        0xC2, 0xCA => pos = try addImm(bytes, pos, 2),
        0xC4, 0xC5 => return error.Unsupported,
        0xC6 => {
            const m = try decodeModrm(bytes, pos, insn);
            pos = try addImm(bytes, m.pos, 1);
        },
        0xC7 => {
            const m = try decodeModrm(bytes, pos, insn);
            pos = try addImm(bytes, m.pos, immZ(p.has_66, p.rex_w));
        },
        0xC8 => pos = try addImm(bytes, pos, 3),
        0xCD => pos = try addImm(bytes, pos, 1),
        0xD4, 0xD5 => pos = try addImm(bytes, pos, 1),
        0xD8...0xDF => {
            const m = try decodeModrm(bytes, pos, insn);
            pos = m.pos;
        },
        0xE0...0xE3 => return error.Unsupported,
        0xE4...0xE7 => pos = try addImm(bytes, pos, 1),
        0xE8, 0xE9 => {
            insn.rel_off = pos;
            insn.rel_size = 4;
            pos = try addImm(bytes, pos, 4);
        },
        0xEA => return error.Unsupported,
        0xEB => {
            insn.rel_off = pos;
            insn.rel_size = 1;
            pos = try addImm(bytes, pos, 1);
        },
        0xF6 => {
            const m = try decodeModrm(bytes, pos, insn);
            pos = m.pos;
            if (m.reg == 0 or m.reg == 1) pos = try addImm(bytes, pos, 1);
        },
        0xF7 => {
            const m = try decodeModrm(bytes, pos, insn);
            pos = m.pos;
            if (m.reg == 0 or m.reg == 1) pos = try addImm(bytes, pos, immZ(p.has_66, p.rex_w));
        },
        0xFE, 0xFF => {
            const m = try decodeModrm(bytes, pos, insn);
            pos = m.pos;
        },
        else => return error.Unsupported,
    }
    return pos;
}

fn decodeTwoByte(bytes: []const u8, pos_in: usize, p: Prefix, insn: *Insn) DecodeError!usize {
    _ = p;
    try need(bytes, pos_in, 1);
    const op = bytes[pos_in];
    var pos = pos_in + 1;
    switch (op) {
        0x00...0x03, 0x0D, 0x10...0x17, 0x18...0x1F, 0x20...0x23, 0x28...0x2F, 0x40...0x4F, 0x50...0x5F, 0x60...0x6F, 0x74...0x76, 0x7C...0x7F, 0x90...0x9F, 0xA3, 0xA5, 0xAB, 0xAD...0xAF, 0xB0...0xB3, 0xB6...0xB9, 0xBB...0xBF, 0xC0, 0xC1, 0xC3, 0xC7, 0xD0...0xFF => {
            const m = try decodeModrm(bytes, pos, insn);
            pos = m.pos;
        },
        0x05, 0x06, 0x07, 0x08, 0x09, 0x0B, 0x0E, 0x30...0x35, 0x37, 0x77, 0xA2, 0xAA, 0xC8...0xCF => {},
        0x0F => {
            const m = try decodeModrm(bytes, pos, insn);
            pos = try addImm(bytes, m.pos, 1);
        },
        0x38 => {
            try need(bytes, pos, 1);
            pos += 1;
            const m = try decodeModrm(bytes, pos, insn);
            pos = m.pos;
        },
        0x3A => {
            try need(bytes, pos, 1);
            pos += 1;
            const m = try decodeModrm(bytes, pos, insn);
            pos = try addImm(bytes, m.pos, 1);
        },
        0x70...0x73 => {
            const m = try decodeModrm(bytes, pos, insn);
            pos = try addImm(bytes, m.pos, 1);
        },
        0x78, 0x79 => {
            const m = try decodeModrm(bytes, pos, insn);
            pos = m.pos;
        },
        0x80...0x8F => {
            insn.rel_off = pos;
            insn.rel_size = 4;
            pos = try addImm(bytes, pos, 4);
        },
        0xA4, 0xAC, 0xBA, 0xC2, 0xC4, 0xC5, 0xC6 => {
            const m = try decodeModrm(bytes, pos, insn);
            pos = try addImm(bytes, m.pos, 1);
        },
        else => return error.Unsupported,
    }
    return pos;
}

pub fn decode(bytes: []const u8) DecodeError!Insn {
    const p = try parsePrefixes(bytes);
    if (p.pos >= bytes.len) return error.Truncated;
    var insn: Insn = .{};
    var pos: usize = undefined;
    if (bytes[p.pos] == 0x0F) {
        pos = try decodeTwoByte(bytes, p.pos + 1, p, &insn);
    } else {
        pos = try decodeOneByte(bytes, p.pos, p, &insn);
    }
    insn.len = pos;
    return insn;
}

fn readU32(b: []const u8) u32 {
    return @as(u32, b[0]) | (@as(u32, b[1]) << 8) | (@as(u32, b[2]) << 16) | (@as(u32, b[3]) << 24);
}
fn writeU32(b: []u8, v: u32) void {
    b[0] = @truncate(v);
    b[1] = @truncate(v >> 8);
    b[2] = @truncate(v >> 16);
    b[3] = @truncate(v >> 24);
}
fn readI32(b: []const u8) i32 {
    return @bitCast(readU32(b));
}
fn writeI32(b: []u8, v: i32) void {
    writeU32(b, @bitCast(v));
}

pub fn relocate(bytes: []const u8, insn: Insn, old_addr: u64, new_addr: u64, out: []u8, diag: *Diag) Error!void {
    if (insn.len == 0 or insn.len > bytes.len or insn.len > out.len) return diag.fail(.unsupported, "invalid instruction length", .{});
    @memcpy(out[0..insn.len], bytes[0..insn.len]);
    if (insn.rip_rel_disp_off) |off| {
        if (off + 4 > insn.len) return diag.fail(.unsupported, "malformed RIP-relative displacement", .{});
        const disp = readI32(bytes[off .. off + 4]);
        const target = @as(i128, old_addr) + @as(i128, @intCast(insn.len)) + @as(i128, disp);
        const new_disp = target - (@as(i128, new_addr) + @as(i128, @intCast(insn.len)));
        if (new_disp < std.math.minInt(i32) or new_disp > std.math.maxInt(i32)) {
            return diag.fail(.unsupported, "RIP-relative displacement does not fit after relocation", .{});
        }
        writeI32(out[off .. off + 4], @intCast(new_disp));
    }
    if (insn.rel_off) |off| {
        if (insn.rel_size == 1) {
            if (off + 1 > insn.len) return diag.fail(.unsupported, "malformed rel8", .{});
            const rel: i8 = @bitCast(bytes[off]);
            const target = @as(i128, old_addr) + @as(i128, @intCast(insn.len)) + @as(i128, rel);
            const new_rel = target - (@as(i128, new_addr) + @as(i128, @intCast(insn.len)));
            if (new_rel < std.math.minInt(i8) or new_rel > std.math.maxInt(i8)) {
                return diag.fail(.unsupported, "relative branch does not fit in rel8 after relocation", .{});
            }
            out[off] = @bitCast(@as(i8, @intCast(new_rel)));
        } else if (insn.rel_size == 4) {
            if (off + 4 > insn.len) return diag.fail(.unsupported, "malformed rel32", .{});
            const rel = readI32(bytes[off .. off + 4]);
            const target = @as(i128, old_addr) + @as(i128, @intCast(insn.len)) + @as(i128, rel);
            const new_rel = target - (@as(i128, new_addr) + @as(i128, @intCast(insn.len)));
            if (new_rel < std.math.minInt(i32) or new_rel > std.math.maxInt(i32)) {
                return diag.fail(.unsupported, "relative branch does not fit in rel32 after relocation", .{});
            }
            writeI32(out[off .. off + 4], @intCast(new_rel));
        } else {
            return diag.fail(.unsupported, "invalid relative branch size", .{});
        }
    }
}

test "decode common prologue instructions" {
    const cases = [_]struct { bytes: []const u8, len: usize }{
        .{ .bytes = &.{0x55}, .len = 1 },
        .{ .bytes = &.{ 0x48, 0x89, 0xe5 }, .len = 3 },
        .{ .bytes = &.{0x53}, .len = 1 },
        .{ .bytes = &.{ 0x48, 0x83, 0xe4, 0xe0 }, .len = 4 },
        .{ .bytes = &.{ 0x48, 0x81, 0xec, 0x40, 0x01, 0x00, 0x00 }, .len = 7 },
        .{ .bytes = &.{ 0x89, 0xbc, 0x24, 0x28, 0x01, 0x00, 0x00 }, .len = 7 },
        .{ .bytes = &.{ 0x48, 0x8d, 0x04, 0x24 }, .len = 4 },
        .{ .bytes = &.{ 0xba, 0x20, 0x00, 0x00, 0x00 }, .len = 5 },
        .{ .bytes = &.{ 0x48, 0x8d, 0x3d, 0xd9, 0x32, 0x0a, 0x00 }, .len = 7 },
        .{ .bytes = &.{ 0xe8, 0xc4, 0xa8, 0xe3, 0xff }, .len = 5 },
        .{ .bytes = &.{ 0x0f, 0x84, 0x10, 0x00, 0x00, 0x00 }, .len = 6 },
        .{ .bytes = &.{ 0x74, 0x05 }, .len = 2 },
        .{ .bytes = &.{ 0xf3, 0x0f, 0x1e, 0xfa }, .len = 4 },
        .{ .bytes = &.{ 0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00 }, .len = 6 },
        .{ .bytes = &.{ 0x48, 0xc7, 0x84, 0x24, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 }, .len = 12 },
        .{ .bytes = &.{ 0x0f, 0x90, 0x84, 0x24, 0x1c, 0x01, 0x00, 0x00 }, .len = 8 },
    };
    for (cases) |c| {
        const insn = try decode(c.bytes);
        try std.testing.expectEqual(c.len, insn.len);
    }
}

test "decode rejects unsupported" {
    try std.testing.expectError(error.Unsupported, decode(&.{0x67, 0x8b, 0x00}));
    try std.testing.expectError(error.Unsupported, decode(&.{0xe3, 0x05}));
    try std.testing.expectError(error.Unsupported, decode(&.{0xc5, 0xf8, 0x77}));
}

test "relocate rip relative and call" {
    var d: Diag = .{};
    const lea = [_]u8{ 0x48, 0x8d, 0x3d, 0xd9, 0x32, 0x0a, 0x00 };
    const insn = try decode(&lea);
    var out: [16]u8 = undefined;
    try relocate(&lea, insn, 0x11ed7f0, 0x12000000, out[0..insn.len], &d);
    const new_disp = readI32(out[3..7]);
    const target = @as(i64, 0x11ed7f0) + 7 + 0x0a32d9;
    const new_target = @as(i64, 0x12000000) + 7 + new_disp;
    try std.testing.expectEqual(target, new_target);

    const call = [_]u8{ 0xe8, 0xc4, 0xa8, 0xe3, 0xff };
    const ci = try decode(&call);
    try relocate(&call, ci, 0x11ed7f7, 0x12001000, out[0..ci.len], &d);
    const rel = readI32(out[1..5]);
    const ctarget = @as(i64, 0x11ed7f7) + 5 - 0x1c573c;
    const cnew = @as(i64, 0x12001000) + 5 + rel;
    try std.testing.expectEqual(ctarget, cnew);
}
