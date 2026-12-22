const std = @import("std");
const c = std.c;

extern "c" fn puts(s: [*:0]const u8) c_int;

export var test_u8: u8 = 0x12;
export var test_u16: u16 = 0x1234;
export var test_u32: u32 = 0x11223344;
export var test_u64: u64 = 0x1122334455667788;
export var test_i32: i32 = -12345;
export var test_f32: f32 = 1.5;
export var test_f64: f64 = 2.5;
export var test_bytes: [8]u8 = .{ 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04 };
export var test_string: [16]u8 = .{ 'r', 'e', 't', 'r', 'e', 'a', 'd', '-', 't', 'e', 's', 't', 0, 0, 0, 0 };
export var ptr_target: u32 = 0x55667788;
export var ptr_level1: u64 = 0;
export var ptr_level2: u64 = 0;
export var injected_value: u32 = 0;
export var freeze_value: u32 = 0;

export fn hook_target(x: i32) callconv(.c) i32 {
    return x + 1;
}

export fn call_puts() callconv(.c) i32 {
    return @intCast(puts("retread-puts"));
}

fn writeAll(bytes: []const u8) void {
    var off: usize = 0;
    while (off < bytes.len) {
        const n = c.write(1, bytes.ptr + off, bytes.len - off);
        if (n <= 0) return;
        off += @intCast(n);
    }
}

fn print(comptime fmt: []const u8, args: anytype) void {
    var buf: [1024]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, fmt, args) catch return;
    writeAll(s);
}

fn printAddr(name: []const u8, addr: usize) void {
    print("ADDR {s}=0x{x}\n", .{ name, addr });
}

fn parseU64(s: []const u8) u64 {
    var t = s;
    var base: u8 = 10;
    if (t.len >= 2 and t[0] == '0' and (t[1] == 'x' or t[1] == 'X')) {
        base = 16;
        t = t[2..];
    }
    return std.fmt.parseInt(u64, t, base) catch 0;
}

fn parseI64(s: []const u8) i64 {
    if (s.len > 0 and s[0] == '-') return -@as(i64, @intCast(parseU64(s[1..])));
    return @intCast(parseU64(s));
}

fn printHex(bytes: []const u8) void {
    const digits = "0123456789abcdef";
    var buf: [256]u8 = undefined;
    const n = @min(bytes.len, buf.len / 2);
    for (bytes[0..n], 0..) |b, i| {
        buf[i * 2] = digits[b >> 4];
        buf[i * 2 + 1] = digits[b & 0xf];
    }
    writeAll(buf[0 .. n * 2]);
}

fn handle(line: []const u8) bool {
    var it = std.mem.tokenizeAny(u8, line, " \t\r");
    const cmd = it.next() orelse return true;
    if (std.mem.eql(u8, cmd, "quit") or std.mem.eql(u8, cmd, "exit")) return false;
    if (std.mem.eql(u8, cmd, "ping")) {
        writeAll("PONG\n");
        return true;
    }
    if (std.mem.eql(u8, cmd, "get")) {
        const name = it.next() orelse return true;
        if (std.mem.eql(u8, name, "u8")) print("VALUE {d}\n", .{test_u8})
        else if (std.mem.eql(u8, name, "u16")) print("VALUE {d}\n", .{test_u16})
        else if (std.mem.eql(u8, name, "u32")) print("VALUE {d}\n", .{test_u32})
        else if (std.mem.eql(u8, name, "u64")) print("VALUE {d}\n", .{test_u64})
        else if (std.mem.eql(u8, name, "i32")) print("VALUE {d}\n", .{test_i32})
        else if (std.mem.eql(u8, name, "f32")) print("VALUE {d}\n", .{test_f32})
        else if (std.mem.eql(u8, name, "f64")) print("VALUE {d}\n", .{test_f64})
        else if (std.mem.eql(u8, name, "bytes")) {
            writeAll("VALUE ");
            printHex(test_bytes[0..]);
            writeAll("\n");
        } else if (std.mem.eql(u8, name, "string")) {
            print("VALUE {s}\n", .{std.mem.sliceTo(test_string[0..], 0)});
        } else if (std.mem.eql(u8, name, "ptr_target")) print("VALUE 0x{x}\n", .{@intFromPtr(&ptr_target)})
        else if (std.mem.eql(u8, name, "ptr_level1")) print("VALUE 0x{x}\n", .{ptr_level1})
        else if (std.mem.eql(u8, name, "ptr_level2")) print("VALUE 0x{x}\n", .{ptr_level2})
        else if (std.mem.eql(u8, name, "injected")) print("VALUE {d}\n", .{injected_value})
        else if (std.mem.eql(u8, name, "freeze")) print("VALUE {d}\n", .{freeze_value})
        else writeAll("ERR unknown name\n");
        return true;
    }
    if (std.mem.eql(u8, cmd, "set")) {
        const name = it.next() orelse return true;
        const val = it.next() orelse return true;
        if (std.mem.eql(u8, name, "u8")) test_u8 = @intCast(parseU64(val))
        else if (std.mem.eql(u8, name, "u16")) test_u16 = @intCast(parseU64(val))
        else if (std.mem.eql(u8, name, "u32")) test_u32 = @intCast(parseU64(val))
        else if (std.mem.eql(u8, name, "u64")) test_u64 = parseU64(val)
        else if (std.mem.eql(u8, name, "i32")) test_i32 = @intCast(parseI64(val))
        else if (std.mem.eql(u8, name, "f32")) test_f32 = std.fmt.parseFloat(f32, val) catch 0
        else if (std.mem.eql(u8, name, "f64")) test_f64 = std.fmt.parseFloat(f64, val) catch 0
        else if (std.mem.eql(u8, name, "injected")) injected_value = @intCast(parseU64(val))
        else if (std.mem.eql(u8, name, "freeze")) freeze_value = @intCast(parseU64(val))
        else if (std.mem.eql(u8, name, "ptr_target")) ptr_target = @intCast(parseU64(val))
        else writeAll("ERR unknown name\n");
        writeAll("OK\n");
        return true;
    }
    if (std.mem.eql(u8, cmd, "call")) {
        const what = it.next() orelse return true;
        if (std.mem.eql(u8, what, "hook")) {
            const arg_s = it.next() orelse "0";
            const arg: i32 = @intCast(parseI64(arg_s));
            print("RESULT {d}\n", .{hook_target(arg)});
        } else if (std.mem.eql(u8, what, "puts")) {
            print("RESULT {d}\n", .{call_puts()});
        } else {
            writeAll("ERR unknown call\n");
        }
        return true;
    }
    if (std.mem.eql(u8, cmd, "sleep")) {
        const ms = parseU64(it.next() orelse "0");
        var req: c.timespec = .{ .sec = @intCast(ms / 1000), .nsec = @intCast((ms % 1000) * 1_000_000) };
        while (c.nanosleep(&req, &req) < 0) {
            if (c.errno(-1) != .INTR) break;
        }
        writeAll("OK\n");
        return true;
    }
    if (std.mem.eql(u8, cmd, "spin")) {
        const ms = parseU64(it.next() orelse "0");
        const end = nowMs() + ms;
        while (nowMs() < end) {
            freeze_value +%= 1;
            var req: c.timespec = .{ .sec = 0, .nsec = 1_000_000 };
            _ = c.nanosleep(&req, null);
        }
        writeAll("OK\n");
        return true;
    }
    writeAll("ERR unknown command\n");
    return true;
}

fn nowMs() u64 {
    var ts: c.timespec = undefined;
    if (c.clock_gettime(.MONOTONIC, &ts) < 0) return 0;
    return @as(u64, @intCast(ts.sec)) * 1000 + @as(u64, @intCast(ts.nsec)) / 1_000_000;
}

const PR_SET_PTRACER = 0x59616d61;
const PR_SET_PTRACER_ANY: usize = std.math.maxInt(usize);

pub fn main() void {
    _ = std.os.linux.prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    ptr_level1 = @intFromPtr(&ptr_target);
    ptr_level2 = @intFromPtr(&ptr_level1);
    print("READY pid={d}\n", .{c.getpid()});
    printAddr("test_u8", @intFromPtr(&test_u8));
    printAddr("test_u16", @intFromPtr(&test_u16));
    printAddr("test_u32", @intFromPtr(&test_u32));
    printAddr("test_u64", @intFromPtr(&test_u64));
    printAddr("test_i32", @intFromPtr(&test_i32));
    printAddr("test_f32", @intFromPtr(&test_f32));
    printAddr("test_f64", @intFromPtr(&test_f64));
    printAddr("test_bytes", @intFromPtr(&test_bytes));
    printAddr("test_string", @intFromPtr(&test_string));
    printAddr("ptr_target", @intFromPtr(&ptr_target));
    printAddr("ptr_level1", @intFromPtr(&ptr_level1));
    printAddr("ptr_level2", @intFromPtr(&ptr_level2));
    printAddr("injected_value", @intFromPtr(&injected_value));
    printAddr("freeze_value", @intFromPtr(&freeze_value));
    printAddr("hook_target", @intFromPtr(&hook_target));
    printAddr("call_puts", @intFromPtr(&call_puts));
    writeAll("END\n");

    var in_buf: [4096]u8 = undefined;
    var pending: [4096]u8 = undefined;
    var pending_len: usize = 0;
    while (true) {
        const n = c.read(0, &in_buf, in_buf.len);
        if (n <= 0) break;
        for (in_buf[0..@intCast(n)]) |ch| {
            if (ch == '\n') {
                if (!handle(pending[0..pending_len])) return;
                pending_len = 0;
            } else if (pending_len < pending.len) {
                pending[pending_len] = ch;
                pending_len += 1;
            }
        }
    }
}
