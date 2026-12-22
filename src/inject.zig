const std = @import("std");
const c = std.c;
const err = @import("err.zig");
const util = @import("util.zig");
const os = @import("os.zig");
const elf = @import("elf.zig");

pub const Allocator = std.mem.Allocator;
pub const Error = err.Error;
pub const Diag = err.Diag;

pub const SCRATCH_SIZE: u64 = 0x20000;
pub const STACK_SIZE: u64 = 0x10000;

pub const InjectMethod = enum { shellcode, dlopen };

pub const InjectResult = struct {
    method: InjectMethod,
    address: u64,
    result: u64,
    handle: u64 = 0,
    bytes_written: usize,
};

fn alignUp(v: u64, a: u64) u64 {
    return (v + a - 1) & ~(a - 1);
}

fn writeU64(b: []u8, v: u64) void {
    for (0..8) |i| b[i] = @truncate(v >> @intCast(i * 8));
}

fn waitTrap(proc: *os.Process, timeout_ms: u64, diag: *Diag) Error!void {
    const start = util.nowMs();
    while (true) {
        var status: i32 = 0;
        const rc = c.waitpid(proc.pid, &status, os.linux.WNOHANG | os.linux.__WALL);
        if (rc < 0) {
            const e = c.errno(rc);
            if (e == .INTR) continue;
            return diag.fail(.runtime, "waitpid during injection failed: {s}", .{util.errnoName(e)});
        }
        if (rc == proc.pid) {
            if (os.wIfStopped(status)) {
                const sig = os.wStopSig(status);
                if (sig == os.SIGTRAP) return;
                return diag.fail(.runtime, "target stopped with signal {d} during injection", .{sig});
            }
            if (os.wIfExited(status)) return diag.fail(.runtime, "target exited during injection with code {d}", .{os.wExitStatus(status)});
            if (os.wIfSignaled(status)) return diag.fail(.runtime, "target killed by signal {d} during injection", .{os.wTermSig(status)});
            return diag.fail(.runtime, "unexpected wait status 0x{x} during injection", .{@as(u32, @bitCast(status))});
        }
        if (util.nowMs() - start >= timeout_ms) {
            _ = c.kill(proc.pid, @enumFromInt(os.SIGSTOP));
            var st2: i32 = 0;
            const rc2 = c.waitpid(proc.pid, &st2, os.linux.__WALL);
            if (rc2 < 0) {
                return diag.fail(.timeout, "injection timed out after {d} ms and target could not be stopped", .{timeout_ms});
            }
            return diag.fail(.timeout, "injection timed out after {d} ms", .{timeout_ms});
        }
        util.sleepMs(1);
    }
}

fn runUntilTrap(proc: *os.Process, saved: os.UserRegs, rip: u64, rsp: u64, rdi: u64, rsi: u64, timeout_ms: u64, diag: *Diag) Error!u64 {
    var regs = saved;
    regs.rip = rip;
    regs.rsp = rsp;
    regs.rdi = rdi;
    regs.rsi = rsi;
    regs.rdx = 0;
    regs.rcx = 0;
    regs.r8 = 0;
    regs.r9 = 0;
    regs.r10 = 0;
    regs.r11 = 0;
    regs.orig_rax = std.math.maxInt(u64);
    try proc.setRegs(regs, diag);
    errdefer proc.setRegs(saved, diag) catch {};
    try proc.cont(diag);
    try waitTrap(proc, timeout_ms, diag);
    const out = try proc.getRegs(diag);
    try proc.setRegs(saved, diag);
    return out.rax;
}

fn cleanupTimeout(proc: *os.Process, e: Error) void {
    proc.resumeAll();
    if (e == error.Timeout) {
        _ = c.kill(proc.pid, @enumFromInt(os.SIGCONT));
    }
}

pub fn injectShellcode(gpa: Allocator, proc: *os.Process, bytes: []const u8, timeout_ms: u64, diag: *Diag) Error!InjectResult {
    _ = gpa;
    if (bytes.len == 0) return diag.fail(.usage, "shellcode is empty", .{});
    if (bytes.len > 0x10000) return diag.fail(.usage, "shellcode exceeds 65536 bytes", .{});
    try proc.suspendAll(diag);
    var suspended = true;
    defer if (suspended) proc.resumeAll();
    const saved = try proc.getRegs(diag);
    const base = try proc.remoteMmap(SCRATCH_SIZE, os.linux.PROT_READ | os.linux.PROT_WRITE | os.linux.PROT_EXEC, diag);
    var mapped = true;
    errdefer if (mapped and suspended) proc.remoteMunmap(base, SCRATCH_SIZE, diag) catch {};

    const trap_addr = base + alignUp(bytes.len, 16);
    if (trap_addr + 1 > base + STACK_SIZE) return diag.fail(.usage, "shellcode is too large for scratch layout", .{});
    const stack_top = (base + SCRATCH_SIZE) & ~@as(u64, 15);
    const rsp = stack_top - 8;
    var ret_bytes: [8]u8 = undefined;
    writeU64(&ret_bytes, trap_addr);
    try proc.writeMem(rsp, &ret_bytes, diag);
    try proc.writeMem(base, bytes, diag);
    const trap_byte = [_]u8{0xcc};
    try proc.writeMem(trap_addr, &trap_byte, diag);

    const result = runUntilTrap(proc, saved, base, rsp, 0, 0, timeout_ms, diag) catch |e| {
        var keep: Diag = .{};
        keep.kind = diag.kind;
        keep.len = diag.len;
        @memcpy(keep.buf[0..diag.len], diag.buf[0..diag.len]);
        proc.remoteMunmap(base, SCRATCH_SIZE, diag) catch {};
        mapped = false;
        proc.resumeAll();
        suspended = false;
        if (e == error.Timeout) _ = c.kill(proc.pid, @enumFromInt(os.SIGCONT));
        diag.kind = keep.kind;
        diag.len = keep.len;
        @memcpy(diag.buf[0..keep.len], keep.buf[0..keep.len]);
        return e;
    };
    proc.remoteMunmap(base, SCRATCH_SIZE, diag) catch {};
    mapped = false;
    return .{ .method = .shellcode, .address = base, .result = result, .bytes_written = bytes.len };
}

fn resolveDlopen(gpa: Allocator, pid: i32, diag: *Diag) Error!u64 {
    if (elf.resolveSymbol(gpa, pid, "libc.so.6", "dlopen", diag)) |addr| return addr else |e| {
        if (e != error.NotFound) return e;
    }
    return elf.resolveSymbol(gpa, pid, "libc.so", "dlopen", diag);
}

fn absolutePath(gpa: Allocator, path: []const u8, diag: *Diag) Error![]u8 {
    if (path.len == 0) return diag.fail(.usage, "shared object path is empty", .{});
    if (path[0] == '/') return gpa.dupe(u8, path) catch return error.OutOfMemory;
    const path_z = gpa.dupeSentinel(u8, path, 0) catch return error.OutOfMemory;
    defer gpa.free(path_z);
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const resolved = c.realpath(path_z.ptr, &buf);
    if (resolved == null) return diag.fail(.not_found, "shared object {s} not found", .{path});
    const s = std.mem.span(resolved.?);
    return gpa.dupe(u8, s) catch return error.OutOfMemory;
}

pub fn injectSo(gpa: Allocator, proc: *os.Process, path: []const u8, timeout_ms: u64, diag: *Diag) Error!InjectResult {
    const abs_path = try absolutePath(gpa, path, diag);
    defer gpa.free(abs_path);
    if (abs_path.len + 1 > 0x700) return diag.fail(.usage, "shared object path is too long", .{});
    const dlopen_addr = try resolveDlopen(gpa, proc.pid, diag);
    try proc.suspendAll(diag);
    const suspended = true;
    defer if (suspended) proc.resumeAll();
    const saved = try proc.getRegs(diag);
    const base = try proc.remoteMmap(SCRATCH_SIZE, os.linux.PROT_READ | os.linux.PROT_WRITE | os.linux.PROT_EXEC, diag);
    const mapped = true;
    errdefer if (mapped and suspended) proc.remoteMunmap(base, SCRATCH_SIZE, diag) catch {};

    const trap_addr = base + 0x800;
    const stack_top = (base + SCRATCH_SIZE) & ~@as(u64, 15);
    const rsp = stack_top - 8;
    var ret_bytes: [8]u8 = undefined;
    writeU64(&ret_bytes, trap_addr);
    try proc.writeMem(rsp, &ret_bytes, diag);
    const path_z = gpa.allocSentinel(u8, abs_path.len, 0) catch return error.OutOfMemory;
    defer gpa.free(path_z);
    @memcpy(path_z[0..abs_path.len], abs_path);
    try proc.writeMem(base, path_z[0 .. abs_path.len + 1], diag);
    const trap_byte = [_]u8{0xcc};
    try proc.writeMem(trap_addr, &trap_byte, diag);

    const result = runUntilTrap(proc, saved, dlopen_addr, rsp, base, 0x102, timeout_ms, diag) catch |e| {
        cleanupTimeout(proc, e);
        return e;
    };
    proc.remoteMunmap(base, SCRATCH_SIZE, diag) catch {};
    if (result == 0) return diag.fail(.runtime, "dlopen({s}) returned null", .{abs_path});
    return .{ .method = .dlopen, .address = base, .result = result, .handle = result, .bytes_written = abs_path.len + 1 };
}
