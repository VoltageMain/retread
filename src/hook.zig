const std = @import("std");
const err = @import("err.zig");
const util = @import("util.zig");
const os = @import("os.zig");
const elf = @import("elf.zig");
const x86 = @import("x86.zig");
const state = @import("state.zig");

pub const Allocator = std.mem.Allocator;
pub const Error = err.Error;
pub const Diag = err.Diag;

pub const ABS_JMP_LEN: usize = 14;
pub const PAGE_SIZE: u64 = 4096;

pub const HandlerSpec = union(enum) {
    addr: u64,
    shellcode: []const u8,
};

pub const Decoded = struct {
    off: usize,
    insn: x86.Insn,
};

pub const Overwrite = struct {
    len: usize,
    insns: []Decoded,
    original: [64]u8,
};

pub fn makeAbsJmp(addr: u64, out: []u8) void {
    out[0] = 0xff;
    out[1] = 0x25;
    out[2] = 0;
    out[3] = 0;
    out[4] = 0;
    out[5] = 0;
    for (0..8) |i| out[6 + i] = @truncate(addr >> @intCast(i * 8));
}

fn readU64(b: []const u8) u64 {
    var v: u64 = 0;
    for (0..8) |i| v |= @as(u64, b[i]) << @intCast(i * 8);
    return v;
}

fn writeU64(b: []u8, v: u64) void {
    for (0..8) |i| b[i] = @truncate(v >> @intCast(i * 8));
}

pub fn decodeOverwrite(gpa: Allocator, proc: *os.Process, target: u64, diag: *Diag) Error!Overwrite {
    var original: [64]u8 = @splat(0);
    var got: usize = 0;
    const sizes = [_]usize{ 64, 32, 16 };
    for (sizes) |sz| {
        proc.readMem(target, original[0..sz], diag) catch continue;
        got = sz;
        break;
    }
    if (got == 0) return diag.fail(.io, "cannot read target bytes at 0x{x}", .{target});
    var list: std.ArrayList(Decoded) = .empty;
    errdefer list.deinit(gpa);
    var off: usize = 0;
    var count: usize = 0;
    while (off < ABS_JMP_LEN) {
        if (count >= 16) return diag.fail(.unsupported, "hook target at 0x{x} needs more than 16 instructions to cover {d} bytes", .{ target, ABS_JMP_LEN });
        if (off >= got) return diag.fail(.unsupported, "hook target at 0x{x} is too short to cover {d} bytes", .{ target, ABS_JMP_LEN });
        const insn = x86.decode(original[off..got]) catch |e| {
            return diag.fail(.unsupported, "cannot decode instruction at 0x{x}: {s}", .{ target + off, @errorName(e) });
        };
        list.append(gpa, .{ .off = off, .insn = insn }) catch return error.OutOfMemory;
        off += insn.len;
        count += 1;
    }
    if (off > got) return diag.fail(.unsupported, "hook target at 0x{x} is too short", .{target});
    return .{ .len = off, .insns = list.toOwnedSlice(gpa) catch return error.OutOfMemory, .original = original };
}

pub fn buildTrampoline(gpa: Allocator, target: u64, tramp_addr: u64, ow: *const Overwrite, diag: *Diag) Error![]u8 {
    const total = ow.len + ABS_JMP_LEN;
    const out = gpa.alloc(u8, total) catch return error.OutOfMemory;
    errdefer gpa.free(out);
    var out_off: usize = 0;
    for (ow.insns) |d| {
        const src = ow.original[d.off .. d.off + d.insn.len];
        try x86.relocate(src, d.insn, target + d.off, tramp_addr + out_off, out[out_off .. out_off + d.insn.len], diag);
        out_off += d.insn.len;
    }
    makeAbsJmp(target + ow.len, out[out_off .. out_off + ABS_JMP_LEN]);
    return out;
}

fn remoteMmapHint(proc: *os.Process, hint: u64, len: u64, diag: *Diag) Error!i64 {
    return proc.remoteSyscall(os.linux.SYS_mmap, hint, len, os.linux.PROT_READ | os.linux.PROT_WRITE | os.linux.PROT_EXEC, os.linux.MAP_PRIVATE | os.linux.MAP_ANONYMOUS, std.math.maxInt(u64), 0, diag);
}

fn remoteMmapNear(proc: *os.Process, target: u64, len: u64, diag: *Diag) Error!u64 {
    const page_mask: u64 = ~@as(u64, PAGE_SIZE - 1);
    const base = target & page_mask;
    const deltas = [_]u64{ 0x1000000, 0x2000000, 0x4000000, 0x10000000, 0x20000000, 0x40000000 };
    var hints: [13]u64 = undefined;
    var n: usize = 0;
    for (deltas) |d| {
        if (base > d) {
            hints[n] = base - d;
            n += 1;
        }
        if (base + d > base) {
            hints[n] = base + d;
            n += 1;
        }
    }
    hints[n] = 0;
    n += 1;
    var last_err: i64 = -1;
    for (hints[0..n]) |hint| {
        const rc = try remoteMmapHint(proc, hint, len, diag);
        if (rc > 0 and rc < 0x0000800000000000) {
            const addr: u64 = @intCast(rc);
            const diff = if (addr > target) addr - target else target - addr;
            if (diff <= 0x70000000) return addr;
            proc.remoteMunmap(addr, len, diag) catch {};
        } else {
            last_err = rc;
        }
    }
    return diag.fail(.runtime, "remote mmap near 0x{x} failed (last result {d})", .{ target, last_err });
}

fn allocateRegion(proc: *os.Process, bytes: []const u8, diag: *Diag) Error!struct { addr: u64, size: u64 } {
    const size: u64 = @max(PAGE_SIZE, ((@as(u64, bytes.len) + PAGE_SIZE - 1) / PAGE_SIZE) * PAGE_SIZE);
    const addr = try proc.remoteMmap(size, os.linux.PROT_READ | os.linux.PROT_WRITE | os.linux.PROT_EXEC, diag);
    errdefer proc.remoteMunmap(addr, size, diag) catch {};
    try proc.writeMem(addr, bytes, diag);
    return .{ .addr = addr, .size = size };
}

fn resolveHandler(proc: *os.Process, spec: HandlerSpec, diag: *Diag) Error!struct { addr: u64, owned_addr: u64, owned_size: u64 } {
    switch (spec) {
        .addr => |a| return .{ .addr = a, .owned_addr = 0, .owned_size = 0 },
        .shellcode => |sc| {
            if (sc.len == 0) return diag.fail(.usage, "handler shellcode is empty", .{});
            const r = try allocateRegion(proc, sc, diag);
            return .{ .addr = r.addr, .owned_addr = r.addr, .owned_size = r.size };
        },
    }
}

fn nextId(hooks: []const state.HookRecord) u32 {
    var max: u32 = 0;
    for (hooks) |h| if (h.id > max) {
        max = h.id;
    };
    return max + 1;
}

fn cloneRecord(gpa: Allocator, rec: state.HookRecord) Error!state.HookRecord {
    var out = rec;
    out.original_hex = gpa.dupe(u8, rec.original_hex) catch return error.OutOfMemory;
    errdefer gpa.free(out.original_hex);
    out.patched_hex = gpa.dupe(u8, rec.patched_hex) catch return error.OutOfMemory;
    errdefer gpa.free(out.patched_hex);
    out.module_path = gpa.dupe(u8, rec.module_path) catch return error.OutOfMemory;
    errdefer gpa.free(out.module_path);
    out.symbol = gpa.dupe(u8, rec.symbol) catch return error.OutOfMemory;
    return out;
}

fn appendHook(gpa: Allocator, hooks: []const state.HookRecord, rec: state.HookRecord, diag: *Diag, dir: []const u8, pid: i32) Error!void {
    var list: std.ArrayList(state.HookRecord) = .empty;
    defer list.deinit(gpa);
    for (hooks) |h| list.append(gpa, h) catch return error.OutOfMemory;
    list.append(gpa, rec) catch return error.OutOfMemory;
    try state.saveHooks(gpa, dir, pid, list.items, diag);
}

pub fn installInline(gpa: Allocator, proc: *os.Process, state_dir: []const u8, target: u64, handler_spec: HandlerSpec, diag: *Diag) Error!state.HookRecord {
    const existing = try state.loadHooks(gpa, state_dir, proc.pid, diag);
    defer state.freeHooks(gpa, existing);
    for (existing) |h| {
        if (h.kind == .@"inline" and h.target == target and h.enabled) return diag.fail(.verify, "an active inline hook already exists at 0x{x}", .{target});
    }
    try proc.suspendAll(diag);
    defer proc.resumeAll();

    const ow = try decodeOverwrite(gpa, proc, target, diag);
    defer gpa.free(ow.insns);
    const tramp_addr = try remoteMmapNear(proc, target, PAGE_SIZE, diag);
    var tramp_owned = true;
    errdefer if (tramp_owned) proc.remoteMunmap(tramp_addr, PAGE_SIZE, diag) catch {};

    const tramp_bytes = try buildTrampoline(gpa, target, tramp_addr, &ow, diag);
    defer gpa.free(tramp_bytes);
    try proc.writeMem(tramp_addr, tramp_bytes, diag);

    const handler = try resolveHandler(proc, handler_spec, diag);
    var handler_owned = handler.owned_addr != 0;
    errdefer if (handler_owned) proc.remoteMunmap(handler.owned_addr, handler.owned_size, diag) catch {};

    const patched = gpa.alloc(u8, ow.len) catch return error.OutOfMemory;
    defer gpa.free(patched);
    @memset(patched, 0x90);
    makeAbsJmp(handler.addr, patched[0..ABS_JMP_LEN]);

    proc.writeMemForce(target, patched, diag) catch |e| return e;
    var target_patched = true;
    errdefer if (target_patched) proc.writeMemForce(target, ow.original[0..ow.len], diag) catch {};

    const check = gpa.alloc(u8, ow.len) catch return error.OutOfMemory;
    defer gpa.free(check);
    try proc.readMem(target, check, diag);
    if (!std.mem.eql(u8, check, patched)) return diag.fail(.verify, "inline hook verification failed at 0x{x}", .{target});

    const orig_hex = util.formatHexAlloc(gpa, ow.original[0..ow.len]) catch return error.OutOfMemory;
    errdefer gpa.free(orig_hex);
    const patched_hex = util.formatHexAlloc(gpa, patched) catch return error.OutOfMemory;
    errdefer gpa.free(patched_hex);

    const rec: state.HookRecord = .{
        .id = nextId(existing),
        .kind = .@"inline",
        .target = target,
        .handler = handler.addr,
        .trampoline = tramp_addr,
        .original_hex = orig_hex,
        .patched_hex = patched_hex,
        .owned_addr = tramp_addr,
        .owned_size = PAGE_SIZE,
        .handler_owned_addr = handler.owned_addr,
        .handler_owned_size = handler.owned_size,
        .enabled = true,
    };
    try appendHook(gpa, existing, rec, diag, state_dir, proc.pid);
    tramp_owned = false;
    handler_owned = false;
    target_patched = false;
    return rec;
}

pub fn installGot(gpa: Allocator, proc: *os.Process, state_dir: []const u8, library: ?[]const u8, symbol: []const u8, handler_spec: HandlerSpec, diag: *Diag) Error!state.HookRecord {
    const slot = try elf.resolveGotSlot(gpa, proc.pid, library, symbol, diag);
    defer gpa.free(slot.module_path);
    const module_copy = gpa.dupe(u8, slot.module_path) catch return error.OutOfMemory;
    errdefer gpa.free(module_copy);
    const symbol_copy = gpa.dupe(u8, symbol) catch return error.OutOfMemory;
    errdefer gpa.free(symbol_copy);
    const existing = try state.loadHooks(gpa, state_dir, proc.pid, diag);
    defer state.freeHooks(gpa, existing);
    for (existing) |h| {
        if (h.kind == .got and h.got_addr == slot.addr and h.enabled) return diag.fail(.verify, "an active GOT hook already exists at 0x{x}", .{slot.addr});
    }
    try proc.suspendAll(diag);
    defer proc.resumeAll();

    const handler = try resolveHandler(proc, handler_spec, diag);
    var handler_owned = handler.owned_addr != 0;
    errdefer if (handler_owned) proc.remoteMunmap(handler.owned_addr, handler.owned_size, diag) catch {};

    var orig_bytes: [8]u8 = undefined;
    try proc.readMem(slot.addr, &orig_bytes, diag);
    const original_ptr = readU64(&orig_bytes);
    var new_bytes: [8]u8 = undefined;
    writeU64(&new_bytes, handler.addr);
    proc.writeMemForce(slot.addr, &new_bytes, diag) catch |e| return e;
    var slot_patched = true;
    errdefer if (slot_patched) proc.writeMemForce(slot.addr, &orig_bytes, diag) catch {};

    var check: [8]u8 = undefined;
    try proc.readMem(slot.addr, &check, diag);
    if (!std.mem.eql(u8, &check, &new_bytes)) return diag.fail(.verify, "GOT hook verification failed at 0x{x}", .{slot.addr});

    const orig_hex = util.formatHexAlloc(gpa, &orig_bytes) catch return error.OutOfMemory;
    errdefer gpa.free(orig_hex);
    const patched_hex = util.formatHexAlloc(gpa, &new_bytes) catch return error.OutOfMemory;
    errdefer gpa.free(patched_hex);
    const rec: state.HookRecord = .{
        .id = nextId(existing),
        .kind = .got,
        .handler = handler.addr,
        .original_hex = orig_hex,
        .patched_hex = patched_hex,
        .got_addr = slot.addr,
        .original_ptr = original_ptr,
        .module_path = module_copy,
        .symbol = symbol_copy,
        .handler_owned_addr = handler.owned_addr,
        .handler_owned_size = handler.owned_size,
        .enabled = true,
    };
    try appendHook(gpa, existing, rec, diag, state_dir, proc.pid);
    handler_owned = false;
    slot_patched = false;
    return rec;
}

fn findIndex(hooks: []const state.HookRecord, id: u32) ?usize {
    for (hooks, 0..) |h, i| if (h.id == id) return i;
    return null;
}

pub fn enableHook(gpa: Allocator, proc: *os.Process, state_dir: []const u8, id: u32, diag: *Diag) Error!void {
    const hooks = try state.loadHooks(gpa, state_dir, proc.pid, diag);
    defer state.freeHooks(gpa, hooks);
    const idx = findIndex(hooks, id) orelse return diag.fail(.not_found, "hook {d} not found", .{id});
    if (hooks[idx].enabled) return diag.fail(.verify, "hook {d} is already enabled", .{id});
    var updated = try cloneRecord(gpa, hooks[idx]);
    defer updated.deinit(gpa);
    const orig = util.parseHexBytes(gpa, updated.original_hex) catch return diag.fail(.io, "hook {d}: invalid original bytes", .{id});
    defer gpa.free(orig);
    const patched = util.parseHexBytes(gpa, updated.patched_hex) catch return diag.fail(.io, "hook {d}: invalid patched bytes", .{id});
    defer gpa.free(patched);
    try proc.suspendAll(diag);
    defer proc.resumeAll();
    if (updated.kind == .@"inline") {
        const cur = gpa.alloc(u8, orig.len) catch return error.OutOfMemory;
        defer gpa.free(cur);
        try proc.readMem(updated.target, cur, diag);
        if (!std.mem.eql(u8, cur, orig)) return diag.fail(.verify, "hook {d}: target bytes at 0x{x} do not match original", .{ id, updated.target });
        try proc.writeMemForce(updated.target, patched, diag);
        const check = gpa.alloc(u8, patched.len) catch return error.OutOfMemory;
        defer gpa.free(check);
        try proc.readMem(updated.target, check, diag);
        if (!std.mem.eql(u8, check, patched)) return diag.fail(.verify, "hook {d}: enable verification failed", .{id});
    } else {
        var cur: [8]u8 = undefined;
        try proc.readMem(updated.got_addr, &cur, diag);
        if (readU64(&cur) != updated.original_ptr) return diag.fail(.verify, "hook {d}: GOT slot at 0x{x} does not match original pointer", .{ id, updated.got_addr });
        var nb: [8]u8 = undefined;
        writeU64(&nb, updated.handler);
        try proc.writeMemForce(updated.got_addr, &nb, diag);
        var check: [8]u8 = undefined;
        try proc.readMem(updated.got_addr, &check, diag);
        if (readU64(&check) != updated.handler) return diag.fail(.verify, "hook {d}: enable verification failed", .{id});
    }
    updated.enabled = true;
    var list: std.ArrayList(state.HookRecord) = .empty;
    defer list.deinit(gpa);
    for (hooks, 0..) |h, i| list.append(gpa, if (i == idx) updated else h) catch return error.OutOfMemory;
    try state.saveHooks(gpa, state_dir, proc.pid, list.items, diag);
}

pub fn disableHook(gpa: Allocator, proc: *os.Process, state_dir: []const u8, id: u32, diag: *Diag) Error!void {
    const hooks = try state.loadHooks(gpa, state_dir, proc.pid, diag);
    defer state.freeHooks(gpa, hooks);
    const idx = findIndex(hooks, id) orelse return diag.fail(.not_found, "hook {d} not found", .{id});
    if (!hooks[idx].enabled) return diag.fail(.verify, "hook {d} is already disabled", .{id});
    var updated = try cloneRecord(gpa, hooks[idx]);
    defer updated.deinit(gpa);
    const orig = util.parseHexBytes(gpa, updated.original_hex) catch return diag.fail(.io, "hook {d}: invalid original bytes", .{id});
    defer gpa.free(orig);
    const patched = util.parseHexBytes(gpa, updated.patched_hex) catch return diag.fail(.io, "hook {d}: invalid patched bytes", .{id});
    defer gpa.free(patched);
    try proc.suspendAll(diag);
    defer proc.resumeAll();
    if (updated.kind == .@"inline") {
        const cur = gpa.alloc(u8, patched.len) catch return error.OutOfMemory;
        defer gpa.free(cur);
        try proc.readMem(updated.target, cur, diag);
        if (!std.mem.eql(u8, cur, patched)) return diag.fail(.verify, "hook {d}: target bytes at 0x{x} do not match hook", .{ id, updated.target });
        try proc.writeMemForce(updated.target, orig, diag);
        const check = gpa.alloc(u8, orig.len) catch return error.OutOfMemory;
        defer gpa.free(check);
        try proc.readMem(updated.target, check, diag);
        if (!std.mem.eql(u8, check, orig)) return diag.fail(.verify, "hook {d}: disable verification failed", .{id});
    } else {
        var cur: [8]u8 = undefined;
        try proc.readMem(updated.got_addr, &cur, diag);
        if (readU64(&cur) != updated.handler) return diag.fail(.verify, "hook {d}: GOT slot at 0x{x} does not match handler", .{ id, updated.got_addr });
        var ob: [8]u8 = undefined;
        writeU64(&ob, updated.original_ptr);
        try proc.writeMemForce(updated.got_addr, &ob, diag);
        var check: [8]u8 = undefined;
        try proc.readMem(updated.got_addr, &check, diag);
        if (readU64(&check) != updated.original_ptr) return diag.fail(.verify, "hook {d}: disable verification failed", .{id});
    }
    updated.enabled = false;
    var list: std.ArrayList(state.HookRecord) = .empty;
    defer list.deinit(gpa);
    for (hooks, 0..) |h, i| list.append(gpa, if (i == idx) updated else h) catch return error.OutOfMemory;
    try state.saveHooks(gpa, state_dir, proc.pid, list.items, diag);
}

pub fn removeHook(gpa: Allocator, proc: *os.Process, state_dir: []const u8, id: u32, diag: *Diag) Error!void {
    var hooks = try state.loadHooks(gpa, state_dir, proc.pid, diag);
    defer state.freeHooks(gpa, hooks);
    const idx = findIndex(hooks, id) orelse return diag.fail(.not_found, "hook {d} not found", .{id});
    if (hooks[idx].enabled) {
        try disableHook(gpa, proc, state_dir, id, diag);
        state.freeHooks(gpa, hooks);
        hooks = try state.loadHooks(gpa, state_dir, proc.pid, diag);
    }
    const idx2 = findIndex(hooks, id) orelse return diag.fail(.not_found, "hook {d} not found after disable", .{id});
    const rec = hooks[idx2];
    try proc.suspendAll(diag);
    defer proc.resumeAll();
    if (rec.owned_addr != 0 and rec.owned_size != 0) {
        proc.remoteMunmap(rec.owned_addr, rec.owned_size, diag) catch |e| return e;
    }
    if (rec.handler_owned_addr != 0 and rec.handler_owned_size != 0) {
        proc.remoteMunmap(rec.handler_owned_addr, rec.handler_owned_size, diag) catch |e| return e;
    }
    var list: std.ArrayList(state.HookRecord) = .empty;
    defer list.deinit(gpa);
    for (hooks, 0..) |h, i| {
        if (i != idx2) list.append(gpa, h) catch return error.OutOfMemory;
    }
    try state.saveHooks(gpa, state_dir, proc.pid, list.items, diag);
}

pub fn resolveTarget(gpa: Allocator, pid: i32, addr: ?u64, symbol: ?[]const u8, library: ?[]const u8, diag: *Diag) Error!u64 {
    if (addr) |a| return a;
    if (symbol) |s| return elf.resolveSymbol(gpa, pid, library, s, diag);
    return diag.fail(.usage, "specify --addr or --symbol", .{});
}

test "absolute jump encoding" {
    var out: [14]u8 = undefined;
    makeAbsJmp(0x1122334455667788, &out);
    try std.testing.expectEqualSlices(u8, &.{ 0xff, 0x25, 0, 0, 0, 0, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11 }, &out);
}
