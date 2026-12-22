const std = @import("std");
const err = @import("err.zig");
const util = @import("util.zig");

pub const Allocator = std.mem.Allocator;
pub const Error = err.Error;
pub const Diag = err.Diag;

pub const HookKind = enum { @"inline", got };

pub const HookRecord = struct {
    id: u32,
    kind: HookKind,
    target: u64 = 0,
    handler: u64 = 0,
    trampoline: u64 = 0,
    original_hex: []const u8 = "",
    patched_hex: []const u8 = "",
    got_addr: u64 = 0,
    original_ptr: u64 = 0,
    module_path: []const u8 = "",
    symbol: []const u8 = "",
    owned_addr: u64 = 0,
    owned_size: u64 = 0,
    handler_owned_addr: u64 = 0,
    handler_owned_size: u64 = 0,
    enabled: bool = true,

    pub fn deinit(self: *HookRecord, gpa: Allocator) void {
        gpa.free(self.original_hex);
        gpa.free(self.patched_hex);
        gpa.free(self.module_path);
        gpa.free(self.symbol);
    }
};

pub const MemPatchRecord = struct {
    id: u32,
    address: u64,
    original_hex: []const u8,
    patched_hex: []const u8,
    active: bool = true,

    pub fn deinit(self: *MemPatchRecord, gpa: Allocator) void {
        gpa.free(self.original_hex);
        gpa.free(self.patched_hex);
    }
};

pub fn hooksPath(gpa: Allocator, dir: []const u8, pid: i32) Error![]u8 {
    return std.fmt.allocPrint(gpa, "{s}/hooks-{d}.json", .{ dir, pid }) catch return error.OutOfMemory;
}

pub fn memPatchesPath(gpa: Allocator, dir: []const u8, pid: i32) Error![]u8 {
    return std.fmt.allocPrint(gpa, "{s}/mempatches-{d}.json", .{ dir, pid }) catch return error.OutOfMemory;
}

fn cloneHook(gpa: Allocator, src: HookRecord) Error!HookRecord {
    var out = src;
    out.original_hex = gpa.dupe(u8, src.original_hex) catch return error.OutOfMemory;
    errdefer gpa.free(out.original_hex);
    out.patched_hex = gpa.dupe(u8, src.patched_hex) catch return error.OutOfMemory;
    errdefer gpa.free(out.patched_hex);
    out.module_path = gpa.dupe(u8, src.module_path) catch return error.OutOfMemory;
    errdefer gpa.free(out.module_path);
    out.symbol = gpa.dupe(u8, src.symbol) catch return error.OutOfMemory;
    return out;
}

pub fn freeHooks(gpa: Allocator, hooks: []HookRecord) void {
    for (hooks) |*h| h.deinit(gpa);
    gpa.free(hooks);
}

pub fn loadHooks(gpa: Allocator, dir: []const u8, pid: i32, diag: *Diag) Error![]HookRecord {
    const path = try hooksPath(gpa, dir, pid);
    defer gpa.free(path);
    if (!util.fileExists(path)) return gpa.alloc(HookRecord, 0) catch return error.OutOfMemory;
    const data = try util.readFileAlloc(gpa, path, 64 * 1024 * 1024, diag);
    defer gpa.free(data);
    var parsed = std.json.parseFromSlice([]HookRecord, gpa, data, .{}) catch |e| {
        return diag.fail(.io, "state {s}: malformed JSON ({s})", .{ path, @errorName(e) });
    };
    defer parsed.deinit();
    var list: std.ArrayList(HookRecord) = .empty;
    errdefer {
        for (list.items) |*h| h.deinit(gpa);
        list.deinit(gpa);
    }
    for (parsed.value) |rec| {
        const copy = try cloneHook(gpa, rec);
        list.append(gpa, copy) catch {
            var c = copy;
            c.deinit(gpa);
            return error.OutOfMemory;
        };
    }
    return list.toOwnedSlice(gpa) catch return error.OutOfMemory;
}

pub fn saveHooks(gpa: Allocator, dir: []const u8, pid: i32, hooks: []const HookRecord, diag: *Diag) Error!void {
    try util.mkdirP(dir, diag);
    const path = try hooksPath(gpa, dir, pid);
    defer gpa.free(path);
    const data = std.json.Stringify.valueAlloc(gpa, hooks, .{}) catch return error.OutOfMemory;
    defer gpa.free(data);
    try util.writeFileAtomic(gpa, path, data, null, diag);
}

fn cloneMemPatch(gpa: Allocator, src: MemPatchRecord) Error!MemPatchRecord {
    var out = src;
    out.original_hex = gpa.dupe(u8, src.original_hex) catch return error.OutOfMemory;
    errdefer gpa.free(out.original_hex);
    out.patched_hex = gpa.dupe(u8, src.patched_hex) catch return error.OutOfMemory;
    return out;
}

pub fn freeMemPatches(gpa: Allocator, patches: []MemPatchRecord) void {
    for (patches) |*p| p.deinit(gpa);
    gpa.free(patches);
}

pub fn loadMemPatches(gpa: Allocator, dir: []const u8, pid: i32, diag: *Diag) Error![]MemPatchRecord {
    const path = try memPatchesPath(gpa, dir, pid);
    defer gpa.free(path);
    if (!util.fileExists(path)) return gpa.alloc(MemPatchRecord, 0) catch return error.OutOfMemory;
    const data = try util.readFileAlloc(gpa, path, 64 * 1024 * 1024, diag);
    defer gpa.free(data);
    var parsed = std.json.parseFromSlice([]MemPatchRecord, gpa, data, .{}) catch |e| {
        return diag.fail(.io, "state {s}: malformed JSON ({s})", .{ path, @errorName(e) });
    };
    defer parsed.deinit();
    var list: std.ArrayList(MemPatchRecord) = .empty;
    errdefer {
        for (list.items) |*p| p.deinit(gpa);
        list.deinit(gpa);
    }
    for (parsed.value) |rec| {
        const copy = try cloneMemPatch(gpa, rec);
        list.append(gpa, copy) catch {
            var c = copy;
            c.deinit(gpa);
            return error.OutOfMemory;
        };
    }
    return list.toOwnedSlice(gpa) catch return error.OutOfMemory;
}

pub fn saveMemPatches(gpa: Allocator, dir: []const u8, pid: i32, patches: []const MemPatchRecord, diag: *Diag) Error!void {
    try util.mkdirP(dir, diag);
    const path = try memPatchesPath(gpa, dir, pid);
    defer gpa.free(path);
    const data = std.json.Stringify.valueAlloc(gpa, patches, .{}) catch return error.OutOfMemory;
    defer gpa.free(data);
    try util.writeFileAtomic(gpa, path, data, null, diag);
}

test "hook state round trip" {
    const gpa = std.testing.allocator;
    var d: Diag = .{};
    const dir = "/tmp/retread_state_test";
    defer {
        const p = std.fmt.allocPrint(gpa, "{s}/hooks-123.json", .{dir}) catch unreachable;
        defer gpa.free(p);
        const pz = gpa.dupeSentinel(u8, p, 0) catch unreachable;
        defer gpa.free(pz);
        _ = std.c.unlink(pz.ptr);
    }
    const recs = [_]HookRecord{.{ .id = 1, .kind = .@"inline", .target = 0x1000, .handler = 0x2000, .trampoline = 0x3000, .original_hex = "9090", .patched_hex = "cccc", .enabled = true }};
    try saveHooks(gpa, dir, 123, &recs, &d);
    const loaded = try loadHooks(gpa, dir, 123, &d);
    defer freeHooks(gpa, loaded);
    try std.testing.expectEqual(@as(usize, 1), loaded.len);
    try std.testing.expectEqual(@as(u64, 0x2000), loaded[0].handler);
    try std.testing.expectEqualStrings("9090", loaded[0].original_hex);
}
