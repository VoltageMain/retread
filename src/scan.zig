const std = @import("std");
const err = @import("err.zig");
const util = @import("util.zig");
const os = @import("os.zig");
const value_mod = @import("value.zig");

pub const Allocator = std.mem.Allocator;
pub const Error = err.Error;
pub const Diag = err.Diag;
pub const Value = value_mod.Value;
pub const ValueType = value_mod.ValueType;
pub const ScanMode = value_mod.ScanMode;

pub const RegionFilter = struct {
    writable: bool = true,
    executable: bool = false,
    private: bool = true,
    mapped: bool = false,
    all_regions: bool = false,
    path_substr: ?[]const u8 = null,
};

pub const ScanParams = struct {
    kind: ValueType,
    mode: ScanMode,
    value: ?Value = null,
    value2: ?Value = null,
    filter: RegionFilter = .{},
    alignment: usize = 0,
    max_results: usize = 100000,
    max_snapshot_bytes: usize = 256 * 1024 * 1024,
    max_region_size: u64 = 64 * 1024 * 1024,
};

pub const ScanResult = struct {
    address: u64,
    value: Value,
    previous: Value,
    region_index: usize = 0,
};

pub const SnapshotRegion = struct {
    base: u64,
    data: []u8,
};

pub const Snapshot = struct {
    gpa: Allocator,
    kind: ValueType,
    initial_mode: ScanMode,
    alignment: usize = 1,
    value: ?Value = null,
    value2: ?Value = null,
    results: std.ArrayList(ScanResult) = .empty,
    raw_regions: std.ArrayList(SnapshotRegion) = .empty,
    raw_bytes: usize = 0,
    candidate_count: u64 = 0,

    pub fn deinit(self: *Snapshot) void {
        self.results.deinit(self.gpa);
        for (self.raw_regions.items) |r| self.gpa.free(r.data);
        self.raw_regions.deinit(self.gpa);
    }
};

pub fn naturalAlign(kind: ValueType) usize {
    return switch (kind) {
        .u8, .i8, .bytes, .string => 1,
        .u16, .i16 => 2,
        .u32, .i32, .f32 => 4,
        .u64, .i64, .f64 => 8,
    };
}

pub fn effectiveAlign(kind: ValueType, requested: usize) Error!usize {
    if (requested == 0) return naturalAlign(kind);
    return requested;
}

fn alignUp(v: u64, a: usize) u64 {
    const aa: u64 = @intCast(a);
    if (aa <= 1) return v;
    return (v + aa - 1) & ~(aa - 1);
}

pub fn regionMatches(r: os.Region, f: RegionFilter) bool {
    if (!r.read) return false;
    if (f.all_regions) {
        if (f.writable and !r.write) return false;
        if (f.executable and !r.exec) return false;
        if (f.private and !r.private) return false;
    } else {
        if (f.writable and !r.write) return false;
        if (f.private and !r.private) return false;
        if (f.executable and !r.exec) return false;
    }
    if (f.mapped and r.path.len == 0) return false;
    if (f.path_substr) |sub| {
        if (sub.len > 0 and std.mem.indexOf(u8, r.path, sub) == null) return false;
    }
    return true;
}

pub fn selectRegionIndices(gpa: Allocator, regs: []const os.Region, f: RegionFilter, diag: *Diag) Error![]usize {
    var list: std.ArrayList(usize) = .empty;
    errdefer list.deinit(gpa);
    for (regs, 0..) |r, i| {
        if (r.size() == 0) continue;
        if (!regionMatches(r, f)) continue;
        list.append(gpa, i) catch return error.OutOfMemory;
    }
    if (list.items.len == 0) {
        return diag.fail(.not_found, "no memory regions matched the filter", .{});
    }
    return list.toOwnedSlice(gpa) catch return error.OutOfMemory;
}

fn makeValue(kind: ValueType, bytes: []const u8) Value {
    var v: Value = .{ .kind = kind };
    const n = if (kind.fixedSize() != 0) kind.fixedSize() else bytes.len;
    v.len = @intCast(n);
    @memcpy(v.bytes[0..n], bytes[0..n]);
    return v;
}

fn appendResult(snap: *Snapshot, address: u64, value: *const Value, previous: *const Value, region_index: usize, max_results: usize, diag: *Diag) Error!void {
    if (snap.results.items.len >= max_results) {
        return diag.fail(.runtime, "scan exceeded maximum results ({d}); narrow the region filter or raise --max-results", .{max_results});
    }
    snap.results.append(snap.gpa, .{
        .address = address,
        .value = value.*,
        .previous = previous.*,
        .region_index = region_index,
    }) catch return error.OutOfMemory;
}

fn validateParams(params: *const ScanParams, diag: *Diag) Error!void {
    const diff = params.mode.isDiff();
    if (diff) return;
    if (params.mode == .unknown) {
        if (!params.kind.isNumeric() and params.value == null) {
            return diag.fail(.usage, "unknown scan for {s} requires --value to define the value length", .{params.kind.name()});
        }
        return;
    }
    if (params.value == null) return diag.fail(.usage, "scan mode {s} requires --value", .{params.mode.name()});
    if (params.mode == .between and params.value2 == null) return diag.fail(.usage, "scan mode between requires --value and --value2", .{});
    if (!params.kind.isNumeric() and params.mode != .exact and params.mode != .not_equal) {
        return diag.fail(.unsupported, "scan mode {s} is not supported for {s}", .{ params.mode.name(), params.kind.name() });
    }
    if (params.mode == .between and params.value2.?.kind != params.kind) return diag.fail(.usage, "value2 type does not match scan type", .{});
}

pub fn scanFirst(proc: *os.Process, params: ScanParams, diag: *Diag) Error!Snapshot {
    try validateParams(&params, diag);
    const al = try effectiveAlign(params.kind, params.alignment);
    var snap: Snapshot = .{ .gpa = proc.gpa, .kind = params.kind, .initial_mode = params.mode, .alignment = al, .value = params.value, .value2 = params.value2 };
    errdefer snap.deinit();

    const regs = try proc.regions(diag);
    defer os.freeRegions(proc.gpa, regs);
    const selected = try selectRegionIndices(proc.gpa, regs, params.filter, diag);
    defer proc.gpa.free(selected);

    if (params.mode == .unknown) {
        const unknown_len = if (params.kind.isNumeric()) params.kind.fixedSize() else params.value.?.size();
        try scanUnknown(proc, regs, selected, al, unknown_len, params.max_snapshot_bytes, params.max_region_size, &snap, diag);
        return snap;
    }

    const value_len: usize = params.value.?.size();
    const chunk_size: usize = @max((1024 * 1024 / al) * al, al);
    const buf = proc.gpa.alloc(u8, chunk_size + value_len) catch return error.OutOfMemory;
    defer proc.gpa.free(buf);

    for (selected) |ri| {
        const r = regs[ri];
        if (r.size() > params.max_region_size) continue;
        var pos = alignUp(r.start, al);
        while (pos + value_len <= r.end) {
            const remaining: usize = @intCast(@min(@as(u64, chunk_size), r.end - pos));
            const read_len: usize = @intCast(@min(@as(u64, @intCast(remaining + value_len - 1)), r.end - pos));
            proc.readMem(pos, buf[0..read_len], diag) catch {
                pos += remaining;
                continue;
            };
            const limit = read_len - value_len + 1;
            var off: usize = 0;
            while (off < limit) : (off += al) {
                const cur_b = buf[off .. off + value_len];
                const cur = makeValue(params.kind, cur_b);
                const target = params.value.?;
                const t2: ?*const Value = if (params.value2) |*v2| v2 else null;
                if (try value_mod.compare(params.mode, &cur, &cur, &target, t2, diag)) {
                    try appendResult(&snap, pos + off, &cur, &cur, ri, params.max_results, diag);
                }
            }
            pos += remaining;
        }
    }
    snap.candidate_count = @intCast(snap.results.items.len);
    return snap;
}

fn scanUnknown(proc: *os.Process, regs: []const os.Region, selected: []const usize, al: usize, value_len: usize, max_bytes: usize, max_region_size: u64, snap: *Snapshot, diag: *Diag) Error!void {
    var total: usize = 0;
    var candidates: u64 = 0;
    for (selected) |ri| {
        const r = regs[ri];
        if (r.size() > max_region_size) continue;
        const data = proc.gpa.alloc(u8, @intCast(r.size())) catch return error.OutOfMemory;
        errdefer proc.gpa.free(data);
        proc.readMem(r.start, data, diag) catch {
            proc.gpa.free(data);
            continue;
        };
        if (total + data.len > max_bytes) {
            proc.gpa.free(data);
            return diag.fail(.runtime, "unknown initial scan snapshot exceeds {d} bytes; narrow the region filter or raise --max-snapshot-bytes", .{max_bytes});
        }
        total += data.len;
        const first = alignUp(r.start, al);
        if (first + value_len <= r.end) {
            candidates += (r.end - first - value_len) / al + 1;
        }
        snap.raw_regions.append(proc.gpa, .{ .base = r.start, .data = data }) catch return error.OutOfMemory;
    }
    snap.raw_bytes = total;
    snap.candidate_count = candidates;
}

pub fn scanDiff(proc: *os.Process, prev: *const Snapshot, mode: ScanMode, max_results: usize, diag: *Diag) Error!Snapshot {
    if (!mode.isDiff()) return diag.fail(.usage, "scan mode {s} is not a diff mode", .{mode.name()});
    const gpa = proc.gpa;
    var snap: Snapshot = .{
        .gpa = gpa,
        .kind = prev.kind,
        .initial_mode = prev.initial_mode,
        .alignment = prev.alignment,
        .value = prev.value,
        .value2 = prev.value2,
    };
    errdefer snap.deinit();

    if (prev.raw_regions.items.len > 0) {
        const value_len: usize = if (prev.kind.fixedSize() != 0) prev.kind.fixedSize() else if (prev.value) |v| v.size() else return diag.fail(.io, "snapshot is missing the value length for {s}", .{prev.kind.name()});
        const chunk_size: usize = 1024 * 1024;
        const buf = gpa.alloc(u8, chunk_size + value_len) catch return error.OutOfMemory;
        defer gpa.free(buf);
        for (prev.raw_regions.items) |raw| {
            const region_len = raw.data.len;
            const start_off: usize = @intCast(alignUp(raw.base, prev.alignment) - raw.base);
            var pos: usize = 0;
            while (pos < region_len) {
                const remaining = @min(chunk_size, region_len - pos);
                const read_len = @min(remaining + value_len - 1, region_len - pos);
                proc.readMem(raw.base + pos, buf[0..read_len], diag) catch {
                    pos += remaining;
                    continue;
                };
                if (read_len >= value_len) {
                    const limit = read_len - value_len + 1;
                    var off: usize = if (pos == 0) start_off else 0;
                    while (off < limit and off < remaining) : (off += prev.alignment) {
                        const prev_b = raw.data[pos + off .. pos + off + value_len];
                        const cur_b = buf[off .. off + value_len];
                        const prev_v = makeValue(prev.kind, prev_b);
                        const cur_v = makeValue(prev.kind, cur_b);
                        if (try value_mod.compare(mode, &cur_v, &prev_v, &prev_v, null, diag)) {
                            try appendResult(&snap, raw.base + pos + off, &cur_v, &prev_v, 0, max_results, diag);
                        }
                    }
                }
                pos += remaining;
            }
        }
    } else {
        for (prev.results.items) |res| {
            const len = res.value.size();
            var cur_v = res.value;
            cur_v.len = @intCast(len);
            proc.readMem(res.address, cur_v.bytes[0..len], diag) catch continue;
            if (try value_mod.compare(mode, &cur_v, &res.value, &res.value, null, diag)) {
                try appendResult(&snap, res.address, &cur_v, &res.value, res.region_index, max_results, diag);
            }
        }
    }
    snap.candidate_count = @intCast(snap.results.items.len);
    return snap;
}

pub fn scan(proc: *os.Process, params: ScanParams, snapshot_path: ?[]const u8, diag: *Diag) Error!Snapshot {
    if (params.mode.isDiff()) {
        const path = snapshot_path orelse return diag.fail(.usage, "scan mode {s} requires --snapshot with an existing snapshot", .{params.mode.name()});
        var prev = try loadSnapshot(proc.gpa, path, diag);
        defer prev.deinit();
        if (prev.kind != params.kind) {
            return diag.fail(.usage, "snapshot type is {s}, scan type is {s}", .{ prev.kind.name(), params.kind.name() });
        }
        var next = try scanDiff(proc, &prev, params.mode, params.max_results, diag);
        errdefer next.deinit();
        if (snapshot_path) |p| {
            saveSnapshot(proc.gpa, p, &next, diag) catch |e| {
                next.deinit();
                return e;
            };
        }
        return next;
    }
    var snap = try scanFirst(proc, params, diag);
    errdefer snap.deinit();
    if (snapshot_path) |p| {
        saveSnapshot(proc.gpa, p, &snap, diag) catch |e| {
            snap.deinit();
            return e;
        };
    }
    return snap;
}

fn appendU8(list: *std.ArrayList(u8), gpa: Allocator, v: u8) Error!void {
    list.append(gpa, v) catch return error.OutOfMemory;
}
fn appendU32(list: *std.ArrayList(u8), gpa: Allocator, v: u32) Error!void {
    var b: [4]u8 = undefined;
    b[0] = @truncate(v);
    b[1] = @truncate(v >> 8);
    b[2] = @truncate(v >> 16);
    b[3] = @truncate(v >> 24);
    list.appendSlice(gpa, &b) catch return error.OutOfMemory;
}
fn appendU64(list: *std.ArrayList(u8), gpa: Allocator, v: u64) Error!void {
    var b: [8]u8 = undefined;
    for (0..8) |i| b[i] = @truncate(v >> @intCast(i * 8));
    list.appendSlice(gpa, &b) catch return error.OutOfMemory;
}
fn appendValue(list: *std.ArrayList(u8), gpa: Allocator, v: *const Value) Error!void {
    try appendU32(list, gpa, v.len);
    list.appendSlice(gpa, v.bytes[0..v.len]) catch return error.OutOfMemory;
}

pub fn saveSnapshot(gpa: Allocator, path: []const u8, snap: *const Snapshot, diag: *Diag) Error!void {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(gpa);
    buf.appendSlice(gpa, "RTRSNAP1") catch return error.OutOfMemory;
    try appendU32(&buf, gpa, 1);
    try appendU8(&buf, gpa, @intFromEnum(snap.kind));
    try appendU8(&buf, gpa, @intFromEnum(snap.initial_mode));
    try appendU32(&buf, gpa, @intCast(snap.alignment));
    try appendU32(&buf, gpa, @intCast(snap.candidate_count));
    try appendU64(&buf, gpa, @intCast(snap.raw_bytes));
    if (snap.value) |*v| {
        try appendU8(&buf, gpa, 1);
        try appendValue(&buf, gpa, v);
    } else {
        try appendU8(&buf, gpa, 0);
    }
    if (snap.value2) |*v| {
        try appendU8(&buf, gpa, 1);
        try appendValue(&buf, gpa, v);
    } else {
        try appendU8(&buf, gpa, 0);
    }
    try appendU32(&buf, gpa, @intCast(snap.raw_regions.items.len));
    for (snap.raw_regions.items) |r| {
        try appendU64(&buf, gpa, r.base);
        try appendU64(&buf, gpa, @intCast(r.data.len));
        buf.appendSlice(gpa, r.data) catch return error.OutOfMemory;
    }
    try appendU32(&buf, gpa, @intCast(snap.results.items.len));
    for (snap.results.items) |res| {
        try appendU64(&buf, gpa, res.address);
        try appendU32(&buf, gpa, @intCast(res.region_index));
        try appendValue(&buf, gpa, &res.value);
        try appendValue(&buf, gpa, &res.previous);
    }
    try util.writeFileAtomic(gpa, path, buf.items, null, diag);
}

const Reader = struct {
    data: []const u8,
    pos: usize = 0,

    fn need(self: *Reader, n: usize) Error!void {
        if (n > self.data.len - self.pos) return error.Io;
    }
    fn readU8(self: *Reader) Error!u8 {
        try self.need(1);
        const v = self.data[self.pos];
        self.pos += 1;
        return v;
    }
    fn readU32(self: *Reader) Error!u32 {
        try self.need(4);
        const v = @as(u32, self.data[self.pos]) | (@as(u32, self.data[self.pos + 1]) << 8) | (@as(u32, self.data[self.pos + 2]) << 16) | (@as(u32, self.data[self.pos + 3]) << 24);
        self.pos += 4;
        return v;
    }
    fn readU64(self: *Reader) Error!u64 {
        try self.need(8);
        var v: u64 = 0;
        for (0..8) |i| v |= @as(u64, self.data[self.pos + i]) << @intCast(i * 8);
        self.pos += 8;
        return v;
    }
    fn readSlice(self: *Reader, n: usize) Error![]const u8 {
        try self.need(n);
        const s = self.data[self.pos .. self.pos + n];
        self.pos += n;
        return s;
    }
};

fn readValue(gpa: Allocator, r: *Reader, kind: ValueType) Error!Value {
    const len = try r.readU32();
    if (len == 0 or len > value_mod.MAX_VALUE_LEN) return error.Io;
    const bytes = try r.readSlice(len);
    _ = gpa;
    return makeValue(kind, bytes);
}

pub fn loadSnapshot(gpa: Allocator, path: []const u8, diag: *Diag) Error!Snapshot {
    const data = try util.readFileAlloc(gpa, path, 1024 * 1024 * 1024, diag);
    defer gpa.free(data);
    var r: Reader = .{ .data = data };
    const magic = r.readSlice(8) catch return diag.fail(.io, "snapshot {s}: truncated header", .{path});
    if (!std.mem.eql(u8, magic, "RTRSNAP1")) return diag.fail(.io, "snapshot {s}: bad magic", .{path});
    const version = r.readU32() catch return diag.fail(.io, "snapshot {s}: truncated version", .{path});
    if (version != 1) return diag.fail(.unsupported, "snapshot {s}: unsupported version {d}", .{ path, version });
    const kind_i = r.readU8() catch return diag.fail(.io, "snapshot {s}: truncated type", .{path});
    const mode_i = r.readU8() catch return diag.fail(.io, "snapshot {s}: truncated mode", .{path});
    if (kind_i >= @typeInfo(ValueType).@"enum".field_names.len) return diag.fail(.io, "snapshot {s}: invalid type", .{path});
    if (mode_i >= @typeInfo(ScanMode).@"enum".field_names.len) return diag.fail(.io, "snapshot {s}: invalid mode", .{path});
    const kind: ValueType = @enumFromInt(kind_i);
    const mode: ScanMode = @enumFromInt(mode_i);
    const al = r.readU32() catch return diag.fail(.io, "snapshot {s}: truncated alignment", .{path});
    const candidate_count = r.readU32() catch return diag.fail(.io, "snapshot {s}: truncated candidate count", .{path});
    const raw_bytes = r.readU64() catch return diag.fail(.io, "snapshot {s}: truncated raw size", .{path});
    var snap: Snapshot = .{ .gpa = gpa, .kind = kind, .initial_mode = mode, .alignment = if (al == 0) 1 else al, .candidate_count = candidate_count, .raw_bytes = @intCast(raw_bytes) };
    errdefer snap.deinit();
    const has_v = r.readU8() catch return diag.fail(.io, "snapshot {s}: truncated value flag", .{path});
    if (has_v != 0) snap.value = readValue(gpa, &r, kind) catch return diag.fail(.io, "snapshot {s}: malformed value", .{path});
    const has_v2 = r.readU8() catch return diag.fail(.io, "snapshot {s}: truncated value2 flag", .{path});
    if (has_v2 != 0) snap.value2 = readValue(gpa, &r, kind) catch return diag.fail(.io, "snapshot {s}: malformed value2", .{path});
    const raw_count = r.readU32() catch return diag.fail(.io, "snapshot {s}: truncated region count", .{path});
    var i: u32 = 0;
    while (i < raw_count) : (i += 1) {
        const base = r.readU64() catch return diag.fail(.io, "snapshot {s}: truncated region base", .{path});
        const len = r.readU64() catch return diag.fail(.io, "snapshot {s}: truncated region length", .{path});
        if (len > 512 * 1024 * 1024) return diag.fail(.io, "snapshot {s}: region too large", .{path});
        const bytes = r.readSlice(@intCast(len)) catch return diag.fail(.io, "snapshot {s}: truncated region data", .{path});
        const copy = gpa.dupe(u8, bytes) catch return error.OutOfMemory;
        snap.raw_regions.append(gpa, .{ .base = base, .data = copy }) catch {
            gpa.free(copy);
            return error.OutOfMemory;
        };
    }
    const res_count = r.readU32() catch return diag.fail(.io, "snapshot {s}: truncated result count", .{path});
    i = 0;
    while (i < res_count) : (i += 1) {
        const addr = r.readU64() catch return diag.fail(.io, "snapshot {s}: truncated result address", .{path});
        const region_index = r.readU32() catch return diag.fail(.io, "snapshot {s}: truncated result region", .{path});
        const cur = readValue(gpa, &r, kind) catch return diag.fail(.io, "snapshot {s}: malformed result value", .{path});
        const prev = readValue(gpa, &r, kind) catch return diag.fail(.io, "snapshot {s}: malformed result previous", .{path});
        snap.results.append(gpa, .{ .address = addr, .value = cur, .previous = prev, .region_index = region_index }) catch return error.OutOfMemory;
    }
    return snap;
}

pub const PointerChain = struct {
    base: u64,
    offsets: []i64,
    target: u64,
    pub fn deinit(self: *PointerChain, gpa: Allocator) void {
        gpa.free(self.offsets);
    }
};

const PtrNode = struct {
    addr: u64,
    chain: []u64,
    offsets: []i64,
};

fn nodeContains(node: *const PtrNode, addr: u64) bool {
    for (node.chain) |a| if (a == addr) return true;
    return false;
}

fn freeNodes(gpa: Allocator, nodes: []PtrNode) void {
    for (nodes) |n| {
        gpa.free(n.chain);
        gpa.free(n.offsets);
    }
    gpa.free(nodes);
}

pub const PointerParams = struct {
    depth: usize = 3,
    max_offset: u64 = 4096,
    max_candidates: usize = 256,
    max_results: usize = 64,
    filter: RegionFilter = .{},
};

pub fn pointerScan(proc: *os.Process, target: u64, params: PointerParams, diag: *Diag) Error![]PointerChain {
    if (params.depth == 0 or params.depth > 5) return diag.fail(.usage, "pointer scan depth must be 1 to 5", .{});
    const gpa = proc.gpa;
    const regs = try proc.regions(diag);
    defer os.freeRegions(gpa, regs);
    const selected = try selectRegionIndices(gpa, regs, params.filter, diag);
    defer gpa.free(selected);

    var results: std.ArrayList(PointerChain) = .empty;
    errdefer {
        for (results.items) |*c| c.deinit(gpa);
        results.deinit(gpa);
    }

    var frontier = gpa.alloc(PtrNode, 1) catch return error.OutOfMemory;
    frontier[0] = .{
        .addr = target,
        .chain = gpa.alloc(u64, 0) catch return error.OutOfMemory,
        .offsets = gpa.alloc(i64, 0) catch return error.OutOfMemory,
    };
    var frontier_len: usize = 1;

    const chunk_size: usize = 1024 * 1024;
    const buf = gpa.alloc(u8, chunk_size + 7) catch return error.OutOfMemory;
    defer gpa.free(buf);

    var level: usize = 0;
    while (level < params.depth) : (level += 1) {
        var next_list: std.ArrayList(PtrNode) = .empty;
        errdefer {
            for (next_list.items) |n| {
                gpa.free(n.chain);
                gpa.free(n.offsets);
            }
            next_list.deinit(gpa);
        }
        var found_any = false;
        for (selected) |ri| {
            const r = regs[ri];
            var pos = alignUp(r.start, 8);
            while (pos + 8 <= r.end) {
                const remaining: usize = @intCast(@min(@as(u64, chunk_size), r.end - pos));
                const read_len = @min(remaining + 7, @as(usize, @intCast(r.end - pos)));
                proc.readMem(pos, buf[0..read_len], diag) catch {
                    pos += remaining;
                    continue;
                };
                var off: usize = 0;
                while (off + 8 <= remaining) : (off += 8) {
                    const slot = pos + off;
                    const val = std.mem.readInt(u64, buf[off..][0..8], .little);
                    for (frontier[0..frontier_len]) |node| {
                        if (val > node.addr) continue;
                        const delta = node.addr - val;
                        if (delta > params.max_offset) continue;
                        if (nodeContains(&node, slot)) continue;
                        found_any = true;
                        if (results.items.len < params.max_results * 32 + 1024) {
                            const offs = gpa.alloc(i64, node.offsets.len + 1) catch return error.OutOfMemory;
                            errdefer gpa.free(offs);
                            offs[0] = @intCast(delta);
                            @memcpy(offs[1..], node.offsets);
                            results.append(gpa, .{ .base = slot, .offsets = offs, .target = target }) catch return error.OutOfMemory;
                        }
                        if (next_list.items.len < params.max_candidates) {
                            const new_chain = gpa.alloc(u64, node.chain.len + 1) catch return error.OutOfMemory;
                            errdefer gpa.free(new_chain);
                            new_chain[0] = slot;
                            @memcpy(new_chain[1..], node.chain);
                            const new_offs = gpa.alloc(i64, node.offsets.len + 1) catch return error.OutOfMemory;
                            errdefer gpa.free(new_offs);
                            new_offs[0] = @intCast(delta);
                            @memcpy(new_offs[1..], node.offsets);
                            next_list.append(gpa, .{ .addr = slot, .chain = new_chain, .offsets = new_offs }) catch return error.OutOfMemory;
                        }
                    }
                }
                pos += remaining;
            }
        }
        freeNodes(gpa, frontier);
        frontier = next_list.toOwnedSlice(gpa) catch return error.OutOfMemory;
        frontier_len = frontier.len;
        if (frontier_len == 0) break;
        if (!found_any) break;
    }
    freeNodes(gpa, frontier);
    std.sort.block(PointerChain, results.items, {}, struct {
        fn deeperFirst(_: void, a: PointerChain, b: PointerChain) bool {
            return a.offsets.len > b.offsets.len;
        }
    }.deeperFirst);
    if (results.items.len > params.max_results) {
        for (results.items[params.max_results..]) |*chain| chain.deinit(gpa);
        results.shrinkRetainingCapacity(params.max_results);
    }
    return results.toOwnedSlice(gpa) catch return error.OutOfMemory;
}

pub const FreezeEntry = struct {
    addr: u64,
    value: Value,
};

pub fn freezeWrite(proc: *os.Process, entries: []const FreezeEntry, diag: *Diag) Error!void {
    for (entries) |e| {
        try proc.writeMem(e.addr, e.value.bytes[0..e.value.size()], diag);
    }
}

test "snapshot round trip" {
    const gpa = std.testing.allocator;
    var d: Diag = .{};
    const v = try value_mod.parseValue(.u32, "0x11223344", &d);
    var snap: Snapshot = .{ .gpa = gpa, .kind = .u32, .initial_mode = .exact, .alignment = 4, .value = v, .candidate_count = 1 };
    defer snap.deinit();
    snap.results.append(gpa, .{ .address = 0x1000, .value = v, .previous = v, .region_index = 0 }) catch unreachable;
    const path = "/tmp/retread_test_snapshot.bin";
    defer _ = std.c.unlink(@ptrCast(path ++ "\x00"));
    try saveSnapshot(gpa, path, &snap, &d);
    var loaded = try loadSnapshot(gpa, path, &d);
    defer loaded.deinit();
    try std.testing.expectEqual(@as(usize, 1), loaded.results.items.len);
    try std.testing.expectEqual(@as(u64, 0x1000), loaded.results.items[0].address);
    try std.testing.expectEqualSlices(u8, v.bytes[0..4], loaded.results.items[0].value.bytes[0..4]);
}

test "region filter" {
    const r: os.Region = .{ .start = 0x1000, .end = 0x2000, .read = true, .write = true, .exec = false, .private = true, .offset = 0, .dev = @constCast("00:00"), .inode = 0, .path = @constCast("") };
    try std.testing.expect(regionMatches(r, .{}));
    try std.testing.expect(!regionMatches(r, .{ .executable = true }));
    try std.testing.expect(!regionMatches(r, .{ .mapped = true }));
    try std.testing.expect(regionMatches(r, .{ .all_regions = true }));
}
