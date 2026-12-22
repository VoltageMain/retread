const std = @import("std");
const err = @import("err.zig");
const util = @import("util.zig");
const os = @import("os.zig");
const state = @import("state.zig");

pub const Allocator = std.mem.Allocator;
pub const Error = err.Error;
pub const Diag = err.Diag;

pub const Pattern = struct {
    bytes: []u8,
    mask: []u8,

    pub fn deinit(self: *Pattern, gpa: Allocator) void {
        gpa.free(self.bytes);
        gpa.free(self.mask);
    }

    pub fn len(self: Pattern) usize {
        return self.bytes.len;
    }
};

pub fn parsePattern(gpa: Allocator, text: []const u8, diag: *Diag) Error!Pattern {
    var bytes: std.ArrayList(u8) = .empty;
    errdefer bytes.deinit(gpa);
    var mask: std.ArrayList(u8) = .empty;
    errdefer mask.deinit(gpa);
    var i: usize = 0;
    var t = text;
    if (t.len >= 2 and t[0] == '0' and (t[1] == 'x' or t[1] == 'X')) t = t[2..];
    while (i < t.len) {
        const ch = t[i];
        if (ch == ' ' or ch == '\t' or ch == '\n' or ch == '\r' or ch == '_' or ch == ',') {
            i += 1;
            continue;
        }
        if (i + 1 >= t.len) return diag.fail(.usage, "pattern has an odd number of hex digits", .{});
        const a = t[i];
        const b = t[i + 1];
        if (a == '?' and b == '?') {
            bytes.append(gpa, 0) catch return error.OutOfMemory;
            mask.append(gpa, 0) catch return error.OutOfMemory;
        } else {
            const hi = util.hexVal(a) orelse return diag.fail(.usage, "invalid pattern character '{c}'", .{a});
            const lo = util.hexVal(b) orelse return diag.fail(.usage, "invalid pattern character '{c}'", .{b});
            bytes.append(gpa, (hi << 4) | lo) catch return error.OutOfMemory;
            mask.append(gpa, 1) catch return error.OutOfMemory;
        }
        i += 2;
        if (bytes.items.len > 4096) return diag.fail(.usage, "pattern exceeds 4096 bytes", .{});
    }
    if (bytes.items.len == 0) return diag.fail(.usage, "pattern is empty", .{});
    return .{
        .bytes = bytes.toOwnedSlice(gpa) catch return error.OutOfMemory,
        .mask = mask.toOwnedSlice(gpa) catch return error.OutOfMemory,
    };
}

pub fn findPattern(data: []const u8, pattern: Pattern, start: usize) ?usize {
    if (pattern.len() == 0 or pattern.len() > data.len) return null;
    var first_fixed: ?usize = null;
    for (pattern.mask, 0..) |m, i| {
        if (m != 0) {
            first_fixed = i;
            break;
        }
    }
    if (first_fixed == null) {
        if (start + pattern.len() <= data.len) return start;
        return null;
    }
    const ff = first_fixed.?;
    const needle = pattern.bytes[ff];
    var pos = start;
    while (pos + pattern.len() <= data.len) {
        const idx = std.mem.indexOfScalarPos(u8, data, pos + ff, needle) orelse return null;
        const cand = idx - ff;
        var ok = true;
        for (pattern.mask, 0..) |m, i| {
            if (m != 0 and data[cand + i] != pattern.bytes[i]) {
                ok = false;
                break;
            }
        }
        if (ok) return cand;
        pos = cand + 1;
    }
    return null;
}

pub const FilePatchOptions = struct {
    file: []const u8,
    pattern: ?Pattern = null,
    offset: ?u64 = null,
    replace: ?[]const u8 = null,
    nop: ?u64 = null,
    backup: ?[]const u8 = null,
    dry_run: bool = false,
};

pub const FilePatchResult = struct {
    gpa: Allocator,
    offset: u64,
    original: []u8,
    replacement: []u8,
    backup_path: []u8,
    dry_run: bool,

    pub fn deinit(self: *FilePatchResult) void {
        self.gpa.free(self.original);
        self.gpa.free(self.replacement);
        self.gpa.free(self.backup_path);
    }
};

fn defaultBackup(gpa: Allocator, file: []const u8) Error![]u8 {
    return std.fmt.allocPrint(gpa, "{s}.retread.bak", .{file}) catch return error.OutOfMemory;
}

fn makeReplacement(gpa: Allocator, replace: ?[]const u8, nop: ?u64, diag: *Diag) Error![]u8 {
    if (replace != null and nop != null) return diag.fail(.usage, "specify either replace or nop, not both", .{});
    if (replace) |r| {
        if (r.len == 0) return diag.fail(.usage, "replacement is empty", .{});
        return gpa.dupe(u8, r) catch return error.OutOfMemory;
    }
    if (nop) |n| {
        if (n == 0 or n > 1024 * 1024) return diag.fail(.usage, "nop count must be 1 to 1048576", .{});
        const out = gpa.alloc(u8, @intCast(n)) catch return error.OutOfMemory;
        @memset(out, 0x90);
        return out;
    }
    return diag.fail(.usage, "specify replace or nop", .{});
}

pub fn patchFile(gpa: Allocator, opts: FilePatchOptions, diag: *Diag) Error!FilePatchResult {
    if (opts.pattern == null and opts.offset == null) return diag.fail(.usage, "specify pattern or offset", .{});
    if (opts.pattern != null and opts.offset != null) return diag.fail(.usage, "specify either pattern or offset, not both", .{});
    const data = try util.readFileAlloc(gpa, opts.file, 512 * 1024 * 1024, diag);
    defer gpa.free(data);

    var match_off: usize = 0;
    var expected_len: ?usize = null;
    if (opts.pattern) |pat| {
        const found = findPattern(data, pat, 0) orelse return diag.fail(.not_found, "pattern not found in {s}", .{opts.file});
        match_off = found;
        expected_len = pat.len();
    } else {
        const off = opts.offset.?;
        if (off > data.len) return diag.fail(.usage, "offset 0x{x} is beyond end of {s} (0x{x})", .{ off, opts.file, data.len });
        match_off = @intCast(off);
    }

    const replacement = try makeReplacement(gpa, opts.replace, opts.nop, diag);
    errdefer gpa.free(replacement);
    if (expected_len) |n| {
        if (replacement.len != n) {
            return diag.fail(.usage, "replacement length {d} does not match pattern length {d}", .{ replacement.len, n });
        }
    }
    if (match_off + replacement.len > data.len) {
        return diag.fail(.usage, "replacement at 0x{x} extends beyond end of {s}", .{ match_off, opts.file });
    }
    const original = gpa.dupe(u8, data[match_off .. match_off + replacement.len]) catch return error.OutOfMemory;
    errdefer gpa.free(original);

    const backup_path = if (opts.backup) |b| gpa.dupe(u8, b) catch return error.OutOfMemory else try defaultBackup(gpa, opts.file);
    errdefer gpa.free(backup_path);
    if (std.mem.eql(u8, backup_path, opts.file)) return diag.fail(.usage, "backup path must differ from target file", .{});

    if (!opts.dry_run) {
        if (util.fileExists(backup_path)) return diag.fail(.io, "backup {s} already exists", .{backup_path});
        const mode = util.fileMode(opts.file, diag) catch null;
        try util.writeFileAtomic(gpa, backup_path, data, mode, diag);
        const patched = gpa.dupe(u8, data) catch return error.OutOfMemory;
        defer gpa.free(patched);
        @memcpy(patched[match_off .. match_off + replacement.len], replacement);
        try util.writeFileAtomic(gpa, opts.file, patched, mode, diag);
    }
    return .{
        .gpa = gpa,
        .offset = match_off,
        .original = original,
        .replacement = replacement,
        .backup_path = backup_path,
        .dry_run = opts.dry_run,
    };
}

pub fn restoreFile(gpa: Allocator, file: []const u8, backup: []const u8, diag: *Diag) Error!void {
    const data = try util.readFileAlloc(gpa, backup, 512 * 1024 * 1024, diag);
    defer gpa.free(data);
    const mode = util.fileMode(backup, diag) catch null;
    try util.writeFileAtomic(gpa, file, data, mode, diag);
}

pub const FilePatchDef = struct {
    name: []u8,
    pattern: ?Pattern = null,
    offset: ?u64 = null,
    replace: ?[]u8 = null,
    nop: ?u64 = null,

    pub fn deinit(self: *FilePatchDef, gpa: Allocator) void {
        gpa.free(self.name);
        if (self.pattern) |*p| p.deinit(gpa);
        if (self.replace) |r| gpa.free(r);
    }
};

pub const MemPatchDef = struct {
    name: []u8,
    address: u64,
    bytes: []u8,

    pub fn deinit(self: *MemPatchDef, gpa: Allocator) void {
        gpa.free(self.name);
        gpa.free(self.bytes);
    }
};

pub const PatchSet = struct {
    gpa: Allocator,
    version: u32 = 0,
    target: ?[]u8 = null,
    file_patches: std.ArrayList(FilePatchDef) = .empty,
    mem_patches: std.ArrayList(MemPatchDef) = .empty,

    pub fn deinit(self: *PatchSet) void {
        if (self.target) |t| self.gpa.free(t);
        for (self.file_patches.items) |*p| p.deinit(self.gpa);
        self.file_patches.deinit(self.gpa);
        for (self.mem_patches.items) |*p| p.deinit(self.gpa);
        self.mem_patches.deinit(self.gpa);
    }
};

const SectionKind = enum { none, file, mem };

fn validName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or (ch >= 'A' and ch <= 'Z') or (ch >= '0' and ch <= '9') or ch == '_' or ch == '-' or ch == '.';
        if (!ok) return false;
    }
    return true;
}

pub fn parsePatchSet(gpa: Allocator, data: []const u8, diag: *Diag) Error!PatchSet {
    var set: PatchSet = .{ .gpa = gpa };
    errdefer set.deinit();
    var kind: SectionKind = .none;
    var name: []u8 = &.{};
    var pattern_text: ?[]u8 = null;
    var offset: ?u64 = null;
    var replace_text: ?[]u8 = null;
    var nop: ?u64 = null;
    var address: ?u64 = null;
    var bytes_text: ?[]u8 = null;
    var have_pattern = false;
    var have_offset = false;
    var have_replace = false;
    var have_nop = false;
    var have_address = false;
    var have_bytes = false;

    const finish = struct {
        fn run(
            gpa_: Allocator,
            set_: *PatchSet,
            kind_: *SectionKind,
            name_: *[]u8,
            pattern_text_: *?[]u8,
            offset_: *?u64,
            replace_text_: *?[]u8,
            nop_: *?u64,
            address_: *?u64,
            bytes_text_: *?[]u8,
            have_pattern_: *bool,
            have_offset_: *bool,
            have_replace_: *bool,
            have_nop_: *bool,
            have_address_: *bool,
            have_bytes_: *bool,
            diag_: *Diag,
        ) Error!void {
            if (kind_.* == .none) return;
            if (kind_.* == .file) {
                if (have_pattern_.* == have_offset_.*) return diag_.fail(.io, "patch {s}: specify exactly one of pattern or offset", .{name_.*});
                if (have_replace_.* == have_nop_.*) return diag_.fail(.io, "patch {s}: specify exactly one of replace or nop", .{name_.*});
                var def: FilePatchDef = .{ .name = name_.* };
                errdefer def.deinit(gpa_);
                if (pattern_text_.*) |pt| {
                    def.pattern = try parsePattern(gpa_, pt, diag_);
                }
                def.offset = offset_.*;
                if (replace_text_.*) |rt| {
                    def.replace = util.parseHexBytes(gpa_, rt) catch return diag_.fail(.io, "patch {s}: invalid replace hex", .{name_.*});
                }
                def.nop = nop_.*;
                if (def.pattern) |pat| {
                    if (def.replace) |r| {
                        if (r.len != pat.len()) return diag_.fail(.io, "patch {s}: replace length does not match pattern length", .{name_.*});
                    } else if (def.nop) |n| {
                        if (n != pat.len()) return diag_.fail(.io, "patch {s}: nop count does not match pattern length", .{name_.*});
                    }
                }
                set_.file_patches.append(gpa_, def) catch return error.OutOfMemory;
            } else {
                if (!have_address_.* or !have_bytes_.*) return diag_.fail(.io, "memory patch {s}: address and bytes are required", .{name_.*});
                const bt = bytes_text_.* orelse return diag_.fail(.io, "memory patch {s}: bytes is required", .{name_.*});
                const b = util.parseHexBytes(gpa_, bt) catch return diag_.fail(.io, "memory patch {s}: invalid bytes hex", .{name_.*});
                if (b.len == 0) {
                    gpa_.free(b);
                    return diag_.fail(.io, "memory patch {s}: bytes is empty", .{name_.*});
                }
                const addr = address_.* orelse return diag_.fail(.io, "memory patch {s}: address is required", .{name_.*});
                var def: MemPatchDef = .{ .name = name_.*, .address = addr, .bytes = b };
                errdefer def.deinit(gpa_);
                set_.mem_patches.append(gpa_, def) catch return error.OutOfMemory;
            }
            name_.* = &.{};
            if (pattern_text_.*) |p| gpa_.free(p);
            pattern_text_.* = null;
            if (replace_text_.*) |p| gpa_.free(p);
            replace_text_.* = null;
            if (bytes_text_.*) |p| gpa_.free(p);
            bytes_text_.* = null;
            offset_.* = null;
            nop_.* = null;
            address_.* = null;
            have_pattern_.* = false;
            have_offset_.* = false;
            have_replace_.* = false;
            have_nop_.* = false;
            have_address_.* = false;
            have_bytes_.* = false;
            kind_.* = .none;
        }
    }.run;

    var lines = std.mem.splitScalar(u8, data, '\n');
    var line_no: usize = 0;
    while (lines.next()) |raw| {
        line_no += 1;
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        if (line[0] == '[') {
            if (line[line.len - 1] != ']') return diag.fail(.io, "patch set line {d}: malformed section header", .{line_no});
            try finish(gpa, &set, &kind, &name, &pattern_text, &offset, &replace_text, &nop, &address, &bytes_text, &have_pattern, &have_offset, &have_replace, &have_nop, &have_address, &have_bytes, diag);
            const inner = line[1 .. line.len - 1];
            if (std.mem.startsWith(u8, inner, "patch.")) {
                kind = .file;
                const n = inner[6..];
                if (!validName(n)) return diag.fail(.io, "patch set line {d}: invalid patch name", .{line_no});
                name = gpa.dupe(u8, n) catch return error.OutOfMemory;
            } else if (std.mem.startsWith(u8, inner, "mem.")) {
                kind = .mem;
                const n = inner[4..];
                if (!validName(n)) return diag.fail(.io, "patch set line {d}: invalid memory patch name", .{line_no});
                name = gpa.dupe(u8, n) catch return error.OutOfMemory;
            } else {
                return diag.fail(.io, "patch set line {d}: unknown section", .{line_no});
            }
            continue;
        }
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return diag.fail(.io, "patch set line {d}: expected key = value", .{line_no});
        const key = std.mem.trim(u8, line[0..eq], " \t");
        const val = std.mem.trim(u8, line[eq + 1 ..], " \t");
        if (kind == .none) {
            if (std.mem.eql(u8, key, "version")) {
                set.version = std.fmt.parseInt(u32, val, 10) catch return diag.fail(.io, "patch set line {d}: invalid version", .{line_no});
            } else if (std.mem.eql(u8, key, "target")) {
                if (set.target != null) return diag.fail(.io, "patch set line {d}: duplicate target", .{line_no});
                set.target = gpa.dupe(u8, val) catch return error.OutOfMemory;
            } else {
                return diag.fail(.io, "patch set line {d}: unknown top-level key {s}", .{ line_no, key });
            }
            continue;
        }
        if (kind == .file) {
            if (std.mem.eql(u8, key, "pattern")) {
                if (have_pattern) return diag.fail(.io, "patch set line {d}: duplicate pattern", .{line_no});
                pattern_text = gpa.dupe(u8, val) catch return error.OutOfMemory;
                have_pattern = true;
            } else if (std.mem.eql(u8, key, "offset")) {
                if (have_offset) return diag.fail(.io, "patch set line {d}: duplicate offset", .{line_no});
                offset = util.parseU64(val) catch return diag.fail(.io, "patch set line {d}: invalid offset", .{line_no});
                have_offset = true;
            } else if (std.mem.eql(u8, key, "replace")) {
                if (have_replace) return diag.fail(.io, "patch set line {d}: duplicate replace", .{line_no});
                replace_text = gpa.dupe(u8, val) catch return error.OutOfMemory;
                have_replace = true;
            } else if (std.mem.eql(u8, key, "nop")) {
                if (have_nop) return diag.fail(.io, "patch set line {d}: duplicate nop", .{line_no});
                nop = util.parseU64(val) catch return diag.fail(.io, "patch set line {d}: invalid nop", .{line_no});
                have_nop = true;
            } else {
                return diag.fail(.io, "patch set line {d}: unknown file patch key {s}", .{ line_no, key });
            }
        } else {
            if (std.mem.eql(u8, key, "address")) {
                if (have_address) return diag.fail(.io, "patch set line {d}: duplicate address", .{line_no});
                address = util.parseU64(val) catch return diag.fail(.io, "patch set line {d}: invalid address", .{line_no});
                have_address = true;
            } else if (std.mem.eql(u8, key, "bytes")) {
                if (have_bytes) return diag.fail(.io, "patch set line {d}: duplicate bytes", .{line_no});
                bytes_text = gpa.dupe(u8, val) catch return error.OutOfMemory;
                have_bytes = true;
            } else {
                return diag.fail(.io, "patch set line {d}: unknown memory patch key {s}", .{ line_no, key });
            }
        }
    }
    try finish(gpa, &set, &kind, &name, &pattern_text, &offset, &replace_text, &nop, &address, &bytes_text, &have_pattern, &have_offset, &have_replace, &have_nop, &have_address, &have_bytes, diag);
    if (set.version != 1) return diag.fail(.io, "patch set version must be 1", .{});
    if (set.file_patches.items.len == 0 and set.mem_patches.items.len == 0) return diag.fail(.io, "patch set contains no patches", .{});
    return set;
}

pub const ApplyResult = struct {
    gpa: Allocator,
    applied: usize,
    backup_path: []u8,
    dry_run: bool,
    pub fn deinit(self: *ApplyResult) void {
        self.gpa.free(self.backup_path);
    }
};

pub fn applyFilePatchSet(gpa: Allocator, file_path: []const u8, set: *const PatchSet, backup: ?[]const u8, dry_run: bool, diag: *Diag) Error!ApplyResult {
    if (set.file_patches.items.len == 0) return diag.fail(.usage, "patch set contains no file patches", .{});
    const data = try util.readFileAlloc(gpa, file_path, 512 * 1024 * 1024, diag);
    defer gpa.free(data);
    const patched = gpa.dupe(u8, data) catch return error.OutOfMemory;
    defer gpa.free(patched);
    var ranges: std.ArrayList(struct { start: usize, end: usize }) = .empty;
    defer ranges.deinit(gpa);
    for (set.file_patches.items) |def| {
        var off: usize = 0;
        var expected_len: ?usize = null;
        if (def.pattern) |pat| {
            off = findPattern(data, pat, 0) orelse return diag.fail(.not_found, "patch {s}: pattern not found in {s}", .{ def.name, file_path });
            expected_len = pat.len();
        } else {
            const o = def.offset.?;
            if (o > data.len) return diag.fail(.usage, "patch {s}: offset beyond end of file", .{def.name});
            off = @intCast(o);
        }
        var repl: []u8 = undefined;
        if (def.replace) |r| {
            repl = gpa.dupe(u8, r) catch return error.OutOfMemory;
        } else {
            const n: usize = @intCast(def.nop.?);
            repl = gpa.alloc(u8, n) catch return error.OutOfMemory;
            @memset(repl, 0x90);
        }
        defer gpa.free(repl);
        if (expected_len) |n| {
            if (repl.len != n) return diag.fail(.usage, "patch {s}: replacement length does not match pattern length", .{def.name});
        }
        if (off + repl.len > data.len) return diag.fail(.usage, "patch {s}: replacement extends beyond end of file", .{def.name});
        for (ranges.items) |r| {
            if (off < r.end and off + repl.len > r.start) return diag.fail(.usage, "patch {s}: overlaps another patch", .{def.name});
        }
        ranges.append(gpa, .{ .start = off, .end = off + repl.len }) catch return error.OutOfMemory;
        @memcpy(patched[off .. off + repl.len], repl);
    }
    const backup_path = if (backup) |b| gpa.dupe(u8, b) catch return error.OutOfMemory else try defaultBackup(gpa, file_path);
    errdefer gpa.free(backup_path);
    if (!dry_run) {
        if (util.fileExists(backup_path)) return diag.fail(.io, "backup {s} already exists", .{backup_path});
        const mode = util.fileMode(file_path, diag) catch null;
        try util.writeFileAtomic(gpa, backup_path, data, mode, diag);
        try util.writeFileAtomic(gpa, file_path, patched, mode, diag);
    }
    return .{ .gpa = gpa, .applied = set.file_patches.items.len, .backup_path = backup_path, .dry_run = dry_run };
}

pub fn writeMemSafe(proc: *os.Process, addr: u64, bytes: []const u8, verify: bool, diag: *Diag) Error![]u8 {
    const original = proc.gpa.alloc(u8, bytes.len) catch return error.OutOfMemory;
    errdefer proc.gpa.free(original);
    try proc.readMem(addr, original, diag);
    try proc.suspendAll(diag);
    defer proc.resumeAll();
    proc.writeMemForce(addr, bytes, diag) catch |e| {
        proc.writeMemForce(addr, original, diag) catch {};
        return e;
    };
    if (verify) {
        const check = proc.gpa.alloc(u8, bytes.len) catch return error.OutOfMemory;
        defer proc.gpa.free(check);
        proc.readMem(addr, check, diag) catch |e| {
            proc.writeMemForce(addr, original, diag) catch {};
            return e;
        };
        if (!std.mem.eql(u8, check, bytes)) {
            proc.writeMemForce(addr, original, diag) catch {};
            return diag.fail(.verify, "verification failed at 0x{x}", .{addr});
        }
    }
    return original;
}

pub fn patchMem(gpa: Allocator, proc: *os.Process, state_dir: []const u8, addr: u64, bytes: []const u8, verify: bool, diag: *Diag) Error!state.MemPatchRecord {
    if (bytes.len == 0) return diag.fail(.usage, "patch bytes are empty", .{});
    const existing = try state.loadMemPatches(gpa, state_dir, proc.pid, diag);
    defer state.freeMemPatches(gpa, existing);
    for (existing) |rec| {
        if (rec.address == addr and rec.active) return diag.fail(.verify, "address 0x{x} already has an active memory patch; restore it first", .{addr});
    }
    const original = try writeMemSafe(proc, addr, bytes, verify, diag);
    defer gpa.free(original);
    const orig_hex = util.formatHexAlloc(gpa, original) catch return error.OutOfMemory;
    errdefer gpa.free(orig_hex);
    const patched_hex = util.formatHexAlloc(gpa, bytes) catch return error.OutOfMemory;
    errdefer gpa.free(patched_hex);
    var max_id: u32 = 0;
    for (existing) |rec| if (rec.id > max_id) {
        max_id = rec.id;
    };
    var list: std.ArrayList(state.MemPatchRecord) = .empty;
    defer list.deinit(gpa);
    for (existing) |rec| list.append(gpa, rec) catch return error.OutOfMemory;
    const new_rec: state.MemPatchRecord = .{ .id = max_id + 1, .address = addr, .original_hex = orig_hex, .patched_hex = patched_hex, .active = true };
    list.append(gpa, new_rec) catch return error.OutOfMemory;
    state.saveMemPatches(gpa, state_dir, proc.pid, list.items, diag) catch |e| {
        proc.suspendAll(diag) catch {};
        proc.writeMemForce(addr, original, diag) catch {};
        proc.resumeAll();
        return e;
    };
    return new_rec;
}

pub fn restoreMemPatch(gpa: Allocator, proc: *os.Process, state_dir: []const u8, addr: u64, diag: *Diag) Error!void {
    const records = try state.loadMemPatches(gpa, state_dir, proc.pid, diag);
    defer state.freeMemPatches(gpa, records);
    var found: ?state.MemPatchRecord = null;
    for (records) |rec| {
        if (rec.address == addr and rec.active) {
            found = rec;
            break;
        }
    }
    const rec = found orelse return diag.fail(.not_found, "no active memory patch at 0x{x}", .{addr});
    const original = util.parseHexBytes(gpa, rec.original_hex) catch return diag.fail(.io, "state record has invalid original bytes", .{});
    defer gpa.free(original);
    const patched = util.parseHexBytes(gpa, rec.patched_hex) catch return diag.fail(.io, "state record has invalid patched bytes", .{});
    defer gpa.free(patched);
    try proc.suspendAll(diag);
    defer proc.resumeAll();
    proc.writeMemForce(addr, original, diag) catch |e| return e;
    const check = gpa.alloc(u8, original.len) catch return error.OutOfMemory;
    defer gpa.free(check);
    try proc.readMem(addr, check, diag);
    if (!std.mem.eql(u8, check, original)) return diag.fail(.verify, "restore verification failed at 0x{x}", .{addr});
    var list: std.ArrayList(state.MemPatchRecord) = .empty;
    defer list.deinit(gpa);
    for (records) |r| {
        if (r.address != addr) list.append(gpa, r) catch return error.OutOfMemory;
    }
    try state.saveMemPatches(gpa, state_dir, proc.pid, list.items, diag);
}

pub fn applyMemPatchSet(gpa: Allocator, proc: *os.Process, state_dir: []const u8, set: *const PatchSet, action: []const u8, diag: *Diag) Error!usize {
    if (set.mem_patches.items.len == 0) return diag.fail(.usage, "patch set contains no memory patches", .{});
    if (std.mem.eql(u8, action, "verify")) {
        for (set.mem_patches.items) |def| {
            const cur = gpa.alloc(u8, def.bytes.len) catch return error.OutOfMemory;
            defer gpa.free(cur);
            try proc.readMem(def.address, cur, diag);
            if (!std.mem.eql(u8, cur, def.bytes)) return diag.fail(.verify, "memory patch {s} does not match at 0x{x}", .{ def.name, def.address });
        }
        return set.mem_patches.items.len;
    }
    if (std.mem.eql(u8, action, "restore")) {
        for (set.mem_patches.items) |def| {
            try restoreMemPatch(gpa, proc, state_dir, def.address, diag);
        }
        return set.mem_patches.items.len;
    }
    if (!std.mem.eql(u8, action, "apply")) return diag.fail(.usage, "action must be apply, restore, or verify", .{});

    const existing = try state.loadMemPatches(gpa, state_dir, proc.pid, diag);
    defer state.freeMemPatches(gpa, existing);
    for (set.mem_patches.items) |def| {
        for (existing) |rec| {
            if (rec.address == def.address and rec.active) return diag.fail(.verify, "address 0x{x} already has an active memory patch", .{def.address});
        }
    }
    const originals = gpa.alloc([]u8, set.mem_patches.items.len) catch return error.OutOfMemory;
    var orig_count: usize = 0;
    defer {
        for (originals[0..orig_count]) |o| gpa.free(o);
        gpa.free(originals);
    }
    for (set.mem_patches.items, 0..) |def, i| {
        originals[i] = gpa.alloc(u8, def.bytes.len) catch return error.OutOfMemory;
        orig_count = i + 1;
        try proc.readMem(def.address, originals[i], diag);
    }
    try proc.suspendAll(diag);
    defer proc.resumeAll();
    var written: usize = 0;
    for (set.mem_patches.items) |def| {
        proc.writeMemForce(def.address, def.bytes, diag) catch |e| {
            var j: usize = 0;
            while (j < written) : (j += 1) {
                proc.writeMemForce(set.mem_patches.items[j].address, originals[j], diag) catch {};
            }
            return e;
        };
        written += 1;
    }
    for (set.mem_patches.items) |def| {
        const check = gpa.alloc(u8, def.bytes.len) catch return error.OutOfMemory;
        defer gpa.free(check);
        proc.readMem(def.address, check, diag) catch |e| {
            var j: usize = 0;
            while (j < written) : (j += 1) {
                proc.writeMemForce(set.mem_patches.items[j].address, originals[j], diag) catch {};
            }
            return e;
        };
        if (!std.mem.eql(u8, check, def.bytes)) {
            var j: usize = 0;
            while (j < written) : (j += 1) {
                proc.writeMemForce(set.mem_patches.items[j].address, originals[j], diag) catch {};
            }
            return diag.fail(.verify, "verification failed for memory patch {s} at 0x{x}", .{ def.name, def.address });
        }
    }
    var max_id: u32 = 0;
    for (existing) |rec| if (rec.id > max_id) {
        max_id = rec.id;
    };
    var list: std.ArrayList(state.MemPatchRecord) = .empty;
    defer list.deinit(gpa);
    for (existing) |rec| list.append(gpa, rec) catch return error.OutOfMemory;
    for (set.mem_patches.items, 0..) |def, i| {
        const orig_hex = util.formatHexAlloc(gpa, originals[i]) catch return error.OutOfMemory;
        errdefer gpa.free(orig_hex);
        const patched_hex = util.formatHexAlloc(gpa, def.bytes) catch return error.OutOfMemory;
        errdefer gpa.free(patched_hex);
        max_id += 1;
        list.append(gpa, .{ .id = max_id, .address = def.address, .original_hex = orig_hex, .patched_hex = patched_hex, .active = true }) catch return error.OutOfMemory;
    }
    state.saveMemPatches(gpa, state_dir, proc.pid, list.items, diag) catch |e| {
        for (set.mem_patches.items, 0..) |def, i| {
            proc.writeMemForce(def.address, originals[i], diag) catch {};
        }
        return e;
    };
    return set.mem_patches.items.len;
}

test "pattern parse and find" {
    const gpa = std.testing.allocator;
    var d: Diag = .{};
    var pat = try parsePattern(gpa, "48 8B 05 ?? ?? ?? ?? 85 C0", &d);
    defer pat.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 9), pat.len());
    const data = [_]u8{ 0x00, 0x48, 0x8b, 0x05, 1, 2, 3, 4, 0x85, 0xc0, 0x90 };
    try std.testing.expectEqual(@as(?usize, 1), findPattern(&data, pat, 0));
    try std.testing.expectError(error.Usage, parsePattern(gpa, "48 ?", &d));
}

test "patch set parse" {
    const gpa = std.testing.allocator;
    var d: Diag = .{};
    const text =
        "version = 1\n" ++
        "target = ./target\n" ++
        "[patch.skip]\n" ++
        "pattern = 48 8B 05 ?? ?? ?? ?? 85 C0\n" ++
        "replace = 90 90 90 90 90 90 90 90 90\n" ++
        "[mem.flag]\n" ++
        "address = 0x1000\n" ++
        "bytes = 00 00 00 00\n";
    var set = try parsePatchSet(gpa, text, &d);
    defer set.deinit();
    try std.testing.expectEqual(@as(u32, 1), set.version);
    try std.testing.expectEqual(@as(usize, 1), set.file_patches.items.len);
    try std.testing.expectEqual(@as(usize, 1), set.mem_patches.items.len);
    try std.testing.expectEqual(@as(u64, 0x1000), set.mem_patches.items[0].address);
}
