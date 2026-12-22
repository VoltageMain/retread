const std = @import("std");
const c = std.c;
const err = @import("err.zig");
const util = @import("util.zig");
const os = @import("os.zig");

pub const Allocator = std.mem.Allocator;
pub const Error = err.Error;
pub const Diag = err.Diag;

pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;

pub const Section = struct {
    name: []const u8,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
};

pub const ElfFile = struct {
    gpa: Allocator,
    data: []u8,
    e_type: u16,
    sections: std.ArrayList(Section) = .empty,

    pub fn deinit(self: *ElfFile) void {
        self.sections.deinit(self.gpa);
        self.gpa.free(self.data);
    }

    pub fn findSection(self: *const ElfFile, name: []const u8) ?Section {
        for (self.sections.items) |s| {
            if (std.mem.eql(u8, s.name, name)) return s;
        }
        return null;
    }

    fn sectionData(self: *const ElfFile, s: Section) Error![]const u8 {
        if (s.sh_offset > self.data.len or s.sh_size > self.data.len - s.sh_offset) return error.Io;
        return self.data[@intCast(s.sh_offset)..@intCast(s.sh_offset + s.sh_size)];
    }

    fn symbolName(self: *const ElfFile, strtab: Section, name_off: u32) ?[]const u8 {
        const data = self.sectionData(strtab) catch return null;
        if (name_off >= data.len) return null;
        const rest = data[name_off..];
        const end = std.mem.indexOfScalar(u8, rest, 0) orelse rest.len;
        return rest[0..end];
    }

    fn symbolValueIn(self: *const ElfFile, symtab: Section, strtab: Section, symbol: []const u8) ?u64 {
        if (symtab.sh_entsize < 24) return null;
        const data = self.sectionData(symtab) catch return null;
        const count = data.len / @as(usize, @intCast(symtab.sh_entsize));
        var i: usize = 0;
        while (i < count) : (i += 1) {
            const off = i * @as(usize, @intCast(symtab.sh_entsize));
            if (off + 24 > data.len) break;
            const st_name = readU32(data[off..][0..4]);
            const st_value = readU64(data[off + 8 ..][0..8]);
            if (self.symbolName(strtab, st_name)) |n| {
                if (std.mem.eql(u8, n, symbol)) return st_value;
            }
        }
        return null;
    }

    pub fn resolveSymbol(self: *const ElfFile, symbol: []const u8) ?u64 {
        if (self.findSection(".dynsym")) |sym| {
            if (self.findSection(".dynstr")) |str| {
                if (self.symbolValueIn(sym, str, symbol)) |v| return v;
            }
        }
        if (self.findSection(".symtab")) |sym| {
            if (self.findSection(".strtab")) |str| {
                if (self.symbolValueIn(sym, str, symbol)) |v| return v;
            }
        }
        return null;
    }

    pub fn findGotSlot(self: *const ElfFile, symbol: []const u8) ?u64 {
        const rela_names = [_][]const u8{ ".rela.plt", ".rela.dyn" };
        for (rela_names) |rn| {
            const rela = self.findSection(rn) orelse continue;
            if (rela.sh_entsize < 24) continue;
            const data = self.sectionData(rela) catch continue;
            const sym_idx: usize = @intCast(rela.sh_link);
            if (sym_idx >= self.sections.items.len) continue;
            const symtab = self.sections.items[sym_idx];
            const str_idx: usize = @intCast(symtab.sh_link);
            if (str_idx >= self.sections.items.len) continue;
            const strtab = self.sections.items[str_idx];
            const sym_data = self.sectionData(symtab) catch continue;
            const sym_entsize: usize = @intCast(symtab.sh_entsize);
            if (sym_entsize < 24) continue;
            const count = data.len / @as(usize, @intCast(rela.sh_entsize));
            var i: usize = 0;
            while (i < count) : (i += 1) {
                const off = i * @as(usize, @intCast(rela.sh_entsize));
                if (off + 24 > data.len) break;
                const r_offset = readU64(data[off..][0..8]);
                const r_info = readU64(data[off + 8 ..][0..8]);
                const sym_index = r_info >> 32;
                const sym_off = @as(usize, @intCast(sym_index)) * sym_entsize;
                if (sym_off + 24 > sym_data.len) continue;
                const st_name = readU32(sym_data[sym_off..][0..4]);
                if (self.symbolName(strtab, st_name)) |n| {
                    if (std.mem.eql(u8, n, symbol)) return r_offset;
                }
            }
        }
        return null;
    }
};

fn readU16(b: *const [2]u8) u16 {
    return @as(u16, b[0]) | (@as(u16, b[1]) << 8);
}
fn readU32(b: *const [4]u8) u32 {
    return @as(u32, b[0]) | (@as(u32, b[1]) << 8) | (@as(u32, b[2]) << 16) | (@as(u32, b[3]) << 24);
}
fn readU64(b: *const [8]u8) u64 {
    var v: u64 = 0;
    for (0..8) |i| v |= @as(u64, b[i]) << @intCast(i * 8);
    return v;
}

pub fn parseElf(gpa: Allocator, path: []const u8, diag: *Diag) Error!ElfFile {
    const data = try util.readFileAlloc(gpa, path, 512 * 1024 * 1024, diag);
    errdefer gpa.free(data);
    if (data.len < 64) return diag.fail(.io, "ELF {s}: file too short", .{path});
    if (!std.mem.eql(u8, data[0..4], "\x7fELF")) return diag.fail(.io, "ELF {s}: bad magic", .{path});
    if (data[4] != 2) return diag.fail(.unsupported, "ELF {s}: not 64-bit", .{path});
    if (data[5] != 1) return diag.fail(.unsupported, "ELF {s}: not little-endian", .{path});
    const e_type = readU16(data[16..18]);
    const e_machine = readU16(data[18..20]);
    if (e_machine != 62) return diag.fail(.unsupported, "ELF {s}: not x86_64", .{path});
    const e_shoff = readU64(data[40..48]);
    const e_shentsize = readU16(data[58..60]);
    const e_shnum = readU16(data[60..62]);
    const e_shstrndx = readU16(data[62..64]);
    if (e_shnum == 0 or e_shentsize < 64) return diag.fail(.io, "ELF {s}: missing section table", .{path});
    if (e_shoff > data.len or @as(u64, e_shnum) * e_shentsize > data.len - e_shoff) return diag.fail(.io, "ELF {s}: section table out of bounds", .{path});
    if (e_shstrndx >= e_shnum) return diag.fail(.io, "ELF {s}: bad section name table index", .{path});

    var file: ElfFile = .{ .gpa = gpa, .data = data, .e_type = e_type };
    errdefer file.deinit();

    const shstr_off = e_shoff + @as(u64, e_shstrndx) * e_shentsize;
    const shstr_hdr = data[@intCast(shstr_off)..][0..64];
    const shstr_off_file = readU64(shstr_hdr[24..32]);
    const shstr_size = readU64(shstr_hdr[32..40]);
    if (shstr_off_file > data.len or shstr_size > data.len - shstr_off_file) return diag.fail(.io, "ELF {s}: bad section name table", .{path});
    const shstr = data[@intCast(shstr_off_file)..@intCast(shstr_off_file + shstr_size)];

    var i: u16 = 0;
    while (i < e_shnum) : (i += 1) {
        const off = e_shoff + @as(u64, i) * e_shentsize;
        const hdr = data[@intCast(off)..][0..64];
        const sh_name = readU32(hdr[0..4]);
        var name: []const u8 = "";
        if (sh_name < shstr.len) {
            const rest = shstr[sh_name..];
            const end = std.mem.indexOfScalar(u8, rest, 0) orelse rest.len;
            name = rest[0..end];
        }
        const sec: Section = .{
            .name = name,
            .sh_type = readU32(hdr[4..8]),
            .sh_flags = readU64(hdr[8..16]),
            .sh_addr = readU64(hdr[16..24]),
            .sh_offset = readU64(hdr[24..32]),
            .sh_size = readU64(hdr[32..40]),
            .sh_link = readU32(hdr[40..44]),
            .sh_info = readU32(hdr[44..48]),
            .sh_addralign = readU64(hdr[48..56]),
            .sh_entsize = readU64(hdr[56..64]),
        };
        file.sections.append(gpa, sec) catch return error.OutOfMemory;
    }
    return file;
}

pub const Module = struct {
    gpa: Allocator,
    path: []u8,
    base: u64,
    start: u64,
    end: u64,

    pub fn deinit(self: *Module) void {
        self.gpa.free(self.path);
    }
};

fn readLinkAlloc(gpa: Allocator, path: []const u8, diag: *Diag) Error![]u8 {
    const path_z = gpa.dupeSentinel(u8, path, 0) catch return error.OutOfMemory;
    defer gpa.free(path_z);
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const n = c.readlink(path_z.ptr, &buf, buf.len);
    if (n < 0) {
        const e = c.errno(n);
        return switch (e) {
            .NOENT, .SRCH => diag.fail(.not_found, "readlink {s}: not found", .{path}),
            .ACCES, .PERM => diag.fail(.permission, "readlink {s}: permission denied", .{path}),
            else => diag.fail(.io, "readlink {s}: {s}", .{ path, util.errnoName(e) }),
        };
    }
    const len: usize = @intCast(n);
    return gpa.dupe(u8, buf[0..len]) catch return error.OutOfMemory;
}

fn pathMatches(region_path: []const u8, target: []const u8) bool {
    if (target.len == 0) return false;
    if (std.mem.eql(u8, region_path, target)) return true;
    if (std.mem.indexOf(u8, region_path, target) != null) return true;
    return std.mem.eql(u8, util.basename(region_path), util.basename(target));
}

pub fn findModule(gpa: Allocator, pid: i32, name: ?[]const u8, diag: *Diag) Error!Module {
    var target: []u8 = undefined;
    var target_owned = false;
    if (name) |n| {
        target = gpa.dupe(u8, n) catch return error.OutOfMemory;
        target_owned = true;
    } else {
        const exe_path = std.fmt.allocPrint(gpa, "/proc/{d}/exe", .{pid}) catch return error.OutOfMemory;
        defer gpa.free(exe_path);
        target = try readLinkAlloc(gpa, exe_path, diag);
        target_owned = true;
    }
    defer if (target_owned) gpa.free(target);

    var proc = os.openProcess(gpa, pid);
    defer proc.deinit();
    const regs = try proc.regions(diag);
    defer os.freeRegions(gpa, regs);

    var found: ?os.Region = null;
    for (regs) |r| {
        if (r.path.len == 0) continue;
        if (pathMatches(r.path, target)) {
            if (found == null or r.offset < found.?.offset) found = r;
        }
    }
    const r = found orelse return diag.fail(.not_found, "module {s} not found in pid {d}", .{ target, pid });
    const path_copy = gpa.dupe(u8, r.path) catch return error.OutOfMemory;
    errdefer gpa.free(path_copy);
    var elf = try parseElf(gpa, path_copy, diag);
    defer elf.deinit();
    const base: u64 = if (elf.e_type == ET_EXEC) 0 else r.start - r.offset;
    return .{ .gpa = gpa, .path = path_copy, .base = base, .start = r.start, .end = r.end };
}

pub fn resolveSymbol(gpa: Allocator, pid: i32, library: ?[]const u8, symbol: []const u8, diag: *Diag) Error!u64 {
    var mod = try findModule(gpa, pid, library, diag);
    defer mod.deinit();
    var elf = try parseElf(gpa, mod.path, diag);
    defer elf.deinit();
    const value = elf.resolveSymbol(symbol) orelse return diag.fail(.not_found, "symbol {s} not found in {s}", .{ symbol, mod.path });
    return mod.base + value;
}

pub fn resolveGotSlot(gpa: Allocator, pid: i32, library: ?[]const u8, symbol: []const u8, diag: *Diag) Error!struct { addr: u64, module_path: []u8 } {
    var mod = try findModule(gpa, pid, library, diag);
    defer mod.deinit();
    var elf = try parseElf(gpa, mod.path, diag);
    defer elf.deinit();
    const offset = elf.findGotSlot(symbol) orelse return diag.fail(.not_found, "GOT relocation for {s} not found in {s}", .{ symbol, mod.path });
    const path_copy = gpa.dupe(u8, mod.path) catch return error.OutOfMemory;
    return .{ .addr = mod.base + offset, .module_path = path_copy };
}

test "parse test target ELF if present" {
    const path = "/tmp/retread_target";
    if (!util.fileExists(path)) return;
    const gpa = std.testing.allocator;
    var d: Diag = .{};
    var elf = try parseElf(gpa, path, &d);
    defer elf.deinit();
    try std.testing.expect(elf.resolveSymbol("hook_target") != null);
    try std.testing.expect(elf.findGotSlot("puts") != null);
}
