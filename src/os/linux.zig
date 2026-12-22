const std = @import("std");
const c = std.c;
const linux = std.os.linux;
const err = @import("../err.zig");
const util = @import("../util.zig");

pub const Allocator = std.mem.Allocator;
pub const Error = err.Error;
pub const Diag = err.Diag;

pub const PTRACE_PEEKTEXT: u32 = 1;
pub const PTRACE_PEEKDATA: u32 = 2;
pub const PTRACE_POKETEXT: u32 = 4;
pub const PTRACE_POKEDATA: u32 = 5;
pub const PTRACE_CONT: u32 = 7;
pub const PTRACE_GETREGS: u32 = 12;
pub const PTRACE_SETREGS: u32 = 13;
pub const PTRACE_ATTACH: u32 = 16;
pub const PTRACE_DETACH: u32 = 17;
pub const PTRACE_SYSCALL: u32 = 24;
pub const PTRACE_SETOPTIONS: u32 = 0x4200;
pub const PTRACE_O_TRACESYSGOOD: u64 = 1;

pub const WNOHANG: i32 = 1;
pub const __WALL: i32 = 0x40000000;
pub const SIGTRAP: u8 = 5;
pub const SIGSTOP: u8 = 19;
pub const SIGCONT: u8 = 18;

pub const SYS_mmap: u64 = 9;
pub const SYS_mprotect: u64 = 10;
pub const SYS_munmap: u64 = 11;

pub const PROT_READ: u64 = 1;
pub const PROT_WRITE: u64 = 2;
pub const PROT_EXEC: u64 = 4;
pub const MAP_PRIVATE: u64 = 2;
pub const MAP_ANONYMOUS: u64 = 0x20;

pub const UserRegs = extern struct {
    r15: u64,
    r14: u64,
    r13: u64,
    r12: u64,
    rbp: u64,
    rbx: u64,
    r11: u64,
    r10: u64,
    r9: u64,
    r8: u64,
    rax: u64,
    rcx: u64,
    rdx: u64,
    rsi: u64,
    rdi: u64,
    orig_rax: u64,
    rip: u64,
    cs: u64,
    eflags: u64,
    rsp: u64,
    ss: u64,
    fs_base: u64,
    gs_base: u64,
    ds: u64,
    es: u64,
    fs: u64,
    gs: u64,
};

pub const ProcessInfo = struct {
    pid: i32,
    ppid: i32,
    uid: u32,
    gid: u32,
    comm: []u8,
    cmdline: []u8,

    pub fn deinit(self: *ProcessInfo, gpa: Allocator) void {
        gpa.free(self.comm);
        gpa.free(self.cmdline);
    }
};

pub const Region = struct {
    start: u64,
    end: u64,
    read: bool,
    write: bool,
    exec: bool,
    private: bool,
    offset: u64,
    dev: []u8,
    inode: u64,
    path: []u8,

    pub fn size(self: Region) u64 {
        return self.end - self.start;
    }

    pub fn contains(self: Region, addr: u64) bool {
        return addr >= self.start and addr < self.end;
    }

    pub fn deinit(self: *Region, gpa: Allocator) void {
        gpa.free(self.dev);
        gpa.free(self.path);
    }
};

pub fn freeRegions(gpa: Allocator, regions: []Region) void {
    for (regions) |*r| r.deinit(gpa);
    gpa.free(regions);
}

pub fn freeProcessInfos(gpa: Allocator, infos: []ProcessInfo) void {
    for (infos) |*p| p.deinit(gpa);
    gpa.free(infos);
}

fn ptrOrNull(v: usize) ?*anyopaque {
    return if (v == 0) null else @ptrFromInt(v);
}

pub fn ptraceScope() ?u8 {
    const data = util.readFileAlloc(std.heap.page_allocator, "/proc/sys/kernel/yama/ptrace_scope", 64, undefinedDiag()) catch return null;
    defer std.heap.page_allocator.free(data);
    const t = std.mem.trim(u8, data, " \t\r\n");
    return std.fmt.parseInt(u8, t, 10) catch null;
}

var dummy_diag: Diag = .{};
fn undefinedDiag() *Diag {
    dummy_diag.clear();
    return &dummy_diag;
}

fn ptraceErr(e: c.E, pid: i32, what: []const u8, diag: *Diag) Error {
    return switch (e) {
        .PERM, .ACCES => blk: {
            if (ptraceScope()) |scope| {
                break :blk diag.fail(.permission, "{s} pid {d}: permission denied (yama ptrace_scope={d})", .{ what, pid, scope });
            }
            break :blk diag.fail(.permission, "{s} pid {d}: permission denied", .{ what, pid });
        },
        .SRCH => diag.fail(.not_found, "{s} pid {d}: process or thread not found", .{ what, pid }),
        .BUSY => diag.fail(.timeout, "{s} pid {d}: target busy", .{ what, pid }),
        .INVAL => diag.fail(.unsupported, "{s} pid {d}: invalid ptrace request", .{ what, pid }),
        .IO => diag.fail(.io, "{s} pid {d}: ptrace I/O error", .{ what, pid }),
        else => diag.fail(.runtime, "{s} pid {d}: {s}", .{ what, pid, util.errnoName(e) }),
    };
}

fn ptraceCall(req: u32, pid: i32, addr: usize, data: usize, diag: *Diag, what: []const u8) Error!void {
    const rc = c.ptrace(@intCast(req), pid, ptrOrNull(addr), ptrOrNull(data));
    if (rc < 0) {
        const e = c.errno(rc);
        return ptraceErr(e, pid, what, diag);
    }
}

fn ptracePeek(pid: i32, addr: u64, diag: *Diag) Error!u64 {
    const rc = c.ptrace(@intCast(PTRACE_PEEKDATA), pid, @ptrFromInt(@as(usize, @intCast(addr))), null);
    if (rc == -1) {
        const e = c.errno(rc);
        if (e != .SUCCESS) return ptraceErr(e, pid, "ptrace peek", diag);
    }
    return @bitCast(rc);
}

fn ptracePoke(pid: i32, addr: u64, word: u64, diag: *Diag) Error!void {
    const rc = c.ptrace(@intCast(PTRACE_POKEDATA), pid, @ptrFromInt(@as(usize, @intCast(addr))), @ptrFromInt(@as(usize, @intCast(word))));
    if (rc < 0) {
        const e = c.errno(rc);
        return ptraceErr(e, pid, "ptrace poke", diag);
    }
}

fn waitPid(pid: i32, flags: i32, diag: *Diag, what: []const u8) Error!i32 {
    var status: i32 = 0;
    while (true) {
        const rc = c.waitpid(pid, &status, flags);
        if (rc < 0) {
            const e = c.errno(rc);
            if (e == .INTR) continue;
            return switch (e) {
                .CHILD => diag.fail(.not_found, "{s}: pid {d} is not a traced child", .{ what, pid }),
                else => ptraceErr(e, pid, what, diag),
            };
        }
        return status;
    }
}

pub fn wIfExited(status: i32) bool {
    return (status & 0x7f) == 0;
}
pub fn wExitStatus(status: i32) u8 {
    return @intCast((status >> 8) & 0xff);
}
pub fn wIfSignaled(status: i32) bool {
    const low = status & 0x7f;
    return low != 0 and low != 0x7f;
}
pub fn wTermSig(status: i32) u8 {
    return @intCast(status & 0x7f);
}
pub fn wIfStopped(status: i32) bool {
    return (status & 0xff) == 0x7f;
}
pub fn wStopSig(status: i32) u8 {
    return @intCast((status >> 8) & 0xff);
}
pub fn isSyscallStop(status: i32) bool {
    return wIfStopped(status) and wStopSig(status) == 0x85;
}

fn attachThread(tid: i32, diag: *Diag) Error!void {
    try ptraceCall(PTRACE_ATTACH, tid, 0, 0, diag, "ptrace attach");
    const status = waitPid(tid, __WALL, diag, "wait attach") catch |e| {
        _ = c.ptrace(@intCast(PTRACE_DETACH), tid, null, null);
        return e;
    };
    if (!wIfStopped(status)) {
        _ = c.ptrace(@intCast(PTRACE_DETACH), tid, null, null);
        return diag.fail(.runtime, "thread {d} did not stop after attach (status 0x{x})", .{ tid, @as(u32, @bitCast(status)) });
    }
    ptraceCall(PTRACE_SETOPTIONS, tid, 0, PTRACE_O_TRACESYSGOOD, diag, "ptrace setoptions") catch |e| {
        _ = c.ptrace(@intCast(PTRACE_DETACH), tid, null, null);
        return e;
    };
}

fn detachThread(tid: i32) void {
    _ = c.ptrace(@intCast(PTRACE_DETACH), tid, null, null);
}

pub fn isAlive(pid: i32) bool {
    return c.kill(pid, 0) == 0 or c.errno(-1) == .PERM;
}

pub fn threadIds(gpa: Allocator, pid: i32, diag: *Diag) Error![]i32 {
    const path = std.fmt.allocPrint(gpa, "/proc/{d}/task", .{pid}) catch return error.OutOfMemory;
    defer gpa.free(path);
    const path_z = gpa.dupeSentinel(u8, path, 0) catch return error.OutOfMemory;
    defer gpa.free(path_z);
    const dir = c.opendir(path_z.ptr) orelse {
        const e = c.errno(-1);
        return switch (e) {
            .NOENT, .SRCH => diag.fail(.not_found, "process {d} not found", .{pid}),
            .ACCES, .PERM => diag.fail(.permission, "cannot read {s}: permission denied", .{path}),
            else => diag.fail(.io, "cannot open {s}: {s}", .{ path, util.errnoName(e) }),
        };
    };
    defer _ = c.closedir(dir);
    var list: std.ArrayList(i32) = .empty;
    errdefer list.deinit(gpa);
    while (c.readdir(dir)) |ent| {
        const name = std.mem.sliceTo(ent.name[0..], 0);
        if (name.len == 0) continue;
        const tid = std.fmt.parseInt(i32, name, 10) catch continue;
        list.append(gpa, tid) catch return error.OutOfMemory;
    }
    std.sort.insertion(i32, list.items, {}, struct {
        fn less(_: void, a: i32, b: i32) bool {
            return a < b;
        }
    }.less);
    return list.toOwnedSlice(gpa) catch return error.OutOfMemory;
}

pub const Process = struct {
    gpa: Allocator,
    pid: i32,
    attached_main: bool = false,
    attached_threads: std.ArrayList(i32) = .empty,

    pub fn init(gpa: Allocator, pid: i32) Process {
        return .{ .gpa = gpa, .pid = pid };
    }

    pub fn deinit(self: *Process) void {
        self.resumeAll();
        self.detachMain();
        self.attached_threads.deinit(self.gpa);
    }

    pub fn attachMain(self: *Process, diag: *Diag) Error!void {
        if (self.attached_main) return;
        try attachThread(self.pid, diag);
        self.attached_main = true;
    }

    pub fn detachMain(self: *Process) void {
        if (!self.attached_main) return;
        detachThread(self.pid);
        self.attached_main = false;
    }

    pub fn suspendAll(self: *Process, diag: *Diag) Error!void {
        if (self.attached_threads.items.len > 0) return;
        const tids = try threadIds(self.gpa, self.pid, diag);
        defer self.gpa.free(tids);
        for (tids) |tid| {
            attachThread(tid, diag) catch |e| {
                if (e == error.NotFound and tid != self.pid) continue;
                self.resumeAll();
                return e;
            };
            self.attached_threads.append(self.gpa, tid) catch {
                detachThread(tid);
                self.resumeAll();
                return error.OutOfMemory;
            };
        }
        if (self.attached_threads.items.len == 0) {
            return diag.fail(.not_found, "process {d} has no attachable threads", .{self.pid});
        }
    }

    pub fn resumeAll(self: *Process) void {
        var i = self.attached_threads.items.len;
        while (i > 0) {
            i -= 1;
            detachThread(self.attached_threads.items[i]);
        }
        self.attached_threads.clearRetainingCapacity();
    }

    pub fn isSuspended(self: *const Process) bool {
        return self.attached_threads.items.len > 0;
    }

    pub fn regions(self: *Process, diag: *Diag) Error![]Region {
        const path = std.fmt.allocPrint(self.gpa, "/proc/{d}/maps", .{self.pid}) catch return error.OutOfMemory;
        defer self.gpa.free(path);
        const data = try util.readFileAlloc(self.gpa, path, 64 * 1024 * 1024, diag);
        defer self.gpa.free(data);
        return parseMaps(self.gpa, data, diag);
    }

    pub fn readMem(self: *Process, addr: u64, buf: []u8, diag: *Diag) Error!void {
        if (buf.len == 0) return;
        var off: usize = 0;
        while (off < buf.len) {
            const local = [_]std.posix.iovec{.{ .base = buf.ptr + off, .len = buf.len - off }};
            const remote = [_]std.posix.iovec_const{.{ .base = @ptrFromInt(@as(usize, @intCast(addr + off))), .len = buf.len - off }};
            const rc = linux.process_vm_readv(self.pid, &local, &remote, 0);
            const e = linux.errno(rc);
            if (e == .SUCCESS) {
                const n: usize = rc;
                if (n == 0) break;
                off += n;
                continue;
            }
            return self.readMemProc(addr + off, buf[off..], diag);
        }
        if (off != buf.len) {
            return diag.fail(.io, "short read at 0x{x}: got {d} of {d} bytes", .{ addr, off, buf.len });
        }
    }

    fn readMemProc(self: *Process, addr: u64, buf: []u8, diag: *Diag) Error!void {
        const path = std.fmt.allocPrint(self.gpa, "/proc/{d}/mem", .{self.pid}) catch return error.OutOfMemory;
        defer self.gpa.free(path);
        const path_z = self.gpa.dupeSentinel(u8, path, 0) catch return error.OutOfMemory;
        defer self.gpa.free(path_z);
        const fd = c.open(path_z.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, @as(c_uint, 0));
        if (fd < 0) {
            const e = c.errno(fd);
            return switch (e) {
                .ACCES, .PERM => diag.fail(.permission, "read {s}: permission denied", .{path}),
                .NOENT, .SRCH => diag.fail(.not_found, "process {d} not found", .{self.pid}),
                else => diag.fail(.io, "open {s}: {s}", .{ path, util.errnoName(e) }),
            };
        }
        defer _ = c.close(fd);
        var off: usize = 0;
        while (off < buf.len) {
            const n = c.pread(fd, buf.ptr + off, buf.len - off, @intCast(addr + off));
            if (n < 0) {
                const e = c.errno(n);
                if (e == .INTR) continue;
                return switch (e) {
                    .ACCES, .PERM => diag.fail(.permission, "read memory at 0x{x}: permission denied", .{addr + off}),
                    .FAULT => diag.fail(.io, "read memory at 0x{x}: unmapped or unreadable", .{addr + off}),
                    else => diag.fail(.io, "read memory at 0x{x}: {s}", .{ addr + off, util.errnoName(e) }),
                };
            }
            if (n == 0) return diag.fail(.io, "short read at 0x{x}: got {d} of {d} bytes", .{ addr, off, buf.len });
            off += @intCast(n);
        }
    }

    pub fn writeMem(self: *Process, addr: u64, bytes: []const u8, diag: *Diag) Error!void {
        if (bytes.len == 0) return;
        var off: usize = 0;
        while (off < bytes.len) {
            const local = [_]std.posix.iovec_const{.{ .base = bytes.ptr + off, .len = bytes.len - off }};
            const remote = [_]std.posix.iovec_const{.{ .base = @ptrFromInt(@as(usize, @intCast(addr + off))), .len = bytes.len - off }};
            const rc = linux.process_vm_writev(self.pid, &local, &remote, 0);
            const e = linux.errno(rc);
            if (e == .SUCCESS) {
                const n: usize = rc;
                if (n == 0) break;
                off += n;
                continue;
            }
            break;
        }
        if (off == bytes.len) return;
        self.writeMemProc(addr + off, bytes[off..], diag) catch |proc_err| {
            if (self.attached_main or self.attached_threads.items.len > 0) {
                self.writeMemForce(addr + off, bytes[off..], diag) catch |force_err| {
                    return force_err;
                };
                return;
            }
            return proc_err;
        };
    }

    fn writeMemProc(self: *Process, addr: u64, bytes: []const u8, diag: *Diag) Error!void {
        const path = std.fmt.allocPrint(self.gpa, "/proc/{d}/mem", .{self.pid}) catch return error.OutOfMemory;
        defer self.gpa.free(path);
        const path_z = self.gpa.dupeSentinel(u8, path, 0) catch return error.OutOfMemory;
        defer self.gpa.free(path_z);
        const fd = c.open(path_z.ptr, .{ .ACCMODE = .RDWR, .CLOEXEC = true }, @as(c_uint, 0));
        if (fd < 0) {
            const e = c.errno(fd);
            return switch (e) {
                .ACCES, .PERM => diag.fail(.permission, "write {s}: permission denied", .{path}),
                .NOENT, .SRCH => diag.fail(.not_found, "process {d} not found", .{self.pid}),
                else => diag.fail(.io, "open {s}: {s}", .{ path, util.errnoName(e) }),
            };
        }
        defer _ = c.close(fd);
        var off: usize = 0;
        while (off < bytes.len) {
            const n = c.pwrite(fd, bytes.ptr + off, bytes.len - off, @intCast(addr + off));
            if (n < 0) {
                const e = c.errno(n);
                if (e == .INTR) continue;
                return switch (e) {
                    .ACCES, .PERM => diag.fail(.permission, "write memory at 0x{x}: permission denied", .{addr + off}),
                    .FAULT => diag.fail(.io, "write memory at 0x{x}: unmapped or read-only", .{addr + off}),
                    else => diag.fail(.io, "write memory at 0x{x}: {s}", .{ addr + off, util.errnoName(e) }),
                };
            }
            if (n == 0) return diag.fail(.io, "short write at 0x{x}: wrote {d} of {d} bytes", .{ addr, off, bytes.len });
            off += @intCast(n);
        }
    }

    pub fn writeMemForce(self: *Process, addr: u64, bytes: []const u8, diag: *Diag) Error!void {
        if (bytes.len == 0) return;
        if (!(self.attached_main or self.attached_threads.items.len > 0)) {
            return self.writeMem(addr, bytes, diag);
        }
        var pos: u64 = addr;
        const end = addr + bytes.len;
        while (pos < end) {
            const aligned = pos & ~@as(u64, 7);
            const word = try ptracePeek(self.pid, aligned, diag);
            var raw: [8]u8 = @bitCast(word);
            const off: usize = @intCast(pos - aligned);
            const n: usize = @intCast(@min(@as(u64, 8 - off), end - pos));
            const src_off: usize = @intCast(pos - addr);
            @memcpy(raw[off .. off + n], bytes[src_off .. src_off + n]);
            try ptracePoke(self.pid, aligned, @bitCast(raw), diag);
            pos += n;
        }
    }

    pub fn cont(self: *Process, diag: *Diag) Error!void {
        try ptraceCall(PTRACE_CONT, self.pid, 0, 0, diag, "ptrace cont");
    }

    pub fn getRegs(self: *Process, diag: *Diag) Error!UserRegs {
        var regs: UserRegs = undefined;
        const rc = c.ptrace(@intCast(PTRACE_GETREGS), self.pid, null, &regs);
        if (rc < 0) return ptraceErr(c.errno(rc), self.pid, "ptrace getregs", diag);
        return regs;
    }

    pub fn setRegs(self: *Process, regs: UserRegs, diag: *Diag) Error!void {
        var copy = regs;
        const rc = c.ptrace(@intCast(PTRACE_SETREGS), self.pid, null, &copy);
        if (rc < 0) return ptraceErr(c.errno(rc), self.pid, "ptrace setregs", diag);
    }

    pub fn readCString(self: *Process, addr: u64, max_len: usize, diag: *Diag) Error![]u8 {
        var list: std.ArrayList(u8) = .empty;
        errdefer list.deinit(self.gpa);
        var buf: [256]u8 = undefined;
        var off: usize = 0;
        while (off < max_len) {
            const want = @min(buf.len, max_len - off);
            self.readMem(addr + off, buf[0..want], diag) catch |e| return e;
            if (std.mem.indexOfScalar(u8, buf[0..want], 0)) |idx| {
                list.appendSlice(self.gpa, buf[0..idx]) catch return error.OutOfMemory;
                return list.toOwnedSlice(self.gpa) catch return error.OutOfMemory;
            }
            list.appendSlice(self.gpa, buf[0..want]) catch return error.OutOfMemory;
            off += want;
        }
        return diag.fail(.io, "string at 0x{x} exceeds {d} bytes", .{ addr, max_len });
    }

    pub fn findSyscallGadget(self: *Process, diag: *Diag) Error!u64 {
        const regs = try self.regions(diag);
        defer freeRegions(self.gpa, regs);
        var bare: ?u64 = null;
        var total: usize = 0;
        const max_total: usize = 64 * 1024 * 1024;
        const chunk: usize = 64 * 1024;
        const buf = self.gpa.alloc(u8, chunk + 2) catch return error.OutOfMemory;
        defer self.gpa.free(buf);
        for (regs) |r| {
            if (!r.read or !r.exec) continue;
            var pos = r.start;
            const region_limit = @min(r.end, r.start + 16 * 1024 * 1024);
            while (pos < region_limit and total < max_total) {
                const n: usize = @intCast(@min(@as(u64, chunk), region_limit - pos));
                self.readMem(pos, buf[0..n], diag) catch {
                    pos += n;
                    continue;
                };
                total += n;
                var i: usize = 0;
                while (i + 1 < n) : (i += 1) {
                    if (buf[i] == 0x0f and buf[i + 1] == 0x05) {
                        if (i + 2 < n and buf[i + 2] == 0xc3) return pos + i;
                        if (bare == null) bare = pos + i;
                    }
                }
                pos += n;
            }
        }
        if (bare) |addr| return addr;
        return diag.fail(.unsupported, "no syscall instruction found in executable regions of pid {d}", .{self.pid});
    }

    pub fn remoteSyscall(self: *Process, nr: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, diag: *Diag) Error!i64 {
        if (!self.isSuspended()) {
            return diag.fail(.runtime, "remote syscall requires all threads to be suspended", .{});
        }
        const gadget = try self.findSyscallGadget(diag);
        const saved = try self.getRegs(diag);
        var regs = saved;
        regs.rip = gadget;
        regs.rax = nr;
        regs.rdi = a1;
        regs.rsi = a2;
        regs.rdx = a3;
        regs.r10 = a4;
        regs.r8 = a5;
        regs.r9 = a6;
        regs.orig_rax = std.math.maxInt(u64);
        try self.setRegs(regs, diag);
        errdefer {
            self.setRegs(saved, diag) catch {};
        }
        try ptraceCall(PTRACE_SYSCALL, self.pid, 0, 0, diag, "ptrace syscall");
        var status = try waitPid(self.pid, __WALL, diag, "wait syscall entry");
        if (!isSyscallStop(status)) {
            return diag.fail(.runtime, "remote syscall entry stop failed (status 0x{x})", .{@as(u32, @bitCast(status))});
        }
        try ptraceCall(PTRACE_SYSCALL, self.pid, 0, 0, diag, "ptrace syscall");
        status = try waitPid(self.pid, __WALL, diag, "wait syscall exit");
        if (!isSyscallStop(status)) {
            return diag.fail(.runtime, "remote syscall exit stop failed (status 0x{x})", .{@as(u32, @bitCast(status))});
        }
        const out = try self.getRegs(diag);
        try self.setRegs(saved, diag);
        return @bitCast(out.rax);
    }

    pub fn remoteMmap(self: *Process, len: u64, prot: u64, diag: *Diag) Error!u64 {
        const rc = try self.remoteSyscall(SYS_mmap, 0, len, prot, MAP_PRIVATE | MAP_ANONYMOUS, std.math.maxInt(u64), 0, diag);
        if (rc < 0 and rc >= -4095) {
            return diag.fail(.runtime, "remote mmap({d}) failed: errno {d}", .{ len, -rc });
        }
        return @intCast(rc);
    }

    pub fn remoteMunmap(self: *Process, addr: u64, len: u64, diag: *Diag) Error!void {
        const rc = try self.remoteSyscall(SYS_munmap, addr, len, 0, 0, 0, 0, diag);
        if (rc != 0) {
            return diag.fail(.runtime, "remote munmap(0x{x}, {d}) failed: errno {d}", .{ addr, len, -rc });
        }
    }

    pub fn remoteMprotect(self: *Process, addr: u64, len: u64, prot: u64, diag: *Diag) Error!void {
        const rc = try self.remoteSyscall(SYS_mprotect, addr, len, prot, 0, 0, 0, diag);
        if (rc != 0) {
            return diag.fail(.runtime, "remote mprotect(0x{x}, {d}) failed: errno {d}", .{ addr, len, -rc });
        }
    }
};

pub fn openProcess(gpa: Allocator, pid: i32) Process {
    return Process.init(gpa, pid);
}

pub fn parseMaps(gpa: Allocator, data: []const u8, diag: *Diag) Error![]Region {
    var list: std.ArrayList(Region) = .empty;
    errdefer {
        for (list.items) |*r| r.deinit(gpa);
        list.deinit(gpa);
    }
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (line.len == 0) continue;
        const region = try parseMapsLine(gpa, line, diag);
        list.append(gpa, region) catch return error.OutOfMemory;
    }
    return list.toOwnedSlice(gpa) catch return error.OutOfMemory;
}

fn parseMapsLine(gpa: Allocator, line: []const u8, diag: *Diag) Error!Region {
    var i: usize = 0;
    const dash = std.mem.indexOfScalarPos(u8, line, i, '-') orelse return diag.fail(.io, "malformed maps line: missing range", .{});
    const start = std.fmt.parseInt(u64, line[0..dash], 16) catch return diag.fail(.io, "malformed maps line: bad start", .{});
    i = dash + 1;
    const sp1 = std.mem.indexOfScalarPos(u8, line, i, ' ') orelse return diag.fail(.io, "malformed maps line: missing end", .{});
    const end = std.fmt.parseInt(u64, line[i..sp1], 16) catch return diag.fail(.io, "malformed maps line: bad end", .{});
    if (end < start) return diag.fail(.io, "malformed maps line: end before start", .{});
    i = sp1;
    while (i < line.len and line[i] == ' ') i += 1;
    if (i + 4 > line.len) return diag.fail(.io, "malformed maps line: missing permissions", .{});
    const perms = line[i .. i + 4];
    i += 4;
    while (i < line.len and line[i] == ' ') i += 1;
    const sp2 = std.mem.indexOfScalarPos(u8, line, i, ' ') orelse return diag.fail(.io, "malformed maps line: missing offset", .{});
    const offset = std.fmt.parseInt(u64, line[i..sp2], 16) catch return diag.fail(.io, "malformed maps line: bad offset", .{});
    i = sp2;
    while (i < line.len and line[i] == ' ') i += 1;
    const sp3 = std.mem.indexOfScalarPos(u8, line, i, ' ') orelse return diag.fail(.io, "malformed maps line: missing device", .{});
    const dev = gpa.dupe(u8, line[i..sp3]) catch return error.OutOfMemory;
    errdefer gpa.free(dev);
    i = sp3;
    while (i < line.len and line[i] == ' ') i += 1;
    const sp4 = std.mem.indexOfScalarPos(u8, line, i, ' ') orelse line.len;
    const inode = std.fmt.parseInt(u64, line[i..sp4], 10) catch return diag.fail(.io, "malformed maps line: bad inode", .{});
    i = sp4;
    while (i < line.len and line[i] == ' ') i += 1;
    const path = gpa.dupe(u8, line[i..]) catch return error.OutOfMemory;
    errdefer gpa.free(path);
    return .{
        .start = start,
        .end = end,
        .read = perms[0] == 'r',
        .write = perms[1] == 'w',
        .exec = perms[2] == 'x',
        .private = perms[3] == 'p',
        .offset = offset,
        .dev = dev,
        .inode = inode,
        .path = path,
    };
}

pub fn readProcessInfo(gpa: Allocator, pid: i32, diag: *Diag) Error!ProcessInfo {
    const comm_path = std.fmt.allocPrint(gpa, "/proc/{d}/comm", .{pid}) catch return error.OutOfMemory;
    defer gpa.free(comm_path);
    const comm_raw = util.readFileAlloc(gpa, comm_path, 4096, diag) catch |e| return e;
    defer gpa.free(comm_raw);
    const comm = gpa.dupe(u8, std.mem.trim(u8, comm_raw, " \t\r\n")) catch return error.OutOfMemory;
    errdefer gpa.free(comm);

    const status_path = std.fmt.allocPrint(gpa, "/proc/{d}/status", .{pid}) catch return error.OutOfMemory;
    defer gpa.free(status_path);
    const status_data = util.readFileAlloc(gpa, status_path, 1024 * 1024, diag) catch |e| return e;
    defer gpa.free(status_data);
    var ppid: i32 = 0;
    var uid: u32 = 0;
    var gid: u32 = 0;
    var lines = std.mem.splitScalar(u8, status_data, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "PPid:")) {
            ppid = std.fmt.parseInt(i32, std.mem.trim(u8, line[5..], " \t"), 10) catch 0;
        } else if (std.mem.startsWith(u8, line, "Uid:")) {
            var it = std.mem.tokenizeAny(u8, line[4..], " \t");
            if (it.next()) |v| uid = std.fmt.parseInt(u32, v, 10) catch 0;
        } else if (std.mem.startsWith(u8, line, "Gid:")) {
            var it = std.mem.tokenizeAny(u8, line[4..], " \t");
            if (it.next()) |v| gid = std.fmt.parseInt(u32, v, 10) catch 0;
        }
    }

    const cmd_path = std.fmt.allocPrint(gpa, "/proc/{d}/cmdline", .{pid}) catch return error.OutOfMemory;
    defer gpa.free(cmd_path);
    var cmdline: []u8 = undefined;
    if (util.readFileAlloc(gpa, cmd_path, 1024 * 1024, diag)) |raw| {
        defer gpa.free(raw);
        for (raw) |*ch| {
            if (ch.* < 0x20 or ch.* == 0x7f) ch.* = ' ';
        }
        const trimmed = std.mem.trim(u8, raw, " \t\r\n");
        if (trimmed.len == 0) {
            cmdline = gpa.dupe(u8, comm) catch return error.OutOfMemory;
        } else {
            cmdline = gpa.dupe(u8, trimmed) catch return error.OutOfMemory;
        }
    } else |_| {
        cmdline = gpa.dupe(u8, comm) catch return error.OutOfMemory;
    }
    errdefer gpa.free(cmdline);

    return .{ .pid = pid, .ppid = ppid, .uid = uid, .gid = gid, .comm = comm, .cmdline = cmdline };
}

pub fn listProcesses(gpa: Allocator, diag: *Diag) Error![]ProcessInfo {
    const dir = c.opendir("/proc") orelse {
        const e = c.errno(-1);
        return diag.fail(.io, "cannot open /proc: {s}", .{util.errnoName(e)});
    };
    defer _ = c.closedir(dir);
    var list: std.ArrayList(ProcessInfo) = .empty;
    errdefer {
        for (list.items) |*p| p.deinit(gpa);
        list.deinit(gpa);
    }
    while (c.readdir(dir)) |ent| {
        const name = std.mem.sliceTo(ent.name[0..], 0);
        if (name.len == 0) continue;
        var all_digits = true;
        for (name) |ch| {
            if (ch < '0' or ch > '9') {
                all_digits = false;
                break;
            }
        }
        if (!all_digits) continue;
        const pid = std.fmt.parseInt(i32, name, 10) catch continue;
        var local_diag: Diag = .{};
        const info = readProcessInfo(gpa, pid, &local_diag) catch continue;
        list.append(gpa, info) catch return error.OutOfMemory;
    }
    std.sort.insertion(ProcessInfo, list.items, {}, struct {
        fn less(_: void, a: ProcessInfo, b: ProcessInfo) bool {
            return a.pid < b.pid;
        }
    }.less);
    return list.toOwnedSlice(gpa) catch return error.OutOfMemory;
}

pub fn isTty(fd: i32) bool {
    return c.isatty(fd) != 0;
}

pub const Terminal = struct {
    fd_in: i32 = 0,
    fd_out: i32 = 1,
    orig: c.termios = undefined,
    active: bool = false,

    pub fn enter(diag: *Diag) Error!Terminal {
        if (!isTty(0) or !isTty(1)) {
            return diag.fail(.usage, "tui requires a terminal on stdin and stdout", .{});
        }
        var orig: c.termios = undefined;
        if (c.tcgetattr(0, &orig) < 0) {
            return diag.fail(.io, "tcgetattr failed: {s}", .{util.errnoName(c.errno(-1))});
        }
        var raw = orig;
        raw.iflag.ICRNL = false;
        raw.iflag.IXON = false;
        raw.oflag.OPOST = false;
        raw.lflag.ECHO = false;
        raw.lflag.ICANON = false;
        raw.lflag.ISIG = false;
        raw.lflag.IEXTEN = false;
        raw.cc[6] = 1;
        raw.cc[5] = 0;
        if (c.tcsetattr(0, .NOW, &raw) < 0) {
            return diag.fail(.io, "tcsetattr failed: {s}", .{util.errnoName(c.errno(-1))});
        }
        util.writeAll(1, "\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H") catch {};
        return .{ .orig = orig, .active = true };
    }

    pub fn leave(self: *Terminal) void {
        if (!self.active) return;
        util.writeAll(1, "\x1b[0m\x1b[?25h\x1b[?1049l") catch {};
        _ = c.tcsetattr(0, .NOW, &self.orig);
        self.active = false;
    }

    pub fn size(self: *Terminal) struct { rows: u16, cols: u16 } {
        _ = self;
        var ws: std.posix.winsize = .{ .row = 24, .col = 80, .xpixel = 0, .ypixel = 0 };
        _ = c.ioctl(1, 0x5413, &ws);
        if (ws.row == 0) ws.row = 24;
        if (ws.col == 0) ws.col = 80;
        return .{ .rows = ws.row, .cols = ws.col };
    }
};

test "maps parser" {
    const gpa = std.testing.allocator;
    var d: Diag = .{};
    const data =
        "00400000-00401000 r-xp 00000000 08:01 1234 /bin/demo\n" ++
        "7f0000000000-7f0000001000 rw-p 00000000 00:00 0\n";
    const regs = try parseMaps(gpa, data, &d);
    defer freeRegions(gpa, regs);
    try std.testing.expectEqual(@as(usize, 2), regs.len);
    try std.testing.expectEqual(@as(u64, 0x400000), regs[0].start);
    try std.testing.expect(regs[0].exec);
    try std.testing.expectEqualStrings("/bin/demo", regs[0].path);
    try std.testing.expect(regs[1].write);
    try std.testing.expect(regs[1].private);
    try std.testing.expectEqualStrings("", regs[1].path);
}

test "wait status helpers" {
    try std.testing.expect(wIfExited(0));
    try std.testing.expectEqual(@as(u8, 7), wExitStatus(7 << 8));
    try std.testing.expect(wIfStopped(0x137f));
    try std.testing.expectEqual(@as(u8, 0x13), wStopSig(0x137f));
    try std.testing.expect(isSyscallStop(0x857f));
}
