const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;


const Allocator = std.mem.Allocator;
const MAX_WAIT_MS = 15000;

const fs = struct {
    fn joinPath(gpa: Allocator, a: []const u8, b: []const u8) ![]u8 {
        if (b.len > 0 and b[0] == '/') return gpa.dupe(u8, b);
        return std.fmt.allocPrint(gpa, "{s}/{s}", .{ a, b });
    }

    fn parseU64(text: []const u8) !u64 {
        const s = std.mem.trim(u8, text, " \t\r\n");
        if (s.len == 0) return error.InvalidNumber;
        var base: u8 = 10;
        var body = s;
        if (s.len > 2 and s[0] == '0' and (s[1] == 'x' or s[1] == 'X')) {
            base = 16;
            body = s[2..];
        }
        return std.fmt.parseInt(u64, body, base) catch error.InvalidNumber;
    }

    fn parseAddr(text: []const u8) !u64 {
        const s = std.mem.trim(u8, text, " \t\r\n");
        if (s.len == 0) return error.InvalidAddress;
        if (std.mem.startsWith(u8, s, "0x") or std.mem.startsWith(u8, s, "0X")) {
            return std.fmt.parseInt(u64, s[2..], 16) catch error.InvalidAddress;
        }
        return std.fmt.parseInt(u64, s, 16) catch error.InvalidAddress;
    }

    fn nowMs() u64 {
        var ts: std.c.timespec = undefined;
        if (std.c.clock_gettime(.MONOTONIC, &ts) < 0) return 0;
        return @as(u64, @intCast(ts.sec)) * 1000 + @as(u64, @intCast(ts.nsec)) / 1_000_000;
    }

    fn sleepMs(ms: u64) void {
        var req: std.c.timespec = .{ .sec = @intCast(ms / 1000), .nsec = @intCast((ms % 1000) * 1_000_000) };
        while (std.c.nanosleep(&req, &req) < 0) {
            if (std.c.errno(-1) != .INTR) return;
        }
    }

    fn readFileAlloc(gpa: Allocator, path: []const u8, max_bytes: usize) ![]u8 {
        const path_z = try gpa.dupeSentinel(u8, path, 0);
        defer gpa.free(path_z);
        const fd = std.c.open(path_z.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, @as(c_uint, 0));
        if (fd < 0) return error.OpenFailed;
        defer _ = std.c.close(fd);
        var list: std.ArrayList(u8) = .empty;
        errdefer list.deinit(gpa);
        var buf: [65536]u8 = undefined;
        while (true) {
            const rc = linux.read(fd, &buf, buf.len);
            const e = linux.errno(rc);
            if (e == .INTR) continue;
            if (e != .SUCCESS) {
                if (e == .AGAIN) break;
                return error.ReadFailed;
            }
            const n: usize = rc;
            if (n == 0) break;
            if (list.items.len + n > max_bytes) return error.FileTooBig;
            try list.appendSlice(gpa, buf[0..n]);
        }
        return list.toOwnedSlice(gpa);
    }

    fn writeFileAll(gpa: Allocator, path: []const u8, data: []const u8, mode: u16) !void {
        const path_z = try gpa.dupeSentinel(u8, path, 0);
        defer gpa.free(path_z);
        const fd = std.c.open(path_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, @as(c_uint, 0o644));
        if (fd < 0) return error.OpenFailed;
        var off: usize = 0;
        while (off < data.len) {
            const rc = linux.write(fd, data[off..].ptr, data.len - off);
            const e = linux.errno(rc);
            if (e == .INTR) continue;
            if (e != .SUCCESS) {
                _ = std.c.close(fd);
                return error.WriteFailed;
            }
            off += @as(usize, @intCast(rc));
        }
        _ = std.c.close(fd);
        _ = std.c.chmod(path_z.ptr, mode);
    }

    fn copyFile(gpa: Allocator, src: []const u8, dst: []const u8) !void {
        const data = try readFileAlloc(gpa, src, 512 * 1024 * 1024);
        defer gpa.free(data);
        try writeFileAll(gpa, dst, data, 0o755);
    }
};



const Output = struct {
    gpa: Allocator,
    code: i32,
    out: []u8,
    err: []u8,

    fn deinit(self: *Output) void {
        self.gpa.free(self.out);
        self.gpa.free(self.err);
    }
};

const Proc = struct {
    pid: linux.pid_t,
    in_fd: i32,
    out_fd: i32,
    err_fd: i32,
};

const Runner = struct {
    gpa: Allocator,
    exe: []const u8,
    target_path: []const u8,
    payload_path: []const u8,
    work: []const u8,
    failures: usize = 0,
    checks: usize = 0,

    fn expect(self: *Runner, cond: bool, name: []const u8, detail: []const u8) void {
        self.checks += 1;
        if (cond) {
            std.debug.print("ok   {s} {s}\n", .{ name, detail });
        } else {
            self.failures += 1;
            std.debug.print("FAIL {s} {s}\n", .{ name, detail });
        }
    }

    fn expectCode(self: *Runner, name: []const u8, out: *const Output, want: i32) void {
        self.checks += 1;
        if (out.code == want) {
            std.debug.print("ok   {s}\n", .{name});
        } else {
            self.failures += 1;
            std.debug.print("FAIL {s}: exit {d}, want {d}\n  stdout: {s}\n  stderr: {s}\n", .{
                name, out.code, want, out.out, out.err,
            });
        }
    }
};

fn zStr(gpa: Allocator, s: []const u8) [:0]const u8 {
    return gpa.dupeSentinel(u8, s, 0) catch unreachable;
}

fn buildEnvp(gpa: Allocator, extra: []const [2][]const u8) ![]const ?[*:0]const u8 {
    var list: std.ArrayList(?[*:0]const u8) = .empty;
    errdefer list.deinit(gpa);
    var i: usize = 0;
    while (std.c.environ[i]) |entry| : (i += 1) {
        const owned = try gpa.dupeSentinel(u8, std.mem.sliceTo(entry, 0), 0);
        try list.append(gpa, owned.ptr);
    }
    for (extra) |pair| {
        var buf = std.ArrayList(u8).empty;
        defer buf.deinit(gpa);
        try buf.appendSlice(gpa, pair[0]);
        try buf.append(gpa, '=');
        try buf.appendSlice(gpa, pair[1]);
        const owned = try gpa.dupeSentinel(u8, buf.items, 0);
        try list.append(gpa, owned.ptr);
    }
    try list.append(gpa, null);
    return list.toOwnedSlice(gpa);
}

fn freeEnvp(gpa: Allocator, envp: []const ?[*:0]const u8) void {
    for (envp) |entry| {
        if (entry) |e| gpa.free(std.mem.span(e));
    }
    gpa.free(envp);
}

fn spawnPipe(r: *Runner, argv: []const []const u8, extra_env: []const [2][]const u8) !Proc {
    const gpa = r.gpa;
    var argv_z: std.ArrayList(?[*:0]const u8) = .empty;
    defer {
        for (argv_z.items) |a| {
            if (a) |p| gpa.free(std.mem.span(p));
        }
        argv_z.deinit(gpa);
    }
    for (argv) |arg| {
        const z = try gpa.dupeSentinel(u8, arg, 0);
        try argv_z.append(gpa, z.ptr);
    }
    try argv_z.append(gpa, null);
    const envp = try buildEnvp(gpa, extra_env);
    defer freeEnvp(gpa, envp);

    var in_pipe: [2]i32 = undefined;
    var out_pipe: [2]i32 = undefined;
    var err_pipe: [2]i32 = undefined;
    if (linux.pipe2(&in_pipe, .{}) != 0) return error.PipeFailed;
    if (linux.pipe2(&out_pipe, .{ .NONBLOCK = true }) != 0) return error.PipeFailed;
    if (linux.pipe2(&err_pipe, .{ .NONBLOCK = true }) != 0) return error.PipeFailed;

    const pid_usize = linux.fork();
    if (linux.errno(pid_usize) != .SUCCESS) return error.ForkFailed;
    if (pid_usize == 0) {
        _ = linux.dup2(in_pipe[0], 0);
        _ = linux.dup2(out_pipe[1], 1);
        _ = linux.dup2(err_pipe[1], 2);
        _ = linux.close(in_pipe[1]);
        _ = linux.close(out_pipe[0]);
        _ = linux.close(err_pipe[0]);
        _ = linux.close(in_pipe[0]);
        _ = linux.close(out_pipe[1]);
        _ = linux.close(err_pipe[1]);
        const argv_ptr: [*:null]const ?[*:0]const u8 = @ptrCast(argv_z.items.ptr);
        const envp_ptr: [*:null]const ?[*:0]const u8 = @ptrCast(envp.ptr);
        _ = linux.execve(argv_z.items[0].?, argv_ptr, envp_ptr);
        linux.exit(127);
    }
    _ = linux.close(in_pipe[0]);
    _ = linux.close(out_pipe[1]);
    _ = linux.close(err_pipe[1]);
    return .{ .pid = @intCast(pid_usize), .in_fd = in_pipe[1], .out_fd = out_pipe[0], .err_fd = err_pipe[0] };
}

fn readAvailable(gpa: Allocator, fd: i32, list: *std.ArrayList(u8), buf: *[8192]u8) bool {
    while (true) {
        const rc = linux.read(fd, buf, buf.len);
        const e = linux.errno(rc);
        if (e == .SUCCESS) {
            const n: usize = rc;
            if (n == 0) return false;
            list.appendSlice(gpa, buf[0..n]) catch return false;
            continue;
        }
        if (e == .AGAIN or e == .INTR) return true;
        return false;
    }
}

fn collect(r: *Runner, p: Proc, timeout_ms: i32) Output {
    const gpa = r.gpa;
    var out_buf: std.ArrayList(u8) = .empty;
    var err_buf: std.ArrayList(u8) = .empty;
    var buf: [8192]u8 = undefined;
    var out_open = true;
    var err_open = true;
    while (out_open or err_open) {
        var fds = [2]posix.pollfd{
            .{ .fd = if (out_open) p.out_fd else -1, .events = posix.POLL.IN, .revents = 0 },
            .{ .fd = if (err_open) p.err_fd else -1, .events = posix.POLL.IN, .revents = 0 },
        };
        const ready = posix.poll(&fds, timeout_ms) catch 0;
        if (ready == 0) break;
        if (out_open and fds[0].revents != 0) out_open = readAvailable(gpa, p.out_fd, &out_buf, &buf);
        if (err_open and fds[1].revents != 0) err_open = readAvailable(gpa, p.err_fd, &err_buf, &buf);
    }
    _ = linux.close(p.out_fd);
    _ = linux.close(p.err_fd);
    if (p.in_fd >= 0) _ = linux.close(p.in_fd);

    var status: i32 = 0;
    _ = linux.waitpid(p.pid, &status, 0);
    var code: i32 = -1;
    if (linux.W.IFEXITED(@intCast(status))) code = linux.W.EXITSTATUS(@intCast(status));

    return .{
        .gpa = gpa,
        .code = code,
        .out = out_buf.toOwnedSlice(gpa) catch &.{},
        .err = err_buf.toOwnedSlice(gpa) catch &.{},
    };
}

fn exec(r: *Runner, argv: []const []const u8) !Output {
    return execEnv(r, argv, &.{});
}

fn execEnv(r: *Runner, argv: []const []const u8, extra_env: []const [2][]const u8) !Output {
    const p = try spawnPipe(r, argv, extra_env);
    return collect(r, p, MAX_WAIT_MS);
}

fn runRetread(r: *Runner, args: []const []const u8) !Output {
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(r.gpa);
    try argv.append(r.gpa, r.exe);
    for (args) |a| try argv.append(r.gpa, a);
    return exec(r, argv.items);
}

fn jsonParse(gpa: Allocator, text: []const u8) ?std.json.Parsed(std.json.Value) {
    return std.json.parseFromSlice(std.json.Value, gpa, text, .{}) catch null;
}

fn jsonGet(value: std.json.Value, key: []const u8) ?std.json.Value {
    if (value != .object) return null;
    return value.object.get(key);
}

fn jsonAddr(value: std.json.Value) ?u64 {
    const v = switch (value) {
        .string => |s| s,
        else => return null,
    };
    return fs.parseAddr(v) catch null;
}

const Target = struct {
    gpa: Allocator,
    proc: Proc,
    buf: std.ArrayList(u8) = .empty,
    pos: usize = 0,
    addrs: std.StringHashMap(u64),
    alive: bool = true,

    fn start(r: *Runner, marker: []const u8) !Target {
        var argv: std.ArrayList([]const u8) = .empty;
        defer argv.deinit(r.gpa);
        try argv.append(r.gpa, r.target_path);
        const extra = [_][2][]const u8{
            .{ "RETREAD_PAYLOAD_MARKER", marker },
        };
        var t = Target{
            .gpa = r.gpa,
            .proc = try spawnPipe(r, argv.items, &extra),
            .addrs = std.StringHashMap(u64).init(r.gpa),
        };
        if (!t.waitFor("END\n", MAX_WAIT_MS)) return error.TargetStartFailed;
        t.parseAddrs();
        return t;
    }

    fn parseAddrs(self: *Target) void {
        var it = std.mem.splitScalar(u8, self.buf.items, '\n');
        while (it.next()) |line| {
            if (!std.mem.startsWith(u8, line, "ADDR ")) continue;
            const rest = line[5..];
            const eq = std.mem.indexOfScalar(u8, rest, '=') orelse continue;
            const name = rest[0..eq];
            const addr_value = fs.parseAddr(rest[eq + 1 ..]) catch continue;
            const key = self.gpa.dupe(u8, name) catch continue;
            self.addrs.put(key, addr_value) catch {};
        }
    }

    fn addr(self: *Target, name: []const u8) u64 {
        return self.addrs.get(name) orelse 0;
    }

    fn pump(self: *Target) bool {
        var fds = [1]posix.pollfd{.{ .fd = self.proc.out_fd, .events = posix.POLL.IN, .revents = 0 }};
        const ready = posix.poll(&fds, 0) catch 0;
        if (ready == 0) return true;
        var buf: [8192]u8 = undefined;
        const alive = readAvailable(self.gpa, self.proc.out_fd, &self.buf, &buf);
        return alive;
    }

    fn waitFor(self: *Target, needle: []const u8, timeout_ms: u64) bool {
        const deadline = fs.nowMs() + timeout_ms;
        while (fs.nowMs() < deadline) {
            if (std.mem.indexOfPos(u8, self.buf.items, self.pos, needle)) |idx| {
                self.pos = idx + needle.len;
                return true;
            }
            var fds = [1]posix.pollfd{.{ .fd = self.proc.out_fd, .events = posix.POLL.IN, .revents = 0 }};
            const ready = posix.poll(&fds, 100) catch 0;
            if (ready > 0) {
                var buf: [8192]u8 = undefined;
                const alive = readAvailable(self.gpa, self.proc.out_fd, &self.buf, &buf);
                if (!alive) {
                    fs.sleepMs(10);
                    if (std.mem.indexOfPos(u8, self.buf.items, self.pos, needle)) |idx| {
                        self.pos = idx + needle.len;
                        return true;
                    }
                    return false;
                }
            }
        }
        return false;
    }

    fn send(self: *Target, line: []const u8) void {
        var text: std.ArrayList(u8) = .empty;
        defer text.deinit(self.gpa);
        text.appendSlice(self.gpa, line) catch return;
        text.append(self.gpa, '\n') catch return;
        var off: usize = 0;
        while (off < text.items.len) {
            const rc = linux.write(self.proc.in_fd, text.items[off..].ptr, text.items.len - off);
            const e = linux.errno(rc);
            if (e == .SUCCESS) {
                off += @as(usize, @intCast(rc));
                continue;
            }
            if (e == .INTR) continue;
            return;
        }
    }

    fn ask(self: *Target, line: []const u8, needle: []const u8, timeout_ms: u64) bool {
        self.send(line);
        return self.waitFor(needle, timeout_ms);
    }

    fn stop(self: *Target) void {
        if (!self.alive) return;
        self.send("quit");
        _ = linux.close(self.proc.in_fd);
        self.proc.in_fd = -1;
        var status: i32 = 0;
        _ = linux.waitpid(self.proc.pid, &status, 0);
        _ = linux.close(self.proc.out_fd);
        _ = linux.close(self.proc.err_fd);
        self.alive = false;
        var it = self.addrs.keyIterator();
        while (it.next()) |k| self.gpa.free(k.*);
        self.addrs.deinit();
        self.buf.deinit(self.gpa);
    }

    fn kill(self: *Target) void {
        if (!self.alive) return;
        _ = linux.kill(self.proc.pid, .KILL);
        var status: i32 = 0;
        _ = linux.waitpid(self.proc.pid, &status, 0);
        if (self.proc.in_fd >= 0) _ = linux.close(self.proc.in_fd);
        _ = linux.close(self.proc.out_fd);
        _ = linux.close(self.proc.err_fd);
        self.alive = false;
    }
};

fn littleEndian(value: u32) [8]u8 {
    var out: [8]u8 = undefined;
    var v = value;
    var i: usize = 0;
    while (i < 4) : (i += 1) {
        out[i * 2] = "0123456789abcdef"[(v >> 4) & 0xf];
        out[i * 2 + 1] = "0123456789abcdef"[v & 0xf];
        v >>= 8;
    }
    return out;
}

fn mainTests(r: *Runner) !void {
    std.debug.print("-- cli and schema\n", .{});
    var o = try runRetread(r, &.{"version"});
    r.expectCode("version exits 0", &o, 0);
    r.expect(std.mem.indexOf(u8, o.out, "retread") != null, "version prints name", "");

    o.deinit();
    o = try runRetread(r, &.{ "version", "--json" });
    r.expectCode("version --json exits 0", &o, 0);
    if (jsonParse(r.gpa, o.out)) |parsed| {
        defer parsed.deinit();
        r.expect(jsonGet(parsed.value, "name") != null, "version json has name", "");
    } else {
        r.expect(false, "version json parses", "");
    }

    o.deinit();
    o = try runRetread(r, &.{ "schema" });
    r.expectCode("schema exits 0", &o, 0);
    if (jsonParse(r.gpa, o.out)) |parsed| {
        defer parsed.deinit();
        const cmds = jsonGet(parsed.value, "commands");
        var has_scan = false;
        var has_read = false;
        if (cmds) |c| {
            if (c == .object) {
                has_scan = c.object.get("scan") != null;
                has_read = c.object.get("read") != null;
            }
        }
        r.expect(has_scan, "schema lists scan", "");
        r.expect(has_read, "schema lists read", "");
        const modes = jsonGet(parsed.value, "scan_modes");
        r.expect(modes != null, "schema lists scan modes", "");
    } else {
        r.expect(false, "schema json parses", "");
    }

    o.deinit();
    o = try runRetread(r, &.{ "help", "--json" });
    r.expectCode("help --json exits 0", &o, 0);
    r.expect(jsonParse(r.gpa, o.out) != null, "help --json parses", "");

    o.deinit();
    o = try runRetread(r, &.{"bogus-command"});
    r.expectCode("unknown command exits 2", &o, 2);
    r.expect(std.mem.indexOf(u8, o.err, "unknown command") != null, "unknown command message", "");

    o.deinit();
    o = try runRetread(r, &.{ "bogus-command", "--json" });
    r.expectCode("unknown command --json exits 2", &o, 2);
    if (jsonParse(r.gpa, o.err)) |parsed| {
        defer parsed.deinit();
        r.expect(jsonGet(parsed.value, "error") != null, "unknown command emits json error", "");
    } else {
        r.expect(false, "unknown command error json parses", "");
    }

    o.deinit();
    o = try runRetread(r, &.{ "attach", "--pid", "999999" });
    r.expectCode("attach missing pid exits 4", &o, 4);
}

fn processTests(r: *Runner, t: *Target) !void {
    std.debug.print("-- processes and regions\n", .{});
    const pid_s = try std.fmt.allocPrint(r.gpa, "{d}", .{t.proc.pid});
    defer r.gpa.free(pid_s);

    var o = try runRetread(r, &.{ "ps", "--json", "--filter", pid_s });
    r.expectCode("ps --json exits 0", &o, 0);
    r.expect(std.mem.indexOf(u8, o.out, pid_s) != null, "ps lists the target pid", "");
    o.deinit();

    o = try runRetread(r, &.{ "attach", "--pid", pid_s, "--json" });
    r.expectCode("attach exits 0", &o, 0);
    r.expect(std.mem.indexOf(u8, o.out, "\"attached\":true") != null, "attach reports success", "");
    o.deinit();

    o = try runRetread(r, &.{ "regions", "--pid", pid_s, "--writable", "--json" });
    r.expectCode("regions exits 0", &o, 0);
    var found = false;
    if (jsonParse(r.gpa, o.out)) |parsed| {
        defer parsed.deinit();
        if (parsed.value == .array) {
            for (parsed.value.array.items) |entry| {
                const start = jsonGet(entry, "start") orelse continue;
                const end = jsonGet(entry, "end") orelse continue;
                const s = jsonAddr(start) orelse continue;
                const e = jsonAddr(end) orelse continue;
                if (t.addr("test_u32") >= s and t.addr("test_u32") < e) found = true;
            }
        }
    }
    r.expect(found, "regions cover the test value", "");
    o.deinit();

    const u32_addr = try std.fmt.allocPrint(r.gpa, "0x{x}", .{t.addr("test_u32")});
    defer r.gpa.free(u32_addr);
    o = try runRetread(r, &.{ "read", "--pid", pid_s, "--addr", u32_addr, "--type", "u32", "--json" });
    r.expectCode("read exits 0", &o, 0);
    r.expect(std.mem.indexOf(u8, o.out, "287454020") != null, "read returns the test value", o.out);
    o.deinit();

    o = try runRetread(r, &.{ "read", "--pid", pid_s, "--addr", "0x1", "--type", "u32" });
    r.expectCode("read of unmapped memory exits 6", &o, 6);
    o.deinit();
}

fn scanTests(r: *Runner, t: *Target, pid_s: []const u8) !void {
    std.debug.print("-- scans\n", .{});
    var o = try runRetread(r, &.{ "scan", "--pid", pid_s, "--type", "u32", "--mode", "exact", "--value", "0x11223344", "--json" });
    r.expectCode("scan exact exits 0", &o, 0);
    var hit = false;
    if (jsonParse(r.gpa, o.out)) |parsed| {
        defer parsed.deinit();
        if (jsonGet(parsed.value, "results")) |res| {
            if (res == .array) {
                for (res.array.items) |entry| {
                    const a = jsonGet(entry, "address") orelse continue;
                    if ((jsonAddr(a) orelse 0) == t.addr("test_u32")) hit = true;
                }
            }
        }
    }
    r.expect(hit, "scan exact finds test_u32", "");
    const count_text = o.out;
    r.expect(std.mem.indexOf(u8, count_text, "\"candidate_count\"") != null, "scan reports candidate count", "");
    o.deinit();

    o = try runRetread(r, &.{ "scan", "--pid", pid_s, "--type", "u32", "--mode", "greater", "--value", "0xfffffffe", "--json" });
    r.expectCode("scan greater exits 0", &o, 0);
    r.expect(std.mem.indexOf(u8, o.out, "\"count\":") != null, "scan greater has count", "");
    o.deinit();

    o = try runRetread(r, &.{ "scan", "--pid", pid_s, "--type", "u32", "--mode", "between", "--value", "0x11220000", "--value2", "0x11230000", "--json" });
    r.expectCode("scan between exits 0", &o, 0);
    r.expect(std.mem.indexOf(u8, o.out, "287454020") != null, "scan between includes the value", "");
    o.deinit();

    const snap = try fs.joinPath(r.gpa, r.work, "scan.snapshot");
    defer r.gpa.free(snap);
    var before = try runRetread(r, &.{ "scan", "--pid", pid_s, "--type", "u32", "--mode", "exact", "--value", "0x11223344", "--snapshot", snap, "--json" });
    before.deinit();
    const u32_addr = try std.fmt.allocPrint(r.gpa, "0x{x}", .{t.addr("test_u32")});
    defer r.gpa.free(u32_addr);
    var w = try runRetread(r, &.{ "write", "--pid", pid_s, "--addr", u32_addr, "--type", "u32", "--value", "12345", "--verify", "--json" });
    r.expectCode("write verify exits 0", &w, 0);
    r.expect(t.ask("get u32", "VALUE 12345", 5000), "target sees the written value", "");
    w.deinit();

    o = try runRetread(r, &.{ "scan", "--pid", pid_s, "--type", "u32", "--mode", "changed", "--snapshot", snap, "--json" });
    r.expectCode("scan changed exits 0", &o, 0);
    o.deinit();
    o = try runRetread(r, &.{ "scan", "--pid", pid_s, "--type", "u32", "--mode", "increased", "--snapshot", snap, "--json" });
    r.expectCode("scan increased exits 0", &o, 0);
    o.deinit();

    var restore = try runRetread(r, &.{ "write", "--pid", pid_s, "--addr", u32_addr, "--type", "u32", "--value", "0x11223344", "--verify", "--json" });
    r.expectCode("write restore exits 0", &restore, 0);
    restore.deinit();
    r.expect(t.ask("get u32", "VALUE 287454020", 5000), "target value restored", "");
}

fn pointerTests(r: *Runner, t: *Target, pid_s: []const u8) !void {
    std.debug.print("-- pointer scan\n", .{});
    const target_text = try std.fmt.allocPrint(r.gpa, "0x{x}", .{t.addr("ptr_target")});
    defer r.gpa.free(target_text);
    var o = try runRetread(r, &.{ "scan", "--pid", pid_s, "--pointer-to", target_text, "--depth", "2", "--max-results", "8", "--json" });
    r.expectCode("pointer scan exits 0", &o, 0);
    var validated = false;
    if (jsonParse(r.gpa, o.out)) |parsed| {
        defer parsed.deinit();
        if (parsed.value == .array and parsed.value.array.items.len > 0) {
            r.expect(true, "pointer scan returns chains", "");
            const first = parsed.value.array.items[0];
            if (jsonGet(first, "base")) |base_v| {
                if (jsonAddr(base_v)) |base| {
                    var addr = base;
                    if (jsonGet(first, "offsets")) |offs| {
                        if (offs == .array) {
                            var ok = true;
                            for (offs.array.items) |off_v| {
                                const off = switch (off_v) {
                                    .string => |s| std.fmt.parseInt(i64, s, 0) catch 0,
                                    else => 0,
                                };
                                const addr_text = try std.fmt.allocPrint(r.gpa, "0x{x}", .{addr});
                                defer r.gpa.free(addr_text);
                                var rd = try runRetread(r, &.{ "read", "--pid", pid_s, "--addr", addr_text, "--type", "u64", "--json" });
                                defer rd.deinit();
                                if (jsonParse(r.gpa, rd.out)) |rp| {
                                    defer rp.deinit();
                                    const vals = jsonGet(rp.value, "values") orelse continue;
                                    if (vals == .array and vals.array.items.len > 0) {
                                        const ptr_val = switch (vals.array.items[0]) {
                                            .integer => |n| @as(u64, @intCast(n)),
                                            else => 0,
                                        };
                                        addr = @intCast(@as(i64, @intCast(ptr_val)) + off);
                                    } else ok = false;
                                } else ok = false;
                            }
                            validated = ok and addr == t.addr("ptr_target");
                        }
                    }
                }
            }
        } else {
            r.expect(false, "pointer scan returns chains", o.out);
        }
    } else {
        r.expect(false, "pointer scan json parses", "");
    }
    r.expect(validated, "pointer chain resolves to the target", "");
    o.deinit();
}

fn freezeTests(r: *Runner, t: *Target, pid_s: []const u8) !void {
    std.debug.print("-- freeze\n", .{});
    const addr = try std.fmt.allocPrint(r.gpa, "0x{x}", .{t.addr("freeze_value")});
    defer r.gpa.free(addr);
    _ = t.ask("set freeze 5", "OK", 5000);
    var o = try runRetread(r, &.{ "freeze", "--pid", pid_s, "--addr", addr, "--type", "u32", "--value", "4242", "--duration-ms", "300", "--restore", "--json" });
    r.expectCode("freeze exits 0", &o, 0);
    r.expect(std.mem.indexOf(u8, o.out, "\"restored\":true") != null, "freeze reports restore", o.out);
    o.deinit();
    r.expect(t.ask("get freeze", "VALUE 5", 5000), "freeze restores the original value", "");
}

fn memPatchTests(r: *Runner, t: *Target, pid_s: []const u8) !void {
    std.debug.print("-- memory patch\n", .{});
    const addr = try std.fmt.allocPrint(r.gpa, "0x{x}", .{t.addr("test_u32")});
    defer r.gpa.free(addr);
    var o = try runRetread(r, &.{ "patch", "mem", "--pid", pid_s, "--addr", addr, "--bytes", "39300000", "--verify", "--json" });
    r.expectCode("patch mem exits 0", &o, 0);
    o.deinit();
    r.expect(t.ask("get u32", "VALUE 12345", 5000), "patch mem changes target memory", "");
    o = try runRetread(r, &.{ "patch", "mem-restore", "--pid", pid_s, "--addr", addr, "--json" });
    r.expectCode("patch mem-restore exits 0", &o, 0);
    o.deinit();
    r.expect(t.ask("get u32", "VALUE 287454020", 5000), "patch mem-restore reverts memory", "");
}

fn filePatchTests(r: *Runner) !void {
    std.debug.print("-- file patch\n", .{});
    const original = try fs.joinPath(r.gpa, r.work, "patch-target");
    defer r.gpa.free(original);
    fs.copyFile(r.gpa, r.target_path, original) catch {
        r.expect(false, "patch fixture copy", "");
        return;
    };
    const backup = try fs.joinPath(r.gpa, r.work, "patch-target.bak");
    defer r.gpa.free(backup);
    var o = try runRetread(r, &.{ "patch", "file", "--file", original, "--pattern", "5245414459", "--replace", "524541445a", "--backup", backup, "--json" });
    r.expectCode("patch file exits 0", &o, 0);
    o.deinit();
    const after = fs.readFileAlloc(r.gpa, original, 64 << 20) catch &.{};
    defer if (after.len > 0) r.gpa.free(after);
    r.expect(after.len > 0 and std.mem.indexOf(u8, after, "READZ") != null, "patch file applies bytes", "");
    o = try runRetread(r, &.{ "patch", "restore", "--file", original, "--backup", backup, "--json" });
    r.expectCode("patch restore exits 0", &o, 0);
    o.deinit();
    const restored = fs.readFileAlloc(r.gpa, original, 64 << 20) catch &.{};
    defer if (restored.len > 0) r.gpa.free(restored);
    const ref = fs.readFileAlloc(r.gpa, r.target_path, 64 << 20) catch &.{};
    defer if (ref.len > 0) r.gpa.free(ref);
    r.expect(std.mem.eql(u8, restored, ref), "patch restore matches the original", "");

    const defs = try fs.joinPath(r.gpa, r.work, "patches.txt");
    defer r.gpa.free(defs);
    const defs_text = "version = 1\n[patch.ready]\npattern = 5245414459\nreplace = 524541445a\n";
    fs.writeFileAll(r.gpa, defs, defs_text, 0o644) catch {
        r.expect(false, "patch defs write", "");
        return;
    };
    const backup2 = try fs.joinPath(r.gpa, r.work, "patch-target.bak2");
    defer r.gpa.free(backup2);
    o = try runRetread(r, &.{ "patch", "apply", "--file", original, "--defs", defs, "--backup", backup2, "--json" });
    r.expectCode("patch apply exits 0", &o, 0);
    o.deinit();
    const applied = fs.readFileAlloc(r.gpa, original, 64 << 20) catch &.{};
    defer if (applied.len > 0) r.gpa.free(applied);
    r.expect(applied.len > 0 and std.mem.indexOf(u8, applied, "READZ") != null, "patch apply changes the file", "");

    o = try runRetread(r, &.{ "patch", "apply", "--file", original, "--defs", defs, "--dry-run", "--json" });
    r.expectCode("patch apply dry run exits 0", &o, 0);
    o.deinit();
}

fn hookTests(r: *Runner, t: *Target, pid_s: []const u8) !void {
    std.debug.print("-- hooks\n", .{});
    const hook_addr = try std.fmt.allocPrint(r.gpa, "0x{x}", .{t.addr("hook_target")});
    defer r.gpa.free(hook_addr);
    _ = t.ask("call hook 10", "RESULT 11", 5000);

    var o = try runRetread(r, &.{ "hook", "add", "--pid", pid_s, "--kind", "inline", "--addr", hook_addr, "--handler-shellcode", "b82a000000c3", "--json" });
    r.expectCode("inline hook add exits 0", &o, 0);
    var hook_id: u32 = 0;
    if (jsonParse(r.gpa, o.out)) |parsed| {
        defer parsed.deinit();
        if (jsonGet(parsed.value, "id")) |id_v| {
            if (id_v == .integer) hook_id = @intCast(id_v.integer);
        }
    }
    o.deinit();
    r.expect(hook_id != 0, "inline hook returns an id", "");
    r.expect(t.ask("call hook 10", "RESULT 42", 5000), "inline hook redirects the call", "");

    const id_s = try std.fmt.allocPrint(r.gpa, "{d}", .{hook_id});
    defer r.gpa.free(id_s);
    o = try runRetread(r, &.{ "hook", "disable", "--pid", pid_s, "--id", id_s });
    r.expectCode("hook disable exits 0", &o, 0);
    o.deinit();
    r.expect(t.ask("call hook 10", "RESULT 11", 5000), "disabled hook passes through", "");
    o = try runRetread(r, &.{ "hook", "enable", "--pid", pid_s, "--id", id_s });
    r.expectCode("hook enable exits 0", &o, 0);
    o.deinit();
    r.expect(t.ask("call hook 10", "RESULT 42", 5000), "re-enabled hook redirects again", "");
    o = try runRetread(r, &.{ "hook", "remove", "--pid", pid_s, "--id", id_s });
    r.expectCode("hook remove exits 0", &o, 0);
    o.deinit();
    r.expect(t.ask("call hook 10", "RESULT 11", 5000), "removed hook restores the function", "");

    _ = t.ask("call puts", "RESULT", 5000);
    o = try runRetread(r, &.{ "hook", "add", "--pid", pid_s, "--kind", "got", "--symbol", "puts", "--handler-shellcode", "b82a000000c3", "--json" });
    r.expectCode("got hook add exits 0", &o, 0);
    var got_id: u32 = 0;
    if (jsonParse(r.gpa, o.out)) |parsed| {
        defer parsed.deinit();
        if (jsonGet(parsed.value, "id")) |id_v| {
            if (id_v == .integer) got_id = @intCast(id_v.integer);
        }
    }
    o.deinit();
    r.expect(t.ask("call puts", "RESULT 42", 5000), "got hook redirects the call", "");
    const gid_s = try std.fmt.allocPrint(r.gpa, "{d}", .{got_id});
    defer r.gpa.free(gid_s);
    o = try runRetread(r, &.{ "hook", "remove", "--pid", pid_s, "--id", gid_s });
    r.expectCode("got hook remove exits 0", &o, 0);
    o.deinit();
    r.expect(t.ask("call puts", "RESULT 13", 5000), "got hook removal restores puts", "");
}

fn injectTests(r: *Runner, t: *Target, pid_s: []const u8, marker: []const u8) !void {
    std.debug.print("-- injection\n", .{});
    const injected_addr = t.addr("injected_value");
    var sc_buf: [32]u8 = undefined;
    const le_addr = littleEndian(@intCast(injected_addr & 0xffffffff));
    const le_value = littleEndian(@as(u32, 0x12345678));
    const sc = std.fmt.bufPrint(&sc_buf, "c70425{s}{s}c3", .{ le_addr, le_value }) catch "";
    var o = try runRetread(r, &.{ "inject", "--pid", pid_s, "--shellcode", sc, "--json" });
    r.expectCode("inject shellcode exits 0", &o, 0);
    o.deinit();
    r.expect(t.ask("get injected", "VALUE 305419896", 5000), "shellcode writes to target memory", "");

    const marker_z = try r.gpa.dupeSentinel(u8, marker, 0);
    defer r.gpa.free(marker_z);
    _ = linux.unlink(marker_z.ptr);
    o = try runRetread(r, &.{ "inject", "--pid", pid_s, "--so", r.payload_path, "--json" });
    r.expectCode("inject shared object exits 0", &o, 0);
    o.deinit();
    fs.sleepMs(100);
    const content = fs.readFileAlloc(r.gpa, marker, 4096) catch &.{};
    defer if (content.len > 0) r.gpa.free(content);
    r.expect(std.mem.indexOf(u8, content, "loaded") != null, "dlopen constructor ran in the target", content);
}

fn batchTests(r: *Runner, t: *Target) !void {
    std.debug.print("-- batch\n", .{});
    const pid_s = try std.fmt.allocPrint(r.gpa, "{d}", .{t.proc.pid});
    defer r.gpa.free(pid_s);
    const u32_addr = try std.fmt.allocPrint(r.gpa, "0x{x}", .{t.addr("test_u32")});
    defer r.gpa.free(u32_addr);

    const include_path = try fs.joinPath(r.gpa, r.work, "include.batch");
    defer r.gpa.free(include_path);
    fs.writeFileAll(r.gpa, include_path, "echo included $TARGET\n", 0o644) catch {};
    const script_path = try fs.joinPath(r.gpa, r.work, "main.batch");
    defer r.gpa.free(script_path);
    const script = try std.fmt.allocPrint(r.gpa,
        \\# batch integration script
        \\set TARGET {s}
        \\set ADDR {s}
        \\attach ${{TARGET}}
        \\echo attached to $PID
        \\include include.batch
        \\write --addr $ADDR --type u32 --value 555 --verify --json
        \\on_error continue
        \\write --addr 0x1 --bytes 00
        \\echo error code $?
        \\write --addr $ADDR --type u32 --value 777 --verify --json
        \\exit 0
        \\
    , .{ pid_s, u32_addr });
    defer r.gpa.free(script);
    fs.writeFileAll(r.gpa, script_path, script, 0o644) catch {
        r.expect(false, "batch script write", "");
        return;
    };
    var o = try runRetread(r, &.{ "batch", script_path });
    r.expectCode("batch exits 0", &o, 0);
    r.expect(std.mem.indexOf(u8, o.out, "included") != null, "batch expands variables", "");
    r.expect(std.mem.indexOf(u8, o.out, "error code 6") != null, "batch on_error continue", "");
    r.expect(std.mem.indexOf(u8, o.out, "\"verified\":true") != null, "batch runs commands", "");
    o.deinit();
    r.expect(t.ask("get u32", "VALUE 777", 5000), "batch writes reach the target", "");

    var restore = try runRetread(r, &.{ "write", "--pid", pid_s, "--addr", u32_addr, "--type", "u32", "--value", "287454020", "--verify" });
    restore.deinit();

    const bad_path = try fs.joinPath(r.gpa, r.work, "bad.batch");
    defer r.gpa.free(bad_path);
    const bad_script = try std.fmt.allocPrint(r.gpa, "attach {d}\nwrite --addr 0x1 --bytes 00\nexit 0\n", .{t.proc.pid});
    defer r.gpa.free(bad_script);
    fs.writeFileAll(r.gpa, bad_path, bad_script, 0o644) catch {};
    o = try runRetread(r, &.{ "batch", bad_path });
    r.expectCode("batch stops on error with code 6", &o, 6);
    o.deinit();

    const exit_path = try fs.joinPath(r.gpa, r.work, "exit.batch");
    defer r.gpa.free(exit_path);
    fs.writeFileAll(r.gpa, exit_path, "echo start\nexit 3\necho unreachable\n", 0o644) catch {};
    o = try runRetread(r, &.{ "batch", exit_path });
    r.expectCode("batch honours explicit exit code", &o, 3);
    r.expect(std.mem.indexOf(u8, o.out, "unreachable") == null, "batch stops at exit", "");
    o.deinit();
}

fn mcpTests(r: *Runner, t: *Target) !void {
    std.debug.print("-- mcp\n", .{});
    _ = t;
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(r.gpa);
    try argv.append(r.gpa, r.exe);
    try argv.append(r.gpa, "mcp");
    const p = spawnPipe(r, argv.items, &.{}) catch {
        r.expect(false, "mcp spawn", "");
        return;
    };
    r.expect(true, "mcp spawn", "");

    const requests =
        \\{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
        \\{"jsonrpc":"2.0","method":"notifications/initialized"}
        \\{"jsonrpc":"2.0","id":2,"method":"tools/list"}
        \\{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_processes","arguments":{"filter":"retread-test-target"}}}
        \\{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"version","arguments":{}}}
        \\{"jsonrpc":"2.0","id":5,"method":"bogus"}
        \\
    ;
    var off: usize = 0;
    while (off < requests.len) {
        const rc = linux.write(p.in_fd, requests[off..].ptr, requests.len - off);
        if (linux.errno(rc) != .SUCCESS) break;
        off += @as(usize, @intCast(rc));
    }
    _ = linux.close(p.in_fd);
    const o = collect(r, .{ .pid = p.pid, .in_fd = -1, .out_fd = p.out_fd, .err_fd = p.err_fd }, MAX_WAIT_MS);
    var out = o;
    defer out.deinit();
    r.expect(out.code == 0, "mcp exits 0", "");

    var lines = std.mem.splitScalar(u8, out.out, '\n');
    var responses: usize = 0;
    var saw_init = false;
    var saw_tools = false;
    var saw_proc = false;
    var saw_error = false;
    while (lines.next()) |line| {
        if (std.mem.trim(u8, line, " \t\r").len == 0) continue;
        const parsed = jsonParse(r.gpa, line) orelse continue;
        defer parsed.deinit();
        responses += 1;
        const result = jsonGet(parsed.value, "result");
        if (result) |res| {
            if (jsonGet(res, "serverInfo") != null) saw_init = true;
            if (jsonGet(res, "tools")) |tools| {
                if (tools == .array and tools.array.items.len >= 10) saw_tools = true;
            }
            if (jsonGet(res, "content") != null) saw_proc = true;
        }
        if (jsonGet(parsed.value, "error") != null) saw_error = true;
    }
    r.expect(responses == 5, "mcp returns one response per request", "");
    r.expect(saw_init, "mcp initialize result", "");
    r.expect(saw_tools, "mcp tools list", "");
    r.expect(saw_proc, "mcp tool call returns content", "");
    r.expect(saw_error, "mcp reports unknown method", "");
}

fn tuiGuardTests(r: *Runner) !void {
    std.debug.print("-- tui guard\n", .{});
    var o = try runRetread(r, &.{"tui"});
    r.expectCode("tui without a terminal exits 2", &o, 2);
    r.expect(std.mem.indexOf(u8, o.err, "terminal") != null, "tui explains the terminal requirement", o.err);
    o.deinit();
}

pub fn main(init: std.process.Init) !void {
    const gpa = std.heap.page_allocator;
    var args: [8][]const u8 = undefined;
    var n: usize = 0;
    var it = init.minimal.args.iterate();
    while (it.next()) |a| {
        if (n < args.len) {
            args[n] = a;
            n += 1;
        }
    }
    if (n < 4) {
        std.debug.print("usage: retread-integration EXE TARGET PAYLOAD\n", .{});
        return error.MissingArguments;
    }
    const work = try std.fmt.allocPrint(gpa, "/tmp/retread-it-{d}", .{std.c.getpid()});
    const work_z = try gpa.dupeSentinel(u8, work, 0);
    defer gpa.free(work_z);
    _ = linux.mkdir(work_z.ptr, 0o755);

    var r = Runner{
        .gpa = gpa,
        .exe = args[1],
        .target_path = args[2],
        .payload_path = args[3],
        .work = work,
    };
    defer gpa.free(work);

    try mainTests(&r);

    const marker = try fs.joinPath(gpa, work, "payload-marker.txt");
    defer gpa.free(marker);

    var t = Target.start(&r, marker) catch {
        std.debug.print("FAIL target fixture failed to start\n", .{});
        r.failures += 1;
        return finish(&r);
    };
    defer t.stop();

    const pid_s = try std.fmt.allocPrint(gpa, "{d}", .{t.proc.pid});
    defer gpa.free(pid_s);

    try processTests(&r, &t);
    try scanTests(&r, &t, pid_s);
    try pointerTests(&r, &t, pid_s);
    try freezeTests(&r, &t, pid_s);
    try memPatchTests(&r, &t, pid_s);
    try filePatchTests(&r);
    try hookTests(&r, &t, pid_s);
    try injectTests(&r, &t, pid_s, marker);
    try batchTests(&r, &t);
    try mcpTests(&r, &t);
    try tuiGuardTests(&r);

    return finish(&r);
}

fn finish(r: *Runner) void {
    std.debug.print("\n{d} checks, {d} failures\n", .{ r.checks, r.failures });
    if (r.failures > 0) std.process.exit(1);
}
