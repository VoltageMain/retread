const std = @import("std");
const err = @import("err.zig");
const util = @import("util.zig");
const os = @import("os.zig");
const value_mod = @import("value.zig");
const scan_mod = @import("scan.zig");
const patch_mod = @import("patch.zig");
const hook_mod = @import("hook.zig");
const inject_mod = @import("inject.zig");
const state_mod = @import("state.zig");
const signals = @import("signals.zig");
const cli = @import("cli.zig");

pub const Allocator = std.mem.Allocator;
pub const Error = err.Error;
pub const Diag = err.Diag;
pub const Value = value_mod.Value;
pub const ValueType = value_mod.ValueType;
pub const ScanMode = value_mod.ScanMode;

const ESC = "\x1b[";
const BOLD = "\x1b[1m";
const DIM = "\x1b[2m";
const REV = "\x1b[7m";
const RESET = "\x1b[0m";
const CLR = "\x1b[K";

const FREEZE_INTERVAL_MS: u64 = 250;
const POLL_TIMEOUT_MS: i32 = 200;

const Screen = enum { processes, main };

const Panel = enum {
    regions,
    scan,
    results,
    addresses,
    hex,
    patch,
    hooks,
    inject,

    fn title(self: Panel) []const u8 {
        return switch (self) {
            .regions => "Regions",
            .scan => "Scan",
            .results => "Results",
            .addresses => "Addresses",
            .hex => "Hex",
            .patch => "Patch",
            .hooks => "Hooks",
            .inject => "Inject",
        };
    }

    fn next(self: Panel) Panel {
        return switch (self) {
            .regions => .scan,
            .scan => .results,
            .results => .addresses,
            .addresses => .hex,
            .hex => .patch,
            .patch => .hooks,
            .hooks => .inject,
            .inject => .regions,
        };
    }

    fn prev(self: Panel) Panel {
        return switch (self) {
            .regions => .inject,
            .scan => .regions,
            .results => .scan,
            .addresses => .results,
            .hex => .addresses,
            .patch => .hex,
            .hooks => .patch,
            .inject => .hooks,
        };
    }
};

const Watch = struct {
    addr: u64,
    kind: ValueType,
    frozen: bool = false,
    value: Value = .{ .kind = .u32 },
};

const InputMode = enum {
    none,
    filter,
    scan_value,
    scan_value2,
    watch_value,
    patch_addr,
    patch_bytes,
    hook_target,
    hook_handler,
    inject_spec,
    goto_addr,
};

const Key = union(enum) {
    char: u8,
    up,
    down,
    left,
    right,
    pgup,
    pgdn,
    home,
    end,
    enter,
    esc,
    backspace,
    tab,
    backtab,
    f1,
};

const App = struct {
    gpa: Allocator,
    ctx: *cli.Context,
    term: os.Terminal,
    frame: std.ArrayList(u8) = .empty,

    screen: Screen = .processes,
    panel: Panel = .regions,

    pid: i32 = 0,
    proc: os.Process,
    proc_comm: [64]u8 = @splat(0),
    proc_comm_len: usize = 0,

    procs: []os.ProcessInfo = &.{},
    proc_sel: usize = 0,
    proc_off: usize = 0,
    filter: [96]u8 = @splat(0),
    filter_len: usize = 0,

    regions: []os.Region = &.{},
    region_sel: usize = 0,
    region_off: usize = 0,

    results: std.ArrayList(scan_mod.ScanResult) = .empty,
    result_sel: usize = 0,
    result_off: usize = 0,

    watches: std.ArrayList(Watch) = .empty,
    watch_sel: usize = 0,
    watch_off: usize = 0,

    hex_addr: u64 = 0,
    hex_row: usize = 0,
    hex_max_row: usize = 0,

    mem_patches: []state_mod.MemPatchRecord = &.{},
    patch_sel: usize = 0,
    patch_off: usize = 0,

    hooks: []state_mod.HookRecord = &.{},
    hook_sel: usize = 0,
    hook_off: usize = 0,

    inject_log: [512]u8 = @splat(0),
    inject_log_len: usize = 0,

    input_mode: InputMode = .none,
    input: [192]u8 = @splat(0),
    input_len: usize = 0,
    pending_first: [192]u8 = @splat(0),
    pending_first_len: usize = 0,

    scan_type: ValueType = .u32,
    scan_mode: ScanMode = .exact,
    scan_value_ok: bool = false,
    scan_value2_ok: bool = false,
    scan_value: Value = .{ .kind = .u32 },
    scan_value2: Value = .{ .kind = .u32 },
    held: ?scan_mod.Snapshot = null,

    status: [512]u8 = @splat(0),
    status_len: usize = 0,
    status_error: bool = false,

    help: bool = false,
    quit: bool = false,
    last_freeze_ms: u64 = 0,
    freeze_errors: u32 = 0,
    frame_no: u64 = 0,
    attach_flash: u64 = 0,
};

fn setStatus(app: *App, is_error: bool, comptime fmt: []const u8, args: anytype) void {
    const s = std.fmt.bufPrint(&app.status, fmt, args) catch blk: {
        break :blk "message truncated";
    };
    app.status_len = s.len;
    app.status_error = is_error;
}

fn clearStatus(app: *App) void {
    app.status_len = 0;
    app.status_error = false;
}

fn appendRaw(app: *App, s: []const u8) void {
    app.frame.appendSlice(app.gpa, s) catch {};
}

fn appendFmt(app: *App, comptime fmt: []const u8, args: anytype) void {
    const s = std.fmt.allocPrint(app.gpa, fmt, args) catch return;
    defer app.gpa.free(s);
    appendRaw(app, s);
}

fn appendPad(app: *App, text: []const u8, width: usize) void {
    if (text.len >= width) {
        appendRaw(app, text[0..width]);
        return;
    }
    appendRaw(app, text);
    var i: usize = text.len;
    while (i < width) : (i += 1) appendRaw(app, " ");
}

fn appendPadRev(app: *App, text: []const u8, width: usize) void {
    appendRaw(app, REV);
    appendPad(app, text, width);
    appendRaw(app, RESET);
}

fn sanitize(dst: []u8, src: []const u8) []const u8 {
    var n: usize = 0;
    for (src) |ch| {
        if (n >= dst.len) break;
        dst[n] = if (ch < 0x20 or ch == 0x7f) ' ' else ch;
        n += 1;
    }
    return dst[0..n];
}

fn loadProcs(app: *App) void {
    var diag: Diag = .{};
    const all = os.listProcesses(app.gpa, &diag) catch {
        setStatus(app, true, "ps failed: {s}", .{diag.message()});
        return;
    };
    if (app.procs.len > 0) os.freeProcessInfos(app.gpa, app.procs);
    app.procs = all;
    app.proc_sel = 0;
    app.proc_off = 0;
}

fn procMatches(app: *App, info: os.ProcessInfo) bool {
    if (app.filter_len == 0) return true;
    const f = app.filter[0..app.filter_len];
    if (std.mem.indexOf(u8, info.comm, f) != null) return true;
    if (std.mem.indexOf(u8, info.cmdline, f) != null) return true;
    var buf: [16]u8 = undefined;
    const pid_s = std.fmt.bufPrint(&buf, "{d}", .{info.pid}) catch return false;
    return std.mem.indexOf(u8, pid_s, f) != null;
}

fn filteredCount(app: *App) usize {
    var n: usize = 0;
    for (app.procs) |info| {
        if (procMatches(app, info)) n += 1;
    }
    return n;
}

fn filteredAt(app: *App, index: usize) ?os.ProcessInfo {
    var n: usize = 0;
    for (app.procs) |info| {
        if (!procMatches(app, info)) continue;
        if (n == index) return info;
        n += 1;
    }
    return null;
}

fn reloadRegions(app: *App) void {
    if (app.regions.len > 0) {
        os.freeRegions(app.gpa, app.regions);
        app.regions = &.{};
    }
    var diag: Diag = .{};
    const regs = app.proc.regions(&diag) catch {
        setStatus(app, true, "regions failed: {s}", .{diag.message()});
        return;
    };
    app.regions = regs;
    app.region_sel = 0;
    app.region_off = 0;
    if (regs.len > 0) {
        app.hex_addr = regs[0].start;
        app.hex_row = 0;
        app.hex_max_row = 0;
    }
}

fn reloadMemPatches(app: *App) void {
    if (app.mem_patches.len > 0) {
        state_mod.freeMemPatches(app.gpa, app.mem_patches);
        app.mem_patches = &.{};
    }
    var diag: Diag = .{};
    app.mem_patches = state_mod.loadMemPatches(app.gpa, app.ctx.state_dir, app.pid, &diag) catch &.{};
    if (app.patch_sel >= app.mem_patches.len) app.patch_sel = if (app.mem_patches.len == 0) 0 else app.mem_patches.len - 1;
}

fn reloadHooks(app: *App) void {
    if (app.hooks.len > 0) {
        state_mod.freeHooks(app.gpa, app.hooks);
        app.hooks = &.{};
    }
    var diag: Diag = .{};
    app.hooks = state_mod.loadHooks(app.gpa, app.ctx.state_dir, app.pid, &diag) catch &.{};
    if (app.hook_sel >= app.hooks.len) app.hook_sel = if (app.hooks.len == 0) 0 else app.hooks.len - 1;
}

fn selectProcess(app: *App, info: os.ProcessInfo) void {
    app.pid = info.pid;
    app.proc = os.openProcess(app.gpa, info.pid);
    const n = @min(info.comm.len, app.proc_comm.len);
    @memcpy(app.proc_comm[0..n], info.comm[0..n]);
    app.proc_comm_len = n;
    app.screen = .main;
    app.panel = .regions;
    app.results.clearRetainingCapacity();
    if (app.held) |*h| {
        h.deinit();
        app.held = null;
    }
    reloadRegions(app);
    reloadMemPatches(app);
    reloadHooks(app);
    app.attach_flash = util.nowMs();
    setStatus(app, false, "selected pid {d} ({s})", .{ info.pid, info.comm });
}

fn watchIndex(app: *App, addr: u64) ?usize {
    for (app.watches.items, 0..) |w, i| {
        if (w.addr == addr) return i;
    }
    return null;
}

fn addWatch(app: *App, addr: u64, kind: ValueType) void {
    if (watchIndex(app, addr) != null) {
        setStatus(app, false, "0x{x} already watched", .{addr});
        return;
    }
    app.watches.append(app.gpa, .{ .addr = addr, .kind = kind }) catch {
        setStatus(app, true, "out of memory", .{});
        return;
    };
    setStatus(app, false, "watching 0x{x} as {s}", .{ addr, kind.name() });
}

fn readValueText(app: *App, addr: u64, kind: ValueType, buf: []u8) []const u8 {
    var diag: Diag = .{};
    const v = value_mod.readValue(&app.proc, addr, kind, kind.fixedSize(), &diag) catch {
        return std.fmt.bufPrint(buf, "{s}", .{"??? "}) catch "???";
    };
    const text = value_mod.formatValueAlloc(app.gpa, &v, &diag) catch return "???";
    defer app.gpa.free(text);
    return std.fmt.bufPrint(buf, "{s}", .{text}) catch "???";
}

fn runScan(app: *App) void {
    if (!app.scan_value_ok and app.scan_mode.needsValue()) {
        setStatus(app, true, "scan needs a value; press v", .{});
        return;
    }
    var diag: Diag = .{};
    const params = scan_mod.ScanParams{
        .kind = app.scan_type,
        .mode = app.scan_mode,
        .value = if (app.scan_value_ok) app.scan_value else null,
        .value2 = if (app.scan_value2_ok) app.scan_value2 else null,
        .max_results = 20000,
    };
    const started = util.nowMs();
    if (app.scan_mode.isDiff()) {
        if (app.held) |*prev| {
            const next = scan_mod.scanDiff(&app.proc, prev, app.scan_mode, params.max_results, &diag) catch {
                setStatus(app, true, "scan failed: {s}", .{diag.message()});
                return;
            };
            prev.deinit();
            app.held = next;
            app.results.clearRetainingCapacity();
            app.results.appendSlice(app.gpa, next.results.items) catch {};
        } else {
            setStatus(app, true, "diff mode needs a baseline; press n for a new scan", .{});
            return;
        }
    } else {
        const snap = scan_mod.scanFirst(&app.proc, params, &diag) catch {
            setStatus(app, true, "scan failed: {s}", .{diag.message()});
            return;
        };
        if (app.held) |*h| h.deinit();
        app.held = snap;
        app.results.clearRetainingCapacity();
        app.results.appendSlice(app.gpa, snap.results.items) catch {};
    }
    app.result_sel = 0;
    app.result_off = 0;
    app.panel = .results;
    setStatus(app, false, "scan finished: {d} results in {d} ms", .{ app.results.items.len, util.nowMs() - started });
}

fn startScanBaseline(app: *App) void {
    var diag: Diag = .{};
    const params = scan_mod.ScanParams{
        .kind = app.scan_type,
        .mode = if (app.scan_mode.isDiff()) .exact else app.scan_mode,
        .value = if (app.scan_value_ok) app.scan_value else null,
        .max_results = 20000,
    };
    const snap = scan_mod.scanFirst(&app.proc, params, &diag) catch {
        setStatus(app, true, "baseline failed: {s}", .{diag.message()});
        return;
    };
    if (app.held) |*h| h.deinit();
    app.results.clearRetainingCapacity();
    app.results.appendSlice(app.gpa, snap.results.items) catch {};
    app.held = snap;
    app.panel = .results;
    setStatus(app, false, "baseline: {d} candidates; change the value and press r", .{app.results.items.len});
}

fn applyPatch(app: *App) void {
    const addr_text = std.mem.trimEnd(u8, app.pending_first[0..app.pending_first_len], " ");
    const bytes_text = std.mem.trimEnd(u8, app.input[0..app.input_len], " ");
    if (addr_text.len == 0 or bytes_text.len == 0) {
        setStatus(app, true, "patch needs an address and hex bytes", .{});
        return;
    }
    var diag: Diag = .{};
    const addr = util.parseAddr(addr_text) catch {
        setStatus(app, true, "invalid address: {s}", .{addr_text});
        return;
    };
    const bytes = util.parseHexBytes(app.gpa, bytes_text) catch {
        setStatus(app, true, "invalid hex bytes", .{});
        return;
    };
    defer app.gpa.free(bytes);
    var rec = patch_mod.patchMem(app.gpa, &app.proc, app.ctx.state_dir, addr, bytes, true, &diag) catch {
        setStatus(app, true, "patch failed: {s}", .{diag.message()});
        return;
    };
    rec.deinit(app.gpa);
    reloadMemPatches(app);
    setStatus(app, false, "patched {d} bytes at 0x{x}", .{ bytes.len, addr });
}

fn restorePatch(app: *App) void {
    if (app.patch_sel >= app.mem_patches.len) {
        setStatus(app, true, "no patch selected", .{});
        return;
    }
    const rec = app.mem_patches[app.patch_sel];
    var diag: Diag = .{};
    patch_mod.restoreMemPatch(app.gpa, &app.proc, app.ctx.state_dir, rec.address, &diag) catch {
        setStatus(app, true, "restore failed: {s}", .{diag.message()});
        return;
    };
    reloadMemPatches(app);
    setStatus(app, false, "restored 0x{x}", .{rec.address});
}

fn installHook(app: *App) void {
    const target_text = std.mem.trimEnd(u8, app.pending_first[0..app.pending_first_len], " ");
    const handler_text = std.mem.trimEnd(u8, app.input[0..app.input_len], " ");
    if (target_text.len == 0 or handler_text.len == 0) {
        setStatus(app, true, "hook needs target and handler addresses", .{});
        return;
    }
    var diag: Diag = .{};
    const target = util.parseAddr(target_text) catch {
        setStatus(app, true, "invalid target address", .{});
        return;
    };
    const handler = util.parseAddr(handler_text) catch {
        setStatus(app, true, "invalid handler address", .{});
        return;
    };
    app.proc.attachMain(&diag) catch {
        setStatus(app, true, "attach failed: {s}", .{diag.message()});
        return;
    };
    var rec = hook_mod.installInline(app.gpa, &app.proc, app.ctx.state_dir, target, .{ .addr = handler }, &diag) catch {
        app.proc.detachMain();
        setStatus(app, true, "hook failed: {s}", .{diag.message()});
        return;
    };
    const id = rec.id;
    rec.deinit(app.gpa);
    app.proc.detachMain();
    reloadHooks(app);
    setStatus(app, false, "hook {d} installed at 0x{x}", .{ id, target });
}

fn hookAction(app: *App, action: enum { enable, disable, remove }) void {
    if (app.hook_sel >= app.hooks.len) {
        setStatus(app, true, "no hook selected", .{});
        return;
    }
    const rec = app.hooks[app.hook_sel];
    var diag: Diag = .{};
    app.proc.attachMain(&diag) catch {
        setStatus(app, true, "attach failed: {s}", .{diag.message()});
        return;
    };
    defer app.proc.detachMain();
    const result = switch (action) {
        .enable => hook_mod.enableHook(app.gpa, &app.proc, app.ctx.state_dir, rec.id, &diag),
        .disable => hook_mod.disableHook(app.gpa, &app.proc, app.ctx.state_dir, rec.id, &diag),
        .remove => hook_mod.removeHook(app.gpa, &app.proc, app.ctx.state_dir, rec.id, &diag),
    };
    result catch {
        setStatus(app, true, "hook {d}: {s}", .{ rec.id, diag.message() });
        return;
    };
    reloadHooks(app);
    setStatus(app, false, "hook {d} {s}", .{ rec.id, @tagName(action) });
}

fn runInject(app: *App) void {
    const text = std.mem.trimEnd(u8, app.input[0..app.input_len], " ");
    if (text.len == 0) {
        setStatus(app, true, "inject needs hex shellcode or a path to a .so", .{});
        return;
    }
    var diag: Diag = .{};
    app.proc.attachMain(&diag) catch {
        setStatus(app, true, "attach failed: {s}", .{diag.message()});
        return;
    };
    defer app.proc.detachMain();
    const res = blk: {
        if (text[0] == '/') {
            break :blk inject_mod.injectSo(app.gpa, &app.proc, text, 10000, &diag);
        }
        const bytes = util.parseHexBytes(app.gpa, text) catch {
            setStatus(app, true, "invalid hex shellcode", .{});
            return;
        };
        defer app.gpa.free(bytes);
        break :blk inject_mod.injectShellcode(app.gpa, &app.proc, bytes, 10000, &diag);
    };
    const info = res catch {
        setStatus(app, true, "inject failed: {s}", .{diag.message()});
        return;
    };
    const line = std.fmt.bufPrint(&app.inject_log, "injected: {s} bytes={d} ret=0x{x} at {d} ms", .{
        if (info.method == .shellcode) "shellcode" else "dlopen",
        info.bytes_written,
        info.result,
        0,
    }) catch "";
    app.inject_log_len = line.len;
    setStatus(app, false, "inject complete: 0x{x}", .{info.result});
}

fn drawHeader(app: *App, cols: usize) void {
    appendRaw(app, BOLD);
    appendFmt(app, " retread {s}  pid {d}  ", .{ cli.VERSION, app.pid });
    appendRaw(app, RESET);
    var buf: [96]u8 = undefined;
    const comm = sanitize(&buf, app.proc_comm[0..app.proc_comm_len]);
    appendFmt(app, "{s}", .{comm});
    appendRaw(app, CLR);
    appendRaw(app, "\r\n");
    var i: usize = 0;
    while (i < 8) : (i += 1) {
        const p: Panel = @enumFromInt(i);
        if (p == app.panel) {
            appendRaw(app, REV);
            appendFmt(app, " {s} ", .{p.title()});
            appendRaw(app, RESET);
        } else {
            appendFmt(app, " {s} ", .{p.title()});
        }
    }
    _ = cols;
    appendRaw(app, "\r\n");
}

fn drawProcesses(app: *App, rows: usize, cols: usize) void {
    appendRaw(app, BOLD);
    appendRaw(app, " process list ");
    appendRaw(app, RESET);
    appendFmt(app, "filter: {s}", .{app.filter[0..app.filter_len]});
    appendRaw(app, CLR);
    appendRaw(app, "\r\n");

    const body = if (rows > 4) rows - 4 else 1;
    const count = filteredCount(app);
    if (app.proc_sel >= count and count > 0) app.proc_sel = count - 1;
    if (app.proc_sel < app.proc_off) app.proc_off = app.proc_sel;
    if (app.proc_sel >= app.proc_off + body) app.proc_off = app.proc_sel - body + 1;

    var drawn: usize = 0;
    var idx = app.proc_off;
    while (drawn < body) : (drawn += 1) {
        if (idx >= count) {
            appendRaw(app, CLR);
            appendRaw(app, "\r\n");
            idx += 1;
            continue;
        }
        const info = filteredAt(app, idx) orelse break;
        var buf: [192]u8 = undefined;
        const comm = sanitize(&buf, info.comm);
        var line_buf: [256]u8 = undefined;
        const line = std.fmt.bufPrint(&line_buf, "{d:>7} {s} {s}", .{ info.pid, comm, info.cmdline }) catch "";
        const clean = sanitize(&line_buf, line);
        if (idx == app.proc_sel) {
            appendPadRev(app, clean, cols);
        } else {
            appendPad(app, clean, cols);
        }
        appendRaw(app, "\r\n");
        idx += 1;
    }
}

fn drawRegions(app: *App, body: usize, cols: usize) void {
    if (app.region_sel >= app.regions.len and app.regions.len > 0) app.region_sel = app.regions.len - 1;
    if (app.region_sel < app.region_off) app.region_off = app.region_sel;
    if (app.region_sel >= app.region_off + body) app.region_off = app.region_sel - body + 1;
    var i = app.region_off;
    var drawn: usize = 0;
    while (drawn < body) : (drawn += 1) {
        if (i >= app.regions.len) {
            appendRaw(app, CLR);
            appendRaw(app, "\r\n");
            i += 1;
            continue;
        }
        const r = app.regions[i];
        var perm: [4]u8 = .{ '-', '-', '-', '-' };
        if (r.read) perm[0] = 'r';
        if (r.write) perm[1] = 'w';
        if (r.exec) perm[2] = 'x';
        if (r.private) perm[3] = 'p';
        var line_buf: [256]u8 = undefined;
        const line = std.fmt.bufPrint(&line_buf, "0x{x:0>12} 0x{x:0>12} {d:>10} {s} {s}", .{ r.start, r.end, r.size(), perm, r.path }) catch "";
        const clean = sanitize(&line_buf, line);
        if (i == app.region_sel) appendPadRev(app, clean, cols) else appendPad(app, clean, cols);
        appendRaw(app, "\r\n");
        i += 1;
    }
}

fn drawScan(app: *App, body: usize, cols: usize) void {
    _ = cols;
    var lines: usize = 0;
    appendFmt(app, "type:  {s}   (t cycles){s}\r\n", .{ app.scan_type.name(), CLR });
    lines += 1;
    appendFmt(app, "mode:  {s}   (m cycles){s}\r\n", .{ app.scan_mode.name(), CLR });
    lines += 1;
    if (app.scan_value_ok) {
        var buf: [96]u8 = undefined;
        const text = value_mod.formatValueAlloc(app.gpa, &app.scan_value, undefined) catch "?";
        defer app.gpa.free(text);
        appendFmt(app, "value: {s}   (v edits){s}\r\n", .{ sanitize(&buf, text), CLR });
    } else {
        appendFmt(app, "value: (unset)   (v edits){s}\r\n", .{CLR});
    }
    lines += 1;
    if (app.scan_value2_ok) {
        const text = value_mod.formatValueAlloc(app.gpa, &app.scan_value2, undefined) catch "?";
        defer app.gpa.free(text);
        appendFmt(app, "value2: {s}\r\n", .{text});
        lines += 1;
    }
    appendFmt(app, "baseline: {s}\r\n", .{if (app.held != null) "held in memory" else "none"});
    lines += 1;
    appendFmt(app, "{s}enter runs the scan, n starts a fresh baseline, r rescans diff modes{s}\r\n", .{ DIM, RESET });
    lines += 1;
    if (app.held) |*h| {
        var i: usize = 0;
        while (i + lines + 1 < body and i < h.results.items.len and i < 12) : (i += 1) {
            const r = h.results.items[i];
            var buf: [48]u8 = undefined;
            const text = value_mod.formatValueAlloc(app.gpa, &r.value, undefined) catch "?";
            defer app.gpa.free(text);
            appendFmt(app, "  0x{x} = {s}{s}\r\n", .{ r.address, sanitize(&buf, text), CLR });
        }
    }
}

fn drawResults(app: *App, body: usize, cols: usize) void {
    const total = app.results.items.len;
    if (app.result_sel >= total and total > 0) app.result_sel = total - 1;
    if (app.result_sel < app.result_off) app.result_off = app.result_sel;
    if (app.result_sel >= app.result_off + body) app.result_off = app.result_sel - body + 1;
    var i = app.result_off;
    var drawn: usize = 0;
    while (drawn < body) : (drawn += 1) {
        if (i >= total) {
            appendRaw(app, CLR);
            appendRaw(app, "\r\n");
            i += 1;
            continue;
        }
        const r = app.results.items[i];
        var text_buf: [96]u8 = undefined;
        const text = value_mod.formatValueAlloc(app.gpa, &r.value, undefined) catch "?";
        defer app.gpa.free(text);
        const prev = value_mod.formatValueAlloc(app.gpa, &r.previous, undefined) catch null;
        defer if (prev) |p| app.gpa.free(p);
        var line_buf: [192]u8 = undefined;
        const line = std.fmt.bufPrint(&line_buf, "0x{x:0>12}  {s}  (was {s})", .{ r.address, text, prev orelse "?" }) catch "";
        const clean = sanitize(&text_buf, line);
        if (i == app.result_sel) appendPadRev(app, clean, cols) else appendPad(app, clean, cols);
        appendRaw(app, "\r\n");
        i += 1;
    }
}

fn drawWatches(app: *App, body: usize, cols: usize) void {
    const total = app.watches.items.len;
    if (app.watch_sel >= total and total > 0) app.watch_sel = total - 1;
    if (app.watch_sel < app.watch_off) app.watch_off = app.watch_sel;
    if (app.watch_sel >= app.watch_off + body) app.watch_off = app.watch_sel - body + 1;
    var i = app.watch_off;
    var drawn: usize = 0;
    while (drawn < body) : (drawn += 1) {
        if (i >= total) {
            appendRaw(app, CLR);
            appendRaw(app, "\r\n");
            i += 1;
            continue;
        }
        const w = app.watches.items[i];
        var val_buf: [96]u8 = undefined;
        const val = readValueText(app, w.addr, w.kind, &val_buf);
        var line_buf: [192]u8 = undefined;
        const line = std.fmt.bufPrint(&line_buf, "0x{x:0>12} {s:4} {s:>16} {s}", .{
            w.addr,
            w.kind.name(),
            if (w.frozen) "frozen" else "      ",
            val,
        }) catch "";
        const clean = sanitize(&val_buf, line);
        if (i == app.watch_sel) appendPadRev(app, clean, cols) else appendPad(app, clean, cols);
        appendRaw(app, "\r\n");
        i += 1;
    }
}

fn hexdump(app: *App, body: usize) void {
    const base = app.hex_addr & ~@as(u64, 15);
    const rows_available = if (body > 2) body - 2 else 1;
    app.hex_max_row = if (rows_available > 0) rows_available - 1 else 0;
    if (app.hex_row > app.hex_max_row) app.hex_row = app.hex_max_row;
    appendFmt(app, "0x{x:0>12}{s}\r\n", .{ base, CLR });
    var row: usize = 0;
    while (row < rows_available) : (row += 1) {
        const addr = base + @as(u64, @intCast(row)) * 16;
        var buf: [16]u8 = @splat(0);
        var diag: Diag = .{};
        const ok = blk: {
            app.proc.readMem(addr, &buf, &diag) catch break :blk false;
            break :blk true;
        };
        var hex_buf: [64]u8 = undefined;
        const hex = if (ok) util.formatHexBuf(&hex_buf, &buf) else "unreadable";
        var ascii: [16]u8 = undefined;
        for (buf, 0..) |b, k| ascii[k] = if (b >= 0x20 and b < 0x7f) b else '.';
        var line_buf: [160]u8 = undefined;
        const line = std.fmt.bufPrint(&line_buf, "0x{x:0>12}  {s:<47}  |{s}|{s}", .{
            addr,
            if (ok) hex else "unreadable",
            if (ok) @as([]const u8, &ascii) else "................",
            if (app.watches.items.len > 0) "" else "",
        }) catch "";
        if (row == app.hex_row) appendPadRev(app, line, line.len) else appendRaw(app, line);
        appendRaw(app, CLR);
        appendRaw(app, "\r\n");
    }
}

fn drawPatches(app: *App, body: usize, cols: usize) void {
    const total = app.mem_patches.len;
    if (total == 0) {
        appendFmt(app, "no memory patches recorded for pid {d}   (n creates one){s}\r\n", .{ app.pid, CLR });
        return;
    }
    var i = app.patch_off;
    var drawn: usize = 0;
    while (drawn < body and i < total) : (drawn += 1) {
        const rec = app.mem_patches[i];
        var line_buf: [192]u8 = undefined;
        const line = std.fmt.bufPrint(&line_buf, "{d:>4} 0x{x:0>12} {s} -> {s} {s}", .{
            rec.id,
            rec.address,
            rec.original_hex,
            rec.patched_hex,
            if (rec.active) "active" else "inactive",
        }) catch "";
        const clean = sanitize(&line_buf, line);
        if (i == app.patch_sel) appendPadRev(app, clean, cols) else appendPad(app, clean, cols);
        appendRaw(app, "\r\n");
        i += 1;
    }
}

fn drawHooks(app: *App, body: usize, cols: usize) void {
    const total = app.hooks.len;
    if (total == 0) {
        appendFmt(app, "no hooks recorded for pid {d}   (n installs an inline hook){s}\r\n", .{ app.pid, CLR });
        return;
    }
    var i = app.hook_off;
    var drawn: usize = 0;
    while (drawn < body and i < total) : (drawn += 1) {
        const rec = app.hooks[i];
        var line_buf: [224]u8 = undefined;
        const line = std.fmt.bufPrint(&line_buf, "{d:>4} {s:<6} target=0x{x} handler=0x{x} {s}", .{
            rec.id,
            @tagName(rec.kind),
            rec.target,
            rec.handler,
            if (rec.enabled) "enabled" else "disabled",
        }) catch "";
        const clean = sanitize(&line_buf, line);
        if (i == app.hook_sel) appendPadRev(app, clean, cols) else appendPad(app, clean, cols);
        appendRaw(app, "\r\n");
        i += 1;
    }
}

fn drawInject(app: *App, body: usize) void {
    _ = body;
    appendFmt(app, "enter hex shellcode or an absolute path to a .so, then press i{s}\r\n", .{CLR});
    if (app.inject_log_len > 0) {
        appendFmt(app, "{s}\r\n", .{app.inject_log[0..app.inject_log_len]});
    }
}

fn drawHelp(app: *App, rows: usize, cols: usize) void {
    const lines = [_][]const u8{
        "retread keys",
        "",
        "Tab / Shift-Tab   next or previous panel",
        "F1 or ?           toggle this help",
        "q or Ctrl-C       quit and restore state",
        "",
        "processes         type to filter, Enter to select, Esc to clear",
        "regions           Enter opens the hex view at the region start",
        "scan              t type, m mode, v value, Enter run, n baseline",
        "results           a watch, Enter hex view, g goto, w next panel",
        "addresses         f freeze, u unfreeze, x remove watch",
        "hex               arrows move, PgUp/PgDn jump, g goto address",
        "patch             n new patch, x restore selected",
        "hooks             n inline hook, d disable, e enable, x remove",
        "inject            i inject the typed shellcode or library path",
    };
    var box_w: usize = 0;
    for (lines) |l| box_w = @max(box_w, l.len);
    box_w = @min(box_w + 4, cols);
    const box_h = @min(lines.len + 2, rows - 2);
    var r: usize = 0;
    while (r < box_h) : (r += 1) {
        appendRaw(app, REV);
        var c: usize = 0;
        while (c < box_w) : (c += 1) {
            if (r == 0 or r == box_h - 1) {
                appendRaw(app, " ");
            } else if (c < 2 or c + 2 >= box_w) {
                appendRaw(app, " ");
            } else if (r - 1 < lines.len and c >= 2) {
                const li = r - 1;
                const ci = c - 2;
                if (ci < lines[li].len) {
                    var one: [1]u8 = .{lines[li][ci]};
                    appendRaw(app, &one);
                } else {
                    appendRaw(app, " ");
                }
            } else {
                appendRaw(app, " ");
            }
        }
        appendRaw(app, RESET);
        appendRaw(app, CLR);
        appendRaw(app, "\r\n");
    }
}

fn drawStatus(app: *App, cols: usize) void {
    if (app.input_mode != .none) {
        const label: []const u8 = switch (app.input_mode) {
            .filter => "filter",
            .scan_value => "scan value",
            .scan_value2 => "scan value2",
            .watch_value => "freeze value",
            .patch_addr => "patch address",
            .patch_bytes => "patch bytes",
            .hook_target => "hook target",
            .hook_handler => "hook handler",
            .inject_spec => "inject",
            .goto_addr => "goto",
            .none => "",
        };
        appendRaw(app, BOLD);
        appendFmt(app, "{s}: ", .{label});
        appendRaw(app, RESET);
        appendFmt(app, "{s}", .{app.input[0..app.input_len]});
        appendRaw(app, CLR);
        appendRaw(app, "\r\n");
        return;
    }
    const text = app.status[0..app.status_len];
    if (app.status_error) appendRaw(app, "\x1b[31m");
    appendPad(app, text, cols);
    appendRaw(app, RESET);
    appendRaw(app, CLR);
    appendRaw(app, "\r\n");
}

fn drawFooter(app: *App, cols: usize) void {
    const hint = switch (app.panel) {
        .regions => "Enter hex  Tab next  r reload  q quit  F1 help",
        .scan => "Enter scan  n baseline  t type  m mode  v value  q quit",
        .results => "a watch  Enter hex  g goto  Tab next  q quit",
        .addresses => "f freeze  u unfreeze  x remove  Enter hex  q quit",
        .hex => "arrows move  PgUp/PgDn jump  g goto  Tab next  q quit",
        .patch => "n new  x restore  r reload  Tab next  q quit",
        .hooks => "n install  d disable  e enable  x remove  r reload",
        .inject => "i inject  Tab next  q quit",
    };
    appendRaw(app, DIM);
    appendPad(app, hint, cols);
    appendRaw(app, RESET);
    appendRaw(app, CLR);
}

fn draw(app: *App) void {
    const size = app.term.size();
    const rows: usize = size.rows;
    const cols: usize = size.cols;
    app.frame.clearRetainingCapacity();
    appendRaw(app, "\x1b[H");
    if (app.screen == .processes) {
        drawProcesses(app, rows - 1, cols);
        drawStatus(app, cols);
    } else {
        drawHeader(app, cols);
        if (app.help) {
            drawHelp(app, rows - 3, cols);
            if (rows > 4) {
                var i: usize = 0;
                while (i < rows - 3 - @min(16, rows - 3)) : (i += 1) {
                    appendRaw(app, CLR);
                    appendRaw(app, "\r\n");
                }
            }
        } else {
            const body = if (rows > 4) rows - 4 else 1;
            switch (app.panel) {
                .regions => drawRegions(app, body, cols),
                .scan => drawScan(app, body, cols),
                .results => drawResults(app, body, cols),
                .addresses => drawWatches(app, body, cols),
                .hex => hexdump(app, body),
                .patch => drawPatches(app, body, cols),
                .hooks => drawHooks(app, body, cols),
                .inject => drawInject(app, body),
            }
            app.frame_no += 1;
        }
        drawStatus(app, cols);
        drawFooter(app, cols);
    }
    util.writeAll(1, app.frame.items) catch {};
}

fn parseKey(buf: []const u8) struct { key: ?Key, used: usize } {
    if (buf.len == 0) return .{ .key = null, .used = 0 };
    const b = buf[0];
    if (b != 0x1b) {
        const key: Key = switch (b) {
            '\r', '\n' => .enter,
            '\t' => .tab,
            0x7f, 0x08 => .backspace,
            0x03 => .{ .char = 'q' },
            0x0c => .{ .char = 'L' },
            else => .{ .char = b },
        };
        return .{ .key = key, .used = 1 };
    }
    if (buf.len == 1) return .{ .key = .esc, .used = 1 };
    if (buf[1] == '[') {
        if (buf.len < 3) return .{ .key = null, .used = 0 };
        const c = buf[2];
        return switch (c) {
            'A' => .{ .key = .up, .used = 3 },
            'B' => .{ .key = .down, .used = 3 },
            'C' => .{ .key = .right, .used = 3 },
            'D' => .{ .key = .left, .used = 3 },
            'H' => .{ .key = .home, .used = 3 },
            'F' => .{ .key = .end, .used = 3 },
            'Z' => .{ .key = .backtab, .used = 3 },
            '1' => blk: {
                if (buf.len >= 4 and buf[3] == '~') break :blk .{ .key = .home, .used = 4 };
                if (buf.len >= 5 and buf[4] == '~') break :blk .{ .key = .f1, .used = 5 };
                break :blk .{ .key = null, .used = 0 };
            },
            '2' => blk: {
                if (buf.len >= 4 and buf[3] == '~') break :blk .{ .key = null, .used = 4 };
                break :blk .{ .key = null, .used = 0 };
            },
            '3' => if (buf.len >= 4 and buf[3] == '~') .{ .key = null, .used = 4 } else .{ .key = null, .used = 0 },
            '4' => if (buf.len >= 4 and buf[3] == '~') .{ .key = .end, .used = 4 } else .{ .key = null, .used = 0 },
            '5' => if (buf.len >= 4 and buf[3] == '~') .{ .key = .pgup, .used = 4 } else .{ .key = null, .used = 0 },
            '6' => if (buf.len >= 4 and buf[3] == '~') .{ .key = .pgdn, .used = 4 } else .{ .key = null, .used = 0 },
            else => .{ .key = null, .used = 3 },
        };
    }
    if (buf[1] == 'O') {
        if (buf.len < 3) return .{ .key = null, .used = 0 };
        return switch (buf[2]) {
            'P' => .{ .key = .f1, .used = 3 },
            'A' => .{ .key = .up, .used = 3 },
            'B' => .{ .key = .down, .used = 3 },
            'C' => .{ .key = .right, .used = 3 },
            'D' => .{ .key = .left, .used = 3 },
            'H' => .{ .key = .home, .used = 3 },
            'F' => .{ .key = .end, .used = 3 },
            else => .{ .key = null, .used = 3 },
        };
    }
    return .{ .key = .esc, .used = 1 };
}

fn readKey(app: *App) ?Key {
    var buf: [64]u8 = undefined;
    var fds = [_]std.posix.pollfd{.{ .fd = 0, .events = std.posix.POLL.IN, .revents = 0 }};
    const ready = std.posix.poll(&fds, POLL_TIMEOUT_MS) catch return null;
    if (ready == 0) return null;
    const n = util.readFd(0, &buf) catch return null;
    if (n == 0) return .{ .char = 'q' };
    const res = parseKey(buf[0..n]);
    if (res.key) |k| {
        _ = k;
        if (res.used < n) {
            const rest = @min(n - res.used, app.pending_first.len);
            @memcpy(app.pending_first[0..rest], buf[res.used .. res.used + rest]);
            app.pending_first_len = rest;
        }
        return res.key;
    }
    return null;
}

fn beginInput(app: *App, mode: InputMode, initial: []const u8) void {
    app.input_mode = mode;
    const n = @min(initial.len, app.input.len);
    @memcpy(app.input[0..n], initial[0..n]);
    app.input_len = n;
}

fn commitInput(app: *App) void {
    const mode = app.input_mode;
    app.input_mode = .none;
    const text = std.mem.trimEnd(u8, app.input[0..app.input_len], " ");
    switch (mode) {
        .filter => {
            const n = @min(text.len, app.filter.len);
            @memcpy(app.filter[0..n], text[0..n]);
            app.filter_len = n;
            app.proc_sel = 0;
            app.proc_off = 0;
        },
        .scan_value, .scan_value2 => {
            if (text.len == 0) return;
            var diag: Diag = .{};
            const v = value_mod.parseValue(app.scan_type, text, &diag) catch {
                setStatus(app, true, "invalid {s} value: {s}", .{ app.scan_type.name(), text });
                return;
            };
            if (mode == .scan_value) {
                app.scan_value = v;
                app.scan_value_ok = true;
            } else {
                app.scan_value2 = v;
                app.scan_value2_ok = true;
            }
        },
        .watch_value => {
            if (app.watch_sel >= app.watches.items.len) return;
            var diag: Diag = .{};
            const v = value_mod.parseValue(app.watches.items[app.watch_sel].kind, text, &diag) catch {
                setStatus(app, true, "invalid value: {s}", .{text});
                return;
            };
            app.watches.items[app.watch_sel].value = v;
            app.watches.items[app.watch_sel].frozen = true;
            setStatus(app, false, "freezing 0x{x}", .{app.watches.items[app.watch_sel].addr});
        },
        .patch_addr => {
            const n = @min(text.len, app.pending_first.len);
            @memcpy(app.pending_first[0..n], text[0..n]);
            app.pending_first_len = n;
            beginInput(app, .patch_bytes, "");
        },
        .patch_bytes => applyPatch(app),
        .hook_target => {
            const n = @min(text.len, app.pending_first.len);
            @memcpy(app.pending_first[0..n], text[0..n]);
            app.pending_first_len = n;
            beginInput(app, .hook_handler, "");
        },
        .hook_handler => installHook(app),
        .inject_spec => {
            const n = @min(text.len, app.input.len);
            @memcpy(app.input[0..n], text[0..n]);
            app.input_len = n;
            runInject(app);
        },
        .goto_addr => {
            const addr = util.parseAddr(text) catch {
                setStatus(app, true, "invalid address: {s}", .{text});
                return;
            };
            app.hex_addr = addr;
            app.hex_row = 0;
            app.panel = .hex;
        },
        .none => {},
    }
}

fn handleInputKey(app: *App, key: Key) void {
    switch (key) {
        .char => |c| {
            if (c == 'q' and app.input_mode != .filter) {
                app.input_mode = .none;
                return;
            }
            if (app.input_len < app.input.len) {
                app.input[app.input_len] = c;
                app.input_len += 1;
            }
        },
        .backspace => {
            if (app.input_len > 0) app.input_len -= 1;
        },
        .enter => commitInput(app),
        .esc => {
            app.input_mode = .none;
        },
        else => {},
    }
}

fn stepHex(app: *App, delta: i64) void {
    const next = @as(i128, @intCast(app.hex_addr)) + delta;
    app.hex_addr = if (next < 0) 0 else @intCast(next);
}

fn firstScanValueKind(app: *App) void {
    if (app.scan_type.isNumeric()) {
        if (app.scan_mode == .between) {
            app.scan_value_ok = false;
            app.scan_value2_ok = false;
        }
    }
}

fn handleMainKey(app: *App, key: Key) void {
    const rows = app.term.size().rows;
    const page: usize = if (rows > 6) rows - 6 else 4;
    switch (key) {
        .char => |c| {
            switch (c) {
                'q' => app.quit = true,
                '?' => app.help = !app.help,
                'L' => {},
                't' => {
                    app.panel = .scan;
                    app.scan_type = @enumFromInt((@intFromEnum(app.scan_type) + 1) % @typeInfo(ValueType).@"enum".field_names.len);
                },
                'm' => {
                    app.panel = .scan;
                    app.scan_mode = @enumFromInt((@intFromEnum(app.scan_mode) + 1) % @typeInfo(ScanMode).@"enum".field_names.len);
                    app.scan_value_ok = false;
                    app.scan_value2_ok = false;
                },
                'v' => {
                    app.panel = .scan;
                    beginInput(app, .scan_value, "");
                },
                'n' => switch (app.panel) {
                    .patch => beginInput(app, .patch_addr, ""),
                    .hooks => beginInput(app, .hook_target, ""),
                    .scan, .results => startScanBaseline(app),
                    else => {},
                },
                'i' => {
                    app.panel = .inject;
                    beginInput(app, .inject_spec, "");
                },
                'a' => switch (app.panel) {
                    .results => if (app.result_sel < app.results.items.len) {
                        const r = app.results.items[app.result_sel];
                        addWatch(app, r.address, r.value.kind);
                    },
                    .hex => addWatch(app, app.hex_addr, app.scan_type),
                    else => {},
                },
                'f' => {
                    app.panel = .addresses;
                    if (app.watch_sel < app.watches.items.len) {
                        app.watches.items[app.watch_sel].frozen = true;
                        if (app.watches.items[app.watch_sel].value.kind != app.watches.items[app.watch_sel].kind) {
                            app.watches.items[app.watch_sel].value.kind = app.watches.items[app.watch_sel].kind;
                        }
                        beginInput(app, .watch_value, "");
                    } else {
                        setStatus(app, true, "no watch selected", .{});
                    }
                },
                'u' => {
                    if (app.watch_sel < app.watches.items.len) {
                        app.watches.items[app.watch_sel].frozen = false;
                        setStatus(app, false, "unfroze 0x{x}", .{app.watches.items[app.watch_sel].addr});
                    }
                },
                'x' => switch (app.panel) {
                    .addresses => {
                        if (app.watch_sel < app.watches.items.len) {
                            _ = app.watches.orderedRemove(app.watch_sel);
                        }
                    },
                    .patch => restorePatch(app),
                    .hooks => hookAction(app, .remove),
                    else => {},
                },
                'd' => if (app.panel == .hooks) hookAction(app, .disable),
                'e' => if (app.panel == .hooks) hookAction(app, .enable),
                'r' => switch (app.panel) {
                    .regions => reloadRegions(app),
                    .patch => reloadMemPatches(app),
                    .hooks => reloadHooks(app),
                    .scan, .results => runScan(app),
                    else => {},
                },
                'g' => beginInput(app, .goto_addr, ""),
                else => {},
            }
        },
        .tab => app.panel = app.panel.next(),
        .backtab => app.panel = app.panel.prev(),
        .f1 => app.help = !app.help,
        .esc => app.help = false,
        .up => switch (app.panel) {
            .regions => if (app.region_sel > 0) {
                app.region_sel -= 1;
            },
            .results => if (app.result_sel > 0) {
                app.result_sel -= 1;
            },
            .addresses => if (app.watch_sel > 0) {
                app.watch_sel -= 1;
            },
            .patch => if (app.patch_sel > 0) {
                app.patch_sel -= 1;
            },
            .hooks => if (app.hook_sel > 0) {
                app.hook_sel -= 1;
            },
            .hex => if (app.hex_row > 0) {
                app.hex_row -= 1;
                stepHex(app, -16);
            },
            else => {},
        },
        .down => switch (app.panel) {
            .regions => if (app.region_sel + 1 < app.regions.len) {
                app.region_sel += 1;
            },
            .results => if (app.result_sel + 1 < app.results.items.len) {
                app.result_sel += 1;
            },
            .addresses => if (app.watch_sel + 1 < app.watches.items.len) {
                app.watch_sel += 1;
            },
            .patch => if (app.patch_sel + 1 < app.mem_patches.len) {
                app.patch_sel += 1;
            },
            .hooks => if (app.hook_sel + 1 < app.hooks.len) {
                app.hook_sel += 1;
            },
            .hex => {
                if (app.hex_row < app.hex_max_row) app.hex_row += 1;
                stepHex(app, 16);
            },
            else => {},
        },
        .pgup => switch (app.panel) {
            .regions => app.region_sel = app.region_sel -| page,
            .results => app.result_sel = app.result_sel -| page,
            .addresses => app.watch_sel = app.watch_sel -| page,
            .patch => app.patch_sel = app.patch_sel -| page,
            .hooks => app.hook_sel = app.hook_sel -| page,
            .hex => stepHex(app, -@as(i64, @intCast(page * 16))),
            else => {},
        },
        .pgdn => switch (app.panel) {
            .regions => {
                if (app.regions.len > 0) app.region_sel = @min(app.region_sel + page, app.regions.len - 1);
            },
            .results => {
                if (app.results.items.len > 0) app.result_sel = @min(app.result_sel + page, app.results.items.len - 1);
            },
            .addresses => {
                if (app.watches.items.len > 0) app.watch_sel = @min(app.watch_sel + page, app.watches.items.len - 1);
            },
            .patch => {
                if (app.mem_patches.len > 0) app.patch_sel = @min(app.patch_sel + page, app.mem_patches.len - 1);
            },
            .hooks => {
                if (app.hooks.len > 0) app.hook_sel = @min(app.hook_sel + page, app.hooks.len - 1);
            },
            .hex => stepHex(app, @intCast(page * 16)),
            else => {},
        },
        .left => if (app.panel == .hex) stepHex(app, -1),
        .right => if (app.panel == .hex) stepHex(app, 1),
        .home => if (app.panel == .hex) {
            app.hex_addr = 0;
            app.hex_row = 0;
        },
        .end => if (app.panel == .hex) stepHex(app, 0x1000),
        .enter => switch (app.panel) {
            .regions => {
                if (app.region_sel < app.regions.len) {
                    app.hex_addr = app.regions[app.region_sel].start;
                    app.hex_row = 0;
                    app.panel = .hex;
                }
            },
            .scan => {
                if (app.scan_mode.isDiff() and app.held == null) {
                    startScanBaseline(app);
                } else if (!app.scan_value_ok and app.scan_mode.needsValue()) {
                    beginInput(app, .scan_value, "");
                } else {
                    runScan(app);
                }
            },
            .results => {
                if (app.result_sel < app.results.items.len) {
                    app.hex_addr = app.results.items[app.result_sel].address;
                    app.hex_row = 0;
                    app.panel = .hex;
                }
            },
            .addresses => {
                if (app.watch_sel < app.watches.items.len) {
                    app.hex_addr = app.watches.items[app.watch_sel].addr;
                    app.hex_row = 0;
                    app.panel = .hex;
                }
            },
            else => {},
        },
        .backspace => {},
    }
}

fn handleProcessKey(app: *App, key: Key) void {
    const count = filteredCount(app);
    switch (key) {
        .char => |c| {
            if (c == 'q') {
                app.quit = true;
                return;
            }
            if (c == '?') {
                app.help = !app.help;
                return;
            }
            if (c == '/') {
                beginInput(app, .filter, app.filter[0..app.filter_len]);
                return;
            }
            if (c == 'r') {
                loadProcs(app);
                return;
            }
            if (app.input_mode == .none) {
                if (app.input_len < app.filter.len) {
                    app.filter[app.input_len] = c;
                    app.input_len += 1;
                    app.filter_len = app.input_len;
                    app.proc_sel = 0;
                }
            }
        },
        .backspace => {
            if (app.filter_len > 0) {
                app.filter_len -= 1;
                app.proc_sel = 0;
            }
        },
        .up => if (app.proc_sel > 0) {
            app.proc_sel -= 1;
        },
        .down => if (app.proc_sel + 1 < count) {
            app.proc_sel += 1;
        },
        .pgup => app.proc_sel = app.proc_sel -| @as(usize, 10),
        .pgdn => {
            if (count > 0) app.proc_sel = @min(app.proc_sel + 10, count - 1);
        },
        .enter => {
            if (filteredAt(app, app.proc_sel)) |info| selectProcess(app, info);
        },
        .esc => {
            app.filter_len = 0;
            app.proc_sel = 0;
        },
        .tab, .backtab, .left, .right, .home, .end => {},
        .f1 => app.help = !app.help,
    }
}

fn freezeTick(app: *App) void {
    if (app.pid <= 0) return;
    if (app.screen != .main) return;
    var diag: Diag = .{};
    for (app.watches.items) |*w| {
        if (!w.frozen) continue;
        app.proc.writeMem(w.addr, w.value.slice(), &diag) catch {
            app.freeze_errors += 1;
            continue;
        };
    }
}

fn cleanup(app: *App) void {
    if (app.pid > 0) {
        var diag: Diag = .{};
        for (app.hooks) |h| {
            hook_mod.removeHook(app.gpa, &app.proc, app.ctx.state_dir, h.id, &diag) catch {};
        }
        state_mod.freeHooks(app.gpa, app.hooks);
        app.hooks = &.{};
        for (app.mem_patches) |p| {
            patch_mod.restoreMemPatch(app.gpa, &app.proc, app.ctx.state_dir, p.address, &diag) catch {};
        }
        state_mod.freeMemPatches(app.gpa, app.mem_patches);
        app.mem_patches = &.{};
        app.proc.deinit();
    }
}

pub fn run(ctx: *cli.Context, pid: ?i32, diag: *Diag) Error!void {
    if (pid != null and pid.? <= 0) return diag.fail(.usage, "invalid pid", .{});
    var term = try os.Terminal.enter(diag);
    var app = App{
        .gpa = ctx.gpa,
        .ctx = ctx,
        .term = term,
        .proc = os.openProcess(ctx.gpa, 0),
    };
    defer {
        cleanup(&app);
        if (app.held) |*h| h.deinit();
        if (app.procs.len > 0) os.freeProcessInfos(app.gpa, app.procs);
        if (app.regions.len > 0) os.freeRegions(app.gpa, app.regions);
        app.results.deinit(app.gpa);
        app.watches.deinit(app.gpa);
        app.frame.deinit(app.gpa);
        term.leave();
    }

    if (pid) |p| {
        var info_diag: Diag = .{};
        if (os.readProcessInfo(ctx.gpa, p, &info_diag)) |info_value| {
            var info = info_value;
            selectProcess(&app, info);
            info.deinit(ctx.gpa);
        } else |_| {
            const info: os.ProcessInfo = .{ .pid = p, .ppid = 0, .uid = 0, .gid = 0, .comm = &.{}, .cmdline = &.{} };
            selectProcess(&app, info);
            setStatus(&app, true, "cannot read /proc/{d}: process is not running or not visible", .{p});
            app.screen = .main;
        }
    } else {
        loadProcs(&app);
        setStatus(&app, false, "select a process with the arrows, Enter to open", .{});
    }

    while (!app.quit) {
        if (signals.isInterrupted()) break;
        const now = util.nowMs();
        if (now - app.last_freeze_ms >= FREEZE_INTERVAL_MS) {
            freezeTick(&app);
            app.last_freeze_ms = now;
        }
        if (app.pending_first_len == 0) {
            draw(&app);
        }
        if (app.pending_first_len > 0) {
            const res = parseKey(app.pending_first[0..app.pending_first_len]);
            if (res.key) |k| {
                const used = res.used;
                const rest_len = app.pending_first_len - used;
                std.mem.copyForwards(u8, app.pending_first[0..rest_len], app.pending_first[used..app.pending_first_len]);
                app.pending_first_len = rest_len;
                if (app.input_mode != .none) handleInputKey(&app, k) else if (app.screen == .processes) handleProcessKey(&app, k) else handleMainKey(&app, k);
                continue;
            }
        }
        const key = readKey(&app) orelse continue;
        if (app.input_mode != .none) {
            handleInputKey(&app, key);
        } else if (app.screen == .processes) {
            handleProcessKey(&app, key);
        } else {
            handleMainKey(&app, key);
        }
    }
    if (app.freeze_errors > 0) {
        util.writeAll(2, "retread: freeze writes failed for some addresses\n") catch {};
    }
}

test "key parsing" {
    const r1 = parseKey("\x1b[A");
    try std.testing.expect(r1.key != null);
    try std.testing.expectEqual(@as(usize, 3), r1.used);
    const r2 = parseKey("q");
    try std.testing.expectEqual(@as(u8, 'q'), r2.key.?.char);
    const r3 = parseKey("\x1b[6~");
    try std.testing.expectEqual(Key.pgdn, r3.key.?);
}
