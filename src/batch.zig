const std = @import("std");
const err = @import("err.zig");
const util = @import("util.zig");
const signals = @import("signals.zig");
const cli = @import("cli.zig");

pub const Allocator = std.mem.Allocator;
pub const Error = err.Error;
pub const Diag = err.Diag;

const OnError = enum { stop, continue_ };

const State = struct {
    gpa: Allocator,
    ctx: *cli.Context,
    vars: std.StringHashMap([]u8),
    stack: std.ArrayList([]u8),
    last_code: u8 = 0,
    include_depth: usize = 0,
    stop: bool = false,
};

fn freeTokens(gpa: Allocator, tokens: *std.ArrayList([]u8)) void {
    for (tokens.items) |t| gpa.free(t);
    tokens.deinit(gpa);
}

fn appendEscaped(list: *std.ArrayList(u8), gpa: Allocator, ch: u8) Error!void {
    switch (ch) {
        'n' => list.append(gpa, '\n') catch return error.OutOfMemory,
        't' => list.append(gpa, '\t') catch return error.OutOfMemory,
        'r' => list.append(gpa, '\r') catch return error.OutOfMemory,
        '\\' => list.append(gpa, '\\') catch return error.OutOfMemory,
        '"' => list.append(gpa, '"') catch return error.OutOfMemory,
        '\'' => list.append(gpa, '\'') catch return error.OutOfMemory,
        else => list.append(gpa, ch) catch return error.OutOfMemory,
    }
}

fn lookupVar(state: *State, name: []const u8) ?[]const u8 {
    if (state.vars.get(name)) |v| return v;
    if (std.mem.eql(u8, name, "?")) {
        // Handled by caller via last_code; returned null here.
        return null;
    }
    return null;
}

fn appendVarValue(state: *State, name: []const u8, cur: *std.ArrayList(u8), last_code: u8, diag: *Diag) Error!void {
    if (state.vars.get(name)) |v| {
        cur.appendSlice(state.gpa, v) catch return error.OutOfMemory;
        return;
    }
    if (std.mem.eql(u8, name, "?")) {
        var buf: [16]u8 = undefined;
        const s = std.fmt.bufPrint(&buf, "{d}", .{last_code}) catch unreachable;
        cur.appendSlice(state.gpa, s) catch return error.OutOfMemory;
        return;
    }
    if (std.mem.eql(u8, name, "PID")) {
        if (state.ctx.default_pid) |pid| {
            var buf: [32]u8 = undefined;
            const s = std.fmt.bufPrint(&buf, "{d}", .{pid}) catch unreachable;
            cur.appendSlice(state.gpa, s) catch return error.OutOfMemory;
        } else {
            return diag.fail(.batch, "variable $PID is not set; use attach first", .{});
        }
        return;
    }
    _ = lookupVar(state, name);
}

fn lexLine(state: *State, line: []const u8, last_code: u8, diag: *Diag) Error!std.ArrayList([]u8) {
    var tokens: std.ArrayList([]u8) = .empty;
    errdefer freeTokens(state.gpa, &tokens);
    var cur: std.ArrayList(u8) = .empty;
    defer cur.deinit(state.gpa);
    var in_token = false;
    var quote: u8 = 0;
    var i: usize = 0;
    while (i < line.len) : (i += 1) {
        const ch = line[i];
        if (quote == '\'') {
            if (ch == '\'') {
                quote = 0;
            } else {
                cur.append(state.gpa, ch) catch return error.OutOfMemory;
            }
            continue;
        }
        if (quote == '"') {
            if (ch == '"') {
                quote = 0;
            } else if (ch == '\\' and i + 1 < line.len) {
                i += 1;
                try appendEscaped(&cur, state.gpa, line[i]);
            } else if (ch == '$') {
                try expandDollar(state, line, &i, &cur, last_code, diag);
            } else {
                cur.append(state.gpa, ch) catch return error.OutOfMemory;
            }
            continue;
        }
        if (ch == '#') break;
        if (ch == ' ' or ch == '\t' or ch == '\r' or ch == '\n') {
            if (in_token) {
                const t = cur.toOwnedSlice(state.gpa) catch return error.OutOfMemory;
                tokens.append(state.gpa, t) catch {
                    state.gpa.free(t);
                    return error.OutOfMemory;
                };
                in_token = false;
            }
            continue;
        }
        in_token = true;
        if (ch == '\'') {
            quote = '\'';
        } else if (ch == '"') {
            quote = '"';
        } else if (ch == '\\' and i + 1 < line.len) {
            i += 1;
            try appendEscaped(&cur, state.gpa, line[i]);
        } else if (ch == '$') {
            try expandDollar(state, line, &i, &cur, last_code, diag);
        } else {
            cur.append(state.gpa, ch) catch return error.OutOfMemory;
        }
    }
    if (quote != 0) return diag.fail(.batch, "unterminated quote", .{});
    if (in_token) {
        const t = cur.toOwnedSlice(state.gpa) catch return error.OutOfMemory;
        tokens.append(state.gpa, t) catch {
            state.gpa.free(t);
            return error.OutOfMemory;
        };
    }
    return tokens;
}

fn expandDollar(state: *State, line: []const u8, i: *usize, cur: *std.ArrayList(u8), last_code: u8, diag: *Diag) Error!void {
    const gpa = state.gpa;
    var pos = i.* + 1;
    if (pos >= line.len) {
        cur.append(gpa, '$') catch return error.OutOfMemory;
        i.* = pos - 1;
        return;
    }
    if (line[pos] == '?') {
        var buf: [16]u8 = undefined;
        const s = std.fmt.bufPrint(&buf, "{d}", .{last_code}) catch unreachable;
        cur.appendSlice(gpa, s) catch return error.OutOfMemory;
        i.* = pos;
        return;
    }
    var name: []const u8 = "";
    if (line[pos] == '{') {
        const close = std.mem.indexOfScalarPos(u8, line, pos + 1, '}') orelse return diag.fail(.batch, "unterminated variable expansion", .{});
        name = line[pos + 1 .. close];
        pos = close + 1;
    } else {
        const start = pos;
        while (pos < line.len) : (pos += 1) {
            const ch = line[pos];
            const ok = (ch >= 'a' and ch <= 'z') or (ch >= 'A' and ch <= 'Z') or (ch >= '0' and ch <= '9') or ch == '_';
            if (!ok) break;
        }
        if (pos == start) {
            cur.append(gpa, '$') catch return error.OutOfMemory;
            i.* = i.* + 1;
            return;
        }
        name = line[start..pos];
    }
    try appendVarValue(state, name, cur, last_code, diag);
    i.* = pos - 1;
}

fn setVar(state: *State, name: []const u8, value: []const u8) Error!void {
    const gpa = state.gpa;
    if (!validVarName(name)) return error.Usage;
    const val_copy = gpa.dupe(u8, value) catch return error.OutOfMemory;
    if (state.vars.getEntry(name)) |entry| {
        gpa.free(entry.value_ptr.*);
        entry.value_ptr.* = val_copy;
    } else {
        const key_copy = gpa.dupe(u8, name) catch {
            gpa.free(val_copy);
            return error.OutOfMemory;
        };
        state.vars.put(key_copy, val_copy) catch {
            gpa.free(key_copy);
            gpa.free(val_copy);
            return error.OutOfMemory;
        };
    }
}

fn validVarName(name: []const u8) bool {
    if (name.len == 0) return false;
    const first = name[0];
    if (!((first >= 'a' and first <= 'z') or (first >= 'A' and first <= 'Z') or first == '_')) return false;
    for (name[1..]) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or (ch >= 'A' and ch <= 'Z') or (ch >= '0' and ch <= '9') or ch == '_';
        if (!ok) return false;
    }
    return true;
}

fn joinTokens(gpa: Allocator, tokens: []const []u8, start: usize) Error![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    var i = start;
    while (i < tokens.len) : (i += 1) {
        if (i > start) list.append(gpa, ' ') catch return error.OutOfMemory;
        list.appendSlice(gpa, tokens[i]) catch return error.OutOfMemory;
    }
    return list.toOwnedSlice(gpa) catch return error.OutOfMemory;
}

fn isAbsolute(path: []const u8) bool {
    return path.len > 0 and path[0] == '/';
}

fn runFileInternal(state: *State, path: []const u8, depth: usize, diag: *Diag) Error!void {
    if (depth > 8) return diag.fail(.batch, "include depth exceeds 8", .{});
    for (state.stack.items) |p| {
        if (std.mem.eql(u8, p, path)) return diag.fail(.batch, "include cycle detected at {s}", .{path});
    }
    const stack_path = state.gpa.dupe(u8, path) catch return error.OutOfMemory;
    state.stack.append(state.gpa, stack_path) catch {
        state.gpa.free(stack_path);
        return error.OutOfMemory;
    };
    defer {
        const popped = state.stack.pop();
        if (popped) |p| state.gpa.free(p);
    }

    const data = try util.readFileAlloc(state.gpa, path, 64 * 1024 * 1024, diag);
    defer state.gpa.free(data);

    var on_error: OnError = .stop;
    var last_error: ?Error = null;
    var last_kind: err.Kind = .runtime;
    var last_msg_buf: [1024]u8 = undefined;
    var last_msg_len: usize = 0;

    var logical: std.ArrayList(u8) = .empty;
    defer logical.deinit(state.gpa);

    var lines = std.mem.splitScalar(u8, data, '\n');
    var line_no: usize = 0;
    while (lines.next()) |raw_line| {
        line_no += 1;
        if (signals.isInterrupted()) return error.Interrupted;
        const trimmed_right = std.mem.trimEnd(u8, raw_line, " \t\r");
        if (trimmed_right.len > 0 and trimmed_right[trimmed_right.len - 1] == '\\') {
            logical.appendSlice(state.gpa, trimmed_right[0 .. trimmed_right.len - 1]) catch return error.OutOfMemory;
            logical.append(state.gpa, ' ') catch return error.OutOfMemory;
            continue;
        }
        logical.appendSlice(state.gpa, raw_line) catch return error.OutOfMemory;
        const line_copy = logical.toOwnedSlice(state.gpa) catch return error.OutOfMemory;
        defer state.gpa.free(line_copy);
        logical = .empty;

        var tokens = try lexLine(state, line_copy, state.last_code, diag);
        defer freeTokens(state.gpa, &tokens);
        if (tokens.items.len == 0) continue;
        const cmd = tokens.items[0];
        if (std.mem.eql(u8, cmd, "set")) {
            if (tokens.items.len < 2) return diag.fail(.batch, "line {d}: set requires NAME and VALUE", .{line_no});
            const value = try joinTokens(state.gpa, tokens.items, 2);
            defer state.gpa.free(value);
            if (!validVarName(tokens.items[1])) return diag.fail(.batch, "line {d}: invalid variable name", .{line_no});
            setVar(state, tokens.items[1], value) catch |e| {
                if (e == error.Usage) return diag.fail(.batch, "line {d}: invalid variable name", .{line_no});
                return e;
            };
            state.last_code = 0;
            continue;
        }
        if (std.mem.eql(u8, cmd, "unset")) {
            if (tokens.items.len != 2) return diag.fail(.batch, "line {d}: unset requires NAME", .{line_no});
            if (state.vars.fetchRemove(tokens.items[1])) |kv| {
                state.gpa.free(kv.key);
                state.gpa.free(kv.value);
            }
            state.last_code = 0;
            continue;
        }
        if (std.mem.eql(u8, cmd, "echo")) {
            const text = try joinTokens(state.gpa, tokens.items, 1);
            defer state.gpa.free(text);
            if (state.ctx.out.json) {
                var list: std.ArrayList(u8) = .empty;
                defer list.deinit(state.gpa);
                list.appendSlice(state.gpa, "{\"echo\":") catch return error.OutOfMemory;
                try util.appendJsonString(state.gpa, &list, text);
                list.appendSlice(state.gpa, "}\n") catch return error.OutOfMemory;
                try state.ctx.out.write(list.items);
            } else {
                try state.ctx.out.print("{s}\n", .{text});
            }
            state.last_code = 0;
            continue;
        }
        if (std.mem.eql(u8, cmd, "sleep")) {
            if (tokens.items.len != 2) return diag.fail(.batch, "line {d}: sleep requires MS", .{line_no});
            const ms = std.fmt.parseInt(u64, tokens.items[1], 10) catch return diag.fail(.batch, "line {d}: invalid sleep duration", .{line_no});
            util.sleepMs(ms);
            state.last_code = 0;
            continue;
        }
        if (std.mem.eql(u8, cmd, "on_error")) {
            if (tokens.items.len != 2) return diag.fail(.batch, "line {d}: on_error requires stop or continue", .{line_no});
            if (std.mem.eql(u8, tokens.items[1], "stop")) on_error = .stop else if (std.mem.eql(u8, tokens.items[1], "continue")) on_error = .continue_ else return diag.fail(.batch, "line {d}: on_error requires stop or continue", .{line_no});
            state.last_code = 0;
            continue;
        }
        if (std.mem.eql(u8, cmd, "include")) {
            if (tokens.items.len != 2) return diag.fail(.batch, "line {d}: include requires PATH", .{line_no});
            const inc = tokens.items[1];
            const resolved = if (isAbsolute(inc)) state.gpa.dupe(u8, inc) catch return error.OutOfMemory else util.joinPath(state.gpa, util.dirname(path), inc) catch return error.OutOfMemory;
            defer state.gpa.free(resolved);
            runFileInternal(state, resolved, depth + 1, diag) catch |e| {
                if (state.ctx.exit_override != null) return e;
                if (on_error == .stop) return e;
                last_error = e;
                last_kind = if (diag.len > 0) diag.kind else err.Kind.fromError(e);
                const msg = diag.message();
                last_msg_len = @min(msg.len, last_msg_buf.len);
                @memcpy(last_msg_buf[0..last_msg_len], msg[0..last_msg_len]);
                continue;
            };
            state.last_code = 0;
            if (state.stop) break;
            continue;
        }
        if (std.mem.eql(u8, cmd, "attach")) {
            if (tokens.items.len != 2) return diag.fail(.batch, "line {d}: attach requires PID", .{line_no});
            var argv = [_][]const u8{ "attach", "--pid", tokens.items[1] };
            diag.clear();
            cli.execute(state.ctx, &argv, diag) catch |e| {
                if (state.ctx.exit_override != null) return e;
                if (on_error == .stop) return e;
                last_error = e;
                last_kind = if (diag.len > 0) diag.kind else err.Kind.fromError(e);
                const msg = diag.message();
                last_msg_len = @min(msg.len, last_msg_buf.len);
                @memcpy(last_msg_buf[0..last_msg_len], msg[0..last_msg_len]);
                state.last_code = last_kind.exitCode();
                continue;
            };
            state.ctx.default_pid = std.fmt.parseInt(i32, tokens.items[1], 10) catch null;
            state.last_code = 0;
            continue;
        }
        if (std.mem.eql(u8, cmd, "detach")) {
            state.ctx.default_pid = null;
            state.last_code = 0;
            continue;
        }
        if (std.mem.eql(u8, cmd, "exit")) {
            const code: u8 = if (tokens.items.len == 1) 0 else std.fmt.parseInt(u8, tokens.items[1], 10) catch return diag.fail(.batch, "line {d}: invalid exit code", .{line_no});
            state.ctx.exit_override = code;
            state.stop = true;
            break;
        }
        if (std.mem.eql(u8, cmd, "batch") or std.mem.eql(u8, cmd, "tui") or std.mem.eql(u8, cmd, "mcp")) {
            return diag.fail(.batch, "line {d}: {s} is not allowed inside a batch script", .{ line_no, cmd });
        }

        var argv: std.ArrayList([]const u8) = .empty;
        defer argv.deinit(state.gpa);
        for (tokens.items) |t| argv.append(state.gpa, t) catch return error.OutOfMemory;
        diag.clear();
        cli.execute(state.ctx, argv.items, diag) catch |e| {
            if (state.ctx.exit_override != null) return e;
            if (on_error == .stop) return e;
            last_error = e;
            last_kind = if (diag.len > 0) diag.kind else err.Kind.fromError(e);
            const msg = diag.message();
            last_msg_len = @min(msg.len, last_msg_buf.len);
            @memcpy(last_msg_buf[0..last_msg_len], msg[0..last_msg_len]);
            state.last_code = last_kind.exitCode();
            continue;
        };
        state.last_code = 0;
    }
    if (state.stop) return;
    if (logical.items.len > 0) {
        var tokens = try lexLine(state, logical.items, state.last_code, diag);
        defer freeTokens(state.gpa, &tokens);
        if (tokens.items.len > 0) {
            var argv: std.ArrayList([]const u8) = .empty;
            defer argv.deinit(state.gpa);
            for (tokens.items) |t| argv.append(state.gpa, t) catch return error.OutOfMemory;
            diag.clear();
            cli.execute(state.ctx, argv.items, diag) catch |e| return e;
        }
    }
    if (last_error) |e| {
        diag.kind = last_kind;
        diag.len = last_msg_len;
        if (last_msg_len > 0) @memcpy(diag.buf[0..last_msg_len], last_msg_buf[0..last_msg_len]);
        return e;
    }
}

pub fn runFile(ctx: *cli.Context, path: []const u8, diag: *Diag) Error!void {
    ctx.batch_depth += 1;
    defer ctx.batch_depth -= 1;
    var state: State = .{
        .gpa = ctx.gpa,
        .ctx = ctx,
        .vars = std.StringHashMap([]u8).init(ctx.gpa),
        .stack = .empty,
    };
    defer {
        var it = state.vars.iterator();
        while (it.next()) |entry| {
            ctx.gpa.free(entry.key_ptr.*);
            ctx.gpa.free(entry.value_ptr.*);
        }
        state.vars.deinit();
        for (state.stack.items) |p| ctx.gpa.free(p);
        state.stack.deinit(ctx.gpa);
    }
    try runFileInternal(&state, path, 0, diag);
}
