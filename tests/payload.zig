const std = @import("std");
const c = std.c;

fn payloadCtor() callconv(.c) void {
    const name = "RETREAD_PAYLOAD_MARKER";
    var buf: [64]u8 = undefined;
    @memcpy(buf[0..name.len], name);
    buf[name.len] = 0;
    const p = c.getenv(@ptrCast(&buf)) orelse return;
    const fd = c.open(p, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, @as(c_uint, 0o644));
    if (fd < 0) return;
    _ = c.write(fd, "loaded\n", 7);
    _ = c.close(fd);
}

export var retread_payload_ctor: *const fn () callconv(.c) void linksection(".init_array") = &payloadCtor;

export fn retread_payload_marker() callconv(.c) u32 {
    return 0x52455452;
}
