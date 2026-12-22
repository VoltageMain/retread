const std = @import("std");
const builtin = @import("builtin");

comptime {
    if (builtin.os.tag != .linux or builtin.cpu.arch != .x86_64) {
        @compileError("retread v1 supports Linux x86_64 only");
    }
}

pub const linux = @import("os/linux.zig");
pub const ProcessInfo = linux.ProcessInfo;
pub const Region = linux.Region;
pub const Process = linux.Process;
pub const UserRegs = linux.UserRegs;
pub const Terminal = linux.Terminal;
pub const parseMaps = linux.parseMaps;
pub const listProcesses = linux.listProcesses;
pub const readProcessInfo = linux.readProcessInfo;
pub const freeRegions = linux.freeRegions;
pub const freeProcessInfos = linux.freeProcessInfos;
pub const openProcess = linux.openProcess;
pub const threadIds = linux.threadIds;
pub const isAlive = linux.isAlive;
pub const ptraceScope = linux.ptraceScope;
pub const isTty = linux.isTty;
pub const wIfExited = linux.wIfExited;
pub const wExitStatus = linux.wExitStatus;
pub const wIfSignaled = linux.wIfSignaled;
pub const wTermSig = linux.wTermSig;
pub const wIfStopped = linux.wIfStopped;
pub const wStopSig = linux.wStopSig;
pub const isSyscallStop = linux.isSyscallStop;
pub const SIGTRAP = linux.SIGTRAP;
pub const SIGSTOP = linux.SIGSTOP;
pub const SIGCONT = linux.SIGCONT;
pub const PROT_READ = linux.PROT_READ;
pub const PROT_WRITE = linux.PROT_WRITE;
pub const PROT_EXEC = linux.PROT_EXEC;
