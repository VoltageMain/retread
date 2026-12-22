const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{
        .default_target = .{
            .cpu_arch = .x86_64,
            .os_tag = .linux,
            .abi = .gnu,
            .cpu_model = .baseline,
        },
    });
    const optimize = b.standardOptimizeOption(.{});

    const exe = b.addExecutable(.{
        .name = "retread",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        }),
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    const run_step = b.step("run", "Run retread");
    run_step.dependOn(&run_cmd.step);

    const unit_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        }),
    });
    const run_unit_tests = b.addRunArtifact(unit_tests);
    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_unit_tests.step);

    const target_exe = b.addExecutable(.{
        .name = "retread-test-target",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/target.zig"),
            .target = target,
            .optimize = .Debug,
            .link_libc = true,
        }),
    });
    b.installArtifact(target_exe);

    const payload = b.addLibrary(.{
        .linkage = .dynamic,
        .name = "retread_test_payload",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/payload.zig"),
            .target = target,
            .optimize = .Debug,
            .link_libc = true,
        }),
    });
    b.installArtifact(payload);

    const integration = b.addExecutable(.{
        .name = "retread-integration",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/integration.zig"),
            .target = target,
            .optimize = .Debug,
            .link_libc = true,
        }),
    });
    const run_integration = b.addRunArtifact(integration);
    run_integration.step.dependOn(b.getInstallStep());
    run_integration.addArtifactArg(exe);
    run_integration.addArtifactArg(target_exe);
    run_integration.addArtifactArg(payload);
    const integration_step = b.step("integration", "Run integration tests");
    integration_step.dependOn(&run_integration.step);
}
