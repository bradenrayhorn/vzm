# Kernel crash investigation

## 2026-12-07 incident

Environment: Linux 7.3.7 / NixOS 26.11 guest on macOS 26.7.3 (25G342),
Apple silicon. Guest memory pages are 4 KiB; host pages are 16 KiB.

The guest hit a seccomp kernel oops, then a recursive fault during cleanup.
Disassembly of the actual kernel and its embedded BTF showed:

- Seccomp called a NULL `bpf_prog.bpf_func` pointer.
- Cleanup of the **same program object** faulted because `bpf_prog.aux` was NULL.
- These are invalid fields in an installed filter, not an ordinary seccomp denial.
  Seccomp may be a victim of corruption rather than its source.

The guest continued running for over four hours. Later, ext4 on the `bushelgit`
disk aborted its journal after an inode checksum failure. A guest capture of
inode-table block 9440130 contained 4096 zero bytes, while the same block in the
active host backing image contained valid, checksum-verified inodes. After a VM
restart, the guest read matched the host's pre-restart capture.

This supports a transient bad guest view of memory/data, not permanent zeroing
of that block. It does not prove the seccomp crash caused the filesystem error.
No pre-restart direct-I/O read was obtained, so guest cache corruption versus
incorrect virtual-disk reads remains unresolved. An earlier incident, probably
on `/caches`, predates the NixOS 26.11 upgrade and may or may not share a cause.

## Changes selected

### Explicit VZ disk caching

Writable disk attachments in `vzm/Sources/Runtime/Runner.swift` and
`vzm/Sources/Builder/GuestBuilder.swift` now request:

```swift
cachingMode: .cached,
synchronizationMode: .fsync
```

This replaces `.automatic`, following similar corruption workarounds adopted by:

- [Apple/container #1041](https://github.com/apple/container/pull/1041)
- [Lima #2026](https://github.com/lima-vm/lima/pull/2026)
- [UTM #5919](https://github.com/utmapp/UTM/pull/5919)

Lima and Apple/container retained fsync; UTM used full synchronization. Keep
fsync unchanged here to isolate the caching change. This is an empirical
workaround, not a proven diagnosis. It requires rebuilding the host executable
and starting a new VM with it; it does not require a disk conversion.

### Panic on oops

`guest/base.nix` now sets:

```nix
boot.kernel.sysctl = {
  "debug.exception-trace" = 1;
  "kernel.panic_on_oops" = 1;
  "kernel.panic" = 0;
};
```

This stops normal guest execution at the first oops instead of continuing in a
potentially damaged state. Automatic reboot is disabled so panic output can be
inspected. It does not automatically produce a memory dump; kdump would need
separate configuration. Retain serial output on the host.

The immutable squashfs image needs no crash recovery, and the ephemeral root
is recreated on the next VM run. Persistent writable ext4 disks may need normal
journal replay after an unclean stop. These settings require a rebuilt guest
bundle to take effect.

## Deferred: 16 KiB guest kernel

A closely matching external investigation reports NULL seccomp function pointers,
`bpf_prog_free` crashes, and zeroed guest memory under host memory compression:

- [MSL investigation and page-size experiments](https://github.com/onexay/msl/issues/42#issuecomment-6259361416)
- [ArcBox matching crash signatures](https://github.com/arcboxlabs/arcbox/issues/723)

The MSL report observed failures in 8/8 eviction-burst tests with 4 KiB guest
pages, versus no failures in 2/2 tests with 16 KiB pages. Compression alone was
sufficient; substantial host disk swapping was not required.

**Limits:** those controlled tests used M3 Pro / macOS 27, not this machine and
host release. The suspected stage-2 translation/TLB mechanism was not directly
proven. Historical host compression of this VM at the incident time was not
established.

If failures recur after testing explicit caching, consider a separate experiment
with a 16 KiB-page guest kernel:

- Rebuild the kernel, matching modules, and initrd. This is not a runtime sysctl
  or huge-page setting.
- The reported workaround enabled `CONFIG_ARM64_16K_PAGES` and
  `CONFIG_ARM64_VA_BITS_47`, and disabled `CONFIG_ARM64_4K_PAGES`. Check all
  conflicting VA/page-size choices in our generated config; the current kernel
  selects 52-bit VA.
- No ext4 reformat is needed: filesystem block size is separate from memory page
  size.
- Test native binaries and container images for page-size assumptions and ELF
  segment alignment. Rosetta compatibility is not established and was reported
  problematic in the MSL discussion.
- Validate on disposable disk copies. Keep other variables unchanged and do not
  deliberately trigger host memory pressure against valuable disks.

[ArcBox PR #785](https://github.com/arcboxlabs/arcbox/pull/785) explores selecting
a 4 KiB stage-2 granule instead. At investigation time it was open/unmerged and
applied to their lower-level Hypervisor.framework backend, **not** our
Virtualization.framework configuration; it is not a drop-in vzm patch.

Also deferred: reducing VM RAM / concurrent workloads to reduce host compression
pressure. The incident used an 18 GiB VM on a 32 GiB host. There is no established
safe RAM threshold. Keep resources unchanged initially to isolate the caching
experiment.

A short failure-free run does not establish a fix. Do not disable seccomp merely
to hide the crash signature: that weakens sandboxing without resolving possible
underlying memory corruption.
