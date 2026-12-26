use crate::error::OsError;

/// Policy controlling optional Linux `seccomp-bpf` post-initialization syscall containment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeccompPolicy {
    /// Block process execution, debugging, namespace escape, `io_uring`, `userfaultfd`,
    /// `bpf`, `kexec_load`, and mount syscalls across all threads via `TSYNC`.
    pub block_exec_and_debug: bool,
    /// Deprecated: classic BPF cannot distinguish `AF_UNIX` from `AF_INET` on `SYS_connect`.
    /// Setting this to `true` returns `Err(OsError::Unsupported)`; enforce
    /// `systemd` `RestrictAddressFamilies=AF_UNIX` instead.
    pub block_network_connect: bool,
}

impl Default for SeccompPolicy {
    fn default() -> Self {
        Self {
            block_exec_and_debug: true,
            block_network_connect: false,
        }
    }
}

/// Installs a Linux classic BPF denylist filter across **all** threads in the process via
/// `seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog)`.
///
/// Must be invoked **after** `kms-daemon` finishes opening `redb`, `/dev/tpmrm0`, and IPC
/// listeners. Returns `Err(OsError::Unsupported)` if `block_network_connect` is set (use
/// `systemd` `RestrictAddressFamilies=AF_UNIX` instead) or outside Linux x86_64 and ARM64.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub fn install_seccomp_filter(policy: SeccompPolicy) -> Result<(), OsError> {
    if policy.block_network_connect {
        return Err(OsError::Unsupported(
            "classic BPF cannot distinguish AF_UNIX from AF_INET on SYS_connect; enforce systemd RestrictAddressFamilies=AF_UNIX instead",
        ));
    }
    if !policy.block_exec_and_debug {
        return Ok(());
    }

    // Classic BPF and seccomp(2) constants from <linux/bpf_common.h>, <linux/seccomp.h>, <linux/audit.h>
    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_JSET: u16 = 0x40;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
    const SECCOMP_FILTER_FLAG_TSYNC: libc::c_ulong = 1;
    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH_NATIVE: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH_NATIVE: u32 = 0xc000_00b7;
    const OFF_NR: u32 = 0; // offsetof(struct seccomp_data, nr)
    const OFF_ARCH: u32 = 4; // offsetof(struct seccomp_data, arch)
    const OFF_ARG0: u32 = 16; // offsetof(struct seccomp_data, args[0]) low 32 bits
    const OFF_ARG2: u32 = 32; // offsetof(struct seccomp_data, args[2]) low 32 bits

    let eperm = SECCOMP_RET_ERRNO | (libc::EPERM as u32);

    // Note: `SYS_clone` and `SYS_clone3` are intentionally permitted because glibc/Tokio thread
    // spawning relies on them; namespace/process creation is blocked via `unshare`, `setns`,
    // `execve`, `execveat`, and systemd `RestrictNamespaces=yes`. The x86_64 legacy
    // `fork` and `vfork` syscall numbers have no ARM64 equivalent.
    let blocked: &[u32] = &[
        libc::SYS_execve as u32,
        libc::SYS_execveat as u32,
        libc::SYS_ptrace as u32,
        libc::SYS_process_vm_readv as u32,
        libc::SYS_process_vm_writev as u32,
        libc::SYS_unshare as u32,
        libc::SYS_setns as u32,
        libc::SYS_pidfd_getfd as u32,
        libc::SYS_userfaultfd as u32,
        libc::SYS_io_uring_setup as u32,
        libc::SYS_io_uring_enter as u32,
        libc::SYS_io_uring_register as u32,
        libc::SYS_bpf as u32,
        libc::SYS_kexec_load as u32,
        libc::SYS_kexec_file_load as u32,
        libc::SYS_init_module as u32,
        libc::SYS_finit_module as u32,
        libc::SYS_delete_module as u32,
        libc::SYS_mount as u32,
        libc::SYS_umount2 as u32,
        libc::SYS_pivot_root as u32,
        libc::SYS_chroot as u32,
        libc::SYS_keyctl as u32,
        libc::SYS_add_key as u32,
        libc::SYS_request_key as u32,
        libc::SYS_perf_event_open as u32,
        libc::SYS_open_by_handle_at as u32,
        libc::SYS_name_to_handle_at as u32,
        libc::SYS_kcmp as u32,
        libc::SYS_memfd_create as u32,
        libc::SYS_lookup_dcookie as u32,
        libc::SYS_personality as u32,
        libc::SYS_swapon as u32,
        libc::SYS_swapoff as u32,
        libc::SYS_reboot as u32,
    ];

    #[cfg(target_arch = "x86_64")]
    let legacy: &[u32] = &[
        libc::SYS_fork as u32,
        libc::SYS_vfork as u32,
        libc::SYS_modify_ldt as u32,
    ];
    #[cfg(target_arch = "aarch64")]
    let legacy: &[u32] = &[];

    let mut insns: Vec<libc::sock_filter> =
        Vec::with_capacity((blocked.len() + legacy.len()) * 2 + 24);
    // Load arch, fail closed if unexpected arch
    insns.push(libc::sock_filter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: OFF_ARCH,
    });
    insns.push(libc::sock_filter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1,
        jf: 0,
        k: AUDIT_ARCH_NATIVE,
    });
    insns.push(libc::sock_filter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: eperm,
    });
    // Load the native syscall number.
    insns.push(libc::sock_filter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: OFF_NR,
    });
    #[cfg(target_arch = "x86_64")]
    {
        // x32 uses the x86_64 audit architecture ID and separate syscall numbers.
        const X32_SYSCALL_BIT: u32 = 0x4000_0000;
        const BPF_JGE: u16 = 0x30;
        insns.push(libc::sock_filter {
            code: BPF_JMP | BPF_JGE | BPF_K,
            jt: 0,
            jf: 1,
            k: X32_SYSCALL_BIT,
        });
        insns.push(libc::sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: eperm,
        });
    }

    for &nr in blocked.iter().chain(legacy) {
        insns.push(libc::sock_filter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 1,
            k: nr,
        });
        insns.push(libc::sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: eperm,
        });
    }

    // SEC-11: block `prctl(PR_SET_DUMPABLE, ...)` so in-process code cannot re-enable dumping/ptrace.
    insns.push(libc::sock_filter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 0,
        jf: 4,
        k: libc::SYS_prctl as u32,
    });
    insns.push(libc::sock_filter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: OFF_ARG0,
    });
    insns.push(libc::sock_filter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 0,
        jf: 1,
        k: libc::PR_SET_DUMPABLE as u32,
    });
    insns.push(libc::sock_filter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: eperm,
    });
    insns.push(libc::sock_filter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: OFF_NR,
    });

    // SEC-11: block `PROT_EXEC` on `mmap`/`mprotect` (mirrors systemd MemoryDenyWriteExecute=yes).
    for &exec_nr in &[libc::SYS_mmap as u32, libc::SYS_mprotect as u32] {
        insns.push(libc::sock_filter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 4,
            k: exec_nr,
        });
        insns.push(libc::sock_filter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: OFF_ARG2,
        });
        insns.push(libc::sock_filter {
            code: BPF_JMP | BPF_JSET | BPF_K,
            jt: 0,
            jf: 1,
            k: libc::PROT_EXEC as u32,
        });
        insns.push(libc::sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: eperm,
        });
        insns.push(libc::sock_filter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: OFF_NR,
        });
    }

    insns.push(libc::sock_filter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });

    let len = u16::try_from(insns.len()).map_err(|_| OsError::InvalidSize(insns.len()))?;
    let prog = libc::sock_fprog {
        len,
        filter: insns.as_mut_ptr(),
    };

    // SAFETY: `PR_SET_NO_NEW_PRIVS` is required before installing an unprivileged seccomp filter.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(OsError::Syscall {
            op: "prctl(PR_SET_NO_NEW_PRIVS)",
            source: std::io::Error::last_os_error(),
        });
    }
    // SAFETY: `prog` points to a valid BPF filter array for the duration of the syscall.
    // `SECCOMP_FILTER_FLAG_TSYNC` atomically applies the filter to all existing threads.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_TSYNC,
            &prog,
        )
    };
    if rc != 0 {
        let source = if rc > 0 {
            std::io::Error::other(format!("TSYNC failed on thread id {rc}"))
        } else {
            std::io::Error::last_os_error()
        };
        return Err(OsError::Syscall {
            op: "seccomp(SECCOMP_SET_MODE_FILTER | TSYNC)",
            source,
        });
    }
    Ok(())
}

/// Other targets return `Err(OsError::Unsupported)` because no
/// architecture-specific BPF syscall filter is compiled for this target.
#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
pub fn install_seccomp_filter(_policy: SeccompPolicy) -> Result<(), OsError> {
    Err(OsError::Unsupported(
        "seccomp-bpf filter is implemented for Linux x86_64 and ARM64",
    ))
}

#[cfg(all(
    test,
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod tests {
    use super::*;

    #[test]
    fn block_network_connect_rejected_as_unsupported() {
        let res = install_seccomp_filter(SeccompPolicy {
            block_exec_and_debug: true,
            block_network_connect: true,
        });
        assert!(matches!(res, Err(OsError::Unsupported(_))));
    }

    #[test]
    fn seccomp_tsync_blocks_dumpable_and_execve_on_existing_thread()
    -> Result<(), Box<dyn std::error::Error>> {
        if std::env::var("KMS_TEST_SECCOMP_CHILD").as_deref() == Ok("1") {
            use std::ffi::CString;
            use std::sync::{Arc, Barrier};

            let ready = Arc::new(Barrier::new(2));
            let go = Arc::new(Barrier::new(2));
            let ready_w = Arc::clone(&ready);
            let go_w = Arc::clone(&go);

            let worker = std::thread::spawn(move || -> (i32, Option<i32>, i32, Option<i32>) {
                ready_w.wait();
                go_w.wait();

                #[cfg(target_arch = "x86_64")]
                {
                    // SAFETY: This child fixture uses the raw syscall to test denial.
                    let fork_rc = unsafe { libc::syscall(libc::SYS_fork) };
                    // If the filter regresses, make the unexpected child exit immediately.
                    if fork_rc == 0 {
                        // SAFETY: _exit terminates the forked child without running destructors.
                        unsafe { libc::_exit(1) };
                    }
                    assert_eq!(fork_rc, -1, "fork should be blocked by seccomp");
                    assert_eq!(
                        std::io::Error::last_os_error().raw_os_error(),
                        Some(libc::EPERM)
                    );
                }
                // SAFETY: PR_SET_DUMPABLE takes an integer flag and no user pointers.
                let dump_rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
                let dump_err = std::io::Error::last_os_error().raw_os_error();

                let path = match CString::new("/bin/true") {
                    Ok(p) => p,
                    Err(_) => return (dump_rc, dump_err, -99, None),
                };
                let argv = [path.as_ptr(), std::ptr::null()];
                let envp = [std::ptr::null()];
                // SAFETY: Null-terminated argv/envp arrays live across the syscall.
                let exec_rc = unsafe { libc::execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
                let exec_err = std::io::Error::last_os_error().raw_os_error();
                (dump_rc, dump_err, exec_rc, exec_err)
            });

            ready.wait();
            install_seccomp_filter(SeccompPolicy::default())?;
            go.wait();

            let (dump_rc, dump_err, exec_rc, exec_err) =
                worker.join().map_err(|_| "worker panicked")?;
            assert_eq!(dump_rc, -1, "PR_SET_DUMPABLE should be blocked by seccomp");
            assert_eq!(dump_err, Some(libc::EPERM));
            assert_eq!(exec_rc, -1, "execve should be blocked by seccomp");
            assert_eq!(exec_err, Some(libc::EPERM));
            return Ok(());
        }

        let exe = std::env::current_exe()?;
        let status = std::process::Command::new(exe)
            .args([
                "--exact",
                "seccomp::tests::seccomp_tsync_blocks_dumpable_and_execve_on_existing_thread",
            ])
            .env("KMS_TEST_SECCOMP_CHILD", "1")
            .status()?;
        assert!(
            status.success(),
            "seccomp TSYNC child subprocess failed: {status}"
        );
        Ok(())
    }
}
