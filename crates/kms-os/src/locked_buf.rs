use std::fmt;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicUsize, Ordering};
use zeroize::Zeroize;

use crate::error::OsError;

/// Default ceiling on simultaneously locked secret memory (16 MiB).
/// Runtime budget is further clamped to `soft RLIMIT_MEMLOCK / 2` on Linux so
/// development shells with smaller defaults (e.g. Ubuntu 26.04 8 MiB) do not
/// silently fail inside test suites.
pub const DEFAULT_MAX_LOCKED_BYTES: usize = 16 * 1024 * 1024;

static CURRENT_LOCKED_BYTES: AtomicUsize = AtomicUsize::new(0);

/// Backing mechanism used for a [`LockedBuf`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockedBacking {
    /// Linux `mmap` + `mlock` + `MADV_DONTDUMP` + `MADV_DONTFORK`.
    MmapMlock,
    /// Linux `memfd_secret(2)` (hidden from kernel direct map) + `MADV_DONTDUMP` + `MADV_DONTFORK`.
    #[cfg(target_os = "linux")]
    MemfdSecret,
    /// Windows `VirtualAlloc` + `VirtualLock` + `WerRegisterExcludedMemoryBlock`.
    #[cfg(target_os = "windows")]
    VirtualLock,
    /// Fallback for unsupported Unix targets (still page-aligned + zeroized on drop).
    #[cfg(all(unix, not(target_os = "linux")))]
    UnixMmap,
}

/// Fixed-size, OS-page-aligned, locked, zeroize-on-drop secret buffer.
///
/// On Windows the allocation must be excluded from Windows Error Reporting dumps.
///
/// Never resizes, never implements `Clone` or `Serialize`, and always redacts `Debug`.
pub struct LockedBuf<const N: usize> {
    ptr: NonNull<[u8; N]>,
    alloc_len: usize,
    backing: LockedBacking,
}

// SAFETY: `LockedBuf` owns a unique virtual memory mapping with no interior mutability.
unsafe impl<const N: usize> Send for LockedBuf<N> {}
// SAFETY: Shared references only expose immutable `&[u8; N]`; mutation requires `&mut self`.
unsafe impl<const N: usize> Sync for LockedBuf<N> {}

impl<const N: usize> fmt::Debug for LockedBuf<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "LockedBuf<{}>([REDACTED], backing={:?})",
            N, self.backing
        )
    }
}

/// Returns `(currently_locked_bytes, effective_cap_bytes)`.
pub fn lock_stats() -> (usize, usize) {
    (
        CURRENT_LOCKED_BYTES.load(Ordering::Relaxed),
        effective_max_locked_bytes(),
    )
}

/// Computes the effective locked-memory cap respecting `RLIMIT_MEMLOCK` on Linux.
///
/// Returns `0` if `RLIMIT_MEMLOCK / 2` is smaller than one OS page; prefer
/// [`checked_max_locked_bytes`] for fail-closed error reporting.
pub fn effective_max_locked_bytes() -> usize {
    checked_max_locked_bytes().unwrap_or(0)
}

fn validate_mlock_cap(half: usize, page_size: usize) -> Result<usize, OsError> {
    let cap = DEFAULT_MAX_LOCKED_BYTES.min(half);
    if cap < page_size {
        return Err(OsError::InsufficientMlockLimit { cap, page_size });
    }
    Ok(cap)
}

/// Computes the effective locked-memory cap and fails closed if `RLIMIT_MEMLOCK / 2` is
/// smaller than the host OS page size.
pub fn checked_max_locked_bytes() -> Result<usize, OsError> {
    let page = os_page_size();
    #[cfg(target_os = "linux")]
    {
        let mut rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `rlim` is a valid writable pointer to `libc::rlimit`.
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut rlim) };
        if rc != 0 {
            return Err(OsError::Syscall {
                op: "getrlimit(RLIMIT_MEMLOCK)",
                source: std::io::Error::last_os_error(),
            });
        }
        if rlim.rlim_cur != libc::RLIM_INFINITY {
            let half = usize::try_from(rlim.rlim_cur / 2).unwrap_or(usize::MAX);
            return validate_mlock_cap(half, page);
        }
    }
    validate_mlock_cap(DEFAULT_MAX_LOCKED_BYTES, page)
}

fn page_aligned_len(n: usize) -> Result<usize, OsError> {
    let min_len = n.max(1);
    let page = os_page_size();
    let rem = min_len % page;
    if rem == 0 {
        Ok(min_len)
    } else {
        min_len
            .checked_add(page - rem)
            .ok_or(OsError::InvalidSize(n))
    }
}

fn reserve_budget(alloc_len: usize) -> Result<(), OsError> {
    let cap = checked_max_locked_bytes()?;
    loop {
        let cur = CURRENT_LOCKED_BYTES.load(Ordering::Acquire);
        let next = cur
            .checked_add(alloc_len)
            .ok_or(OsError::InvalidSize(alloc_len))?;
        if next > cap {
            return Err(OsError::LockedBudgetExceeded {
                requested: alloc_len,
                used: cur,
                cap,
            });
        }
        if CURRENT_LOCKED_BYTES
            .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return Ok(());
        }
    }
}

fn release_budget(alloc_len: usize) {
    CURRENT_LOCKED_BYTES.fetch_sub(alloc_len, Ordering::AcqRel);
}

#[cfg(unix)]
fn os_page_size() -> usize {
    // SAFETY: `sysconf(_SC_PAGESIZE)` has no preconditions.
    let sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if sz <= 0 {
        4096
    } else {
        usize::try_from(sz).unwrap_or(4096)
    }
}

#[cfg(target_os = "windows")]
fn os_page_size() -> usize {
    4096
}

impl<const N: usize> LockedBuf<N> {
    /// Allocates a zero-initialized buffer using the platform page-locking and dump protections.
    pub fn zeroed() -> Result<Self, OsError> {
        Self::allocate(false)
    }

    /// Allocates a buffer preferring Linux `memfd_secret(2)` (direct-map isolation) for root
    /// keys such as the MEK and derived subkeys, falling back transparently to `mmap` + `mlock`
    /// + `MADV_DONTDUMP` + `MADV_DONTFORK` when unavailable (`ENOSYS`/`EPERM`/`EINVAL`).
    pub fn zeroed_secret_mem() -> Result<Self, OsError> {
        Self::allocate(true)
    }

    /// Copies `src` into a newly allocated locked buffer. Callers should zeroize `src`.
    pub fn from_slice_copy(src: &[u8; N]) -> Result<Self, OsError> {
        let mut buf = Self::zeroed()?;
        buf.as_bytes_mut().copy_from_slice(src);
        Ok(buf)
    }

    /// Copies `src` into a newly allocated secret-memory buffer (preferring `memfd_secret`).
    pub fn from_slice_secret_mem(src: &[u8; N]) -> Result<Self, OsError> {
        let mut buf = Self::zeroed_secret_mem()?;
        buf.as_bytes_mut().copy_from_slice(src);
        Ok(buf)
    }

    /// Returns which OS memory-protection mechanism backs this buffer.
    pub fn backing(&self) -> LockedBacking {
        self.backing
    }

    /// Exposes the locked bytes immutably.
    pub fn as_bytes(&self) -> &[u8; N] {
        // SAFETY: `self.ptr` points to a valid initialized allocation of at least `N` bytes.
        unsafe { self.ptr.as_ref() }
    }

    /// Exposes the locked bytes mutably.
    pub fn as_bytes_mut(&mut self) -> &mut [u8; N] {
        // SAFETY: `&mut self` guarantees exclusive access to the valid allocation of `N` bytes.
        unsafe { self.ptr.as_mut() }
    }

    /// Explicitly overwrites all `N` bytes with zeros using volatile writes.
    pub fn wipe(&mut self) {
        // SAFETY: `&mut self` guarantees exclusive access.
        unsafe {
            self.ptr.as_mut().zeroize();
        }
    }

    #[cfg(target_os = "linux")]
    fn allocate(prefer_secret_mem: bool) -> Result<Self, OsError> {
        let alloc_len = page_aligned_len(N)?;
        reserve_budget(alloc_len)?;

        if prefer_secret_mem && let Ok(buf) = Self::try_memfd_secret(alloc_len) {
            return Ok(buf);
        }

        match Self::alloc_mmap_mlock(alloc_len) {
            Ok(buf) => Ok(buf),
            Err(e) => {
                release_budget(alloc_len);
                Err(e)
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn try_memfd_secret(alloc_len: usize) -> Result<Self, OsError> {
        // SAFETY: `SYS_memfd_secret` takes a flags integer (`O_CLOEXEC`).
        // Linux kernels < 5.14 or restricted seccomp policies return -1 (ENOSYS/EPERM).
        let fd_long = unsafe { libc::syscall(libc::SYS_memfd_secret, libc::O_CLOEXEC) };
        if fd_long < 0 {
            return Err(OsError::Syscall {
                op: "memfd_secret",
                source: std::io::Error::last_os_error(),
            });
        }
        // On Linux, successful `memfd_secret` returns a non-negative `int` fd fitting in `i32`.
        let fd = i32::try_from(fd_long).map_err(|_| {
            // SAFETY: `fd_long` is a valid non-negative descriptor on Linux; close best-effort.
            #[allow(clippy::cast_possible_truncation)]
            unsafe {
                libc::close(fd_long as libc::c_int);
            }
            OsError::InvalidSize(alloc_len)
        })?;

        let off_len = libc::off_t::try_from(alloc_len).map_err(|_| {
            // SAFETY: `fd` is a valid descriptor owned by this function.
            unsafe { libc::close(fd) };
            OsError::InvalidSize(alloc_len)
        })?;

        // SAFETY: `fd` is an open `memfd_secret` descriptor.
        if unsafe { libc::ftruncate(fd, off_len) } != 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(OsError::Syscall {
                op: "ftruncate(memfd_secret)",
                source: err,
            });
        }

        // SAFETY: Map `alloc_len` bytes of the secret memory file descriptor read/write shared.
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                alloc_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(OsError::Syscall {
                op: "mmap(memfd_secret)",
                source: err,
            });
        }

        // Exclude from core dumps and fork children; fail closed so caller falls back to
        // `alloc_mmap_mlock` if the kernel rejects either advice on `memfd_secret`.
        // SAFETY: `raw..raw+alloc_len` is a valid page-aligned mapping owned exclusively here.
        if unsafe { libc::madvise(raw, alloc_len, libc::MADV_DONTDUMP) } != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::munmap(raw, alloc_len);
                libc::close(fd);
            }
            return Err(OsError::Syscall {
                op: "madvise(memfd_secret, MADV_DONTDUMP)",
                source: err,
            });
        }
        // SAFETY: `raw..raw+alloc_len` is a valid page-aligned mapping owned exclusively here.
        if unsafe { libc::madvise(raw, alloc_len, libc::MADV_DONTFORK) } != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::munmap(raw, alloc_len);
                libc::close(fd);
            }
            return Err(OsError::Syscall {
                op: "madvise(memfd_secret, MADV_DONTFORK)",
                source: err,
            });
        }

        // Close `secret_fd` immediately after `mmap` and `madvise` succeed to avoid leaking FDs;
        // Linux keeps the secret pages mapped until `munmap`.
        // SAFETY: `fd` is a valid open descriptor owned exclusively by this function.
        unsafe {
            let _ = libc::close(fd);
            std::ptr::write_bytes(raw.cast::<u8>(), 0, alloc_len);
        }

        let ptr = NonNull::new(raw.cast::<[u8; N]>()).ok_or_else(|| {
            // SAFETY: Mapping is valid and unowned on failure.
            unsafe {
                libc::munmap(raw, alloc_len);
            }
            OsError::InvalidSize(alloc_len)
        })?;

        Ok(Self {
            ptr,
            alloc_len,
            backing: LockedBacking::MemfdSecret,
        })
    }

    #[cfg(target_os = "linux")]
    fn alloc_mmap_mlock(alloc_len: usize) -> Result<Self, OsError> {
        // SAFETY: Anonymous private read/write mapping of page-aligned `alloc_len`.
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                alloc_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(OsError::Syscall {
                op: "mmap",
                source: std::io::Error::last_os_error(),
            });
        }

        // SAFETY: `raw..raw+alloc_len` is a valid mapping we own exclusively.
        if unsafe { libc::mlock(raw, alloc_len) } != 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::munmap(raw, alloc_len) };
            return Err(OsError::Syscall {
                op: "mlock",
                source: err,
            });
        }

        // SAFETY: Apply dump and fork exclusions on the valid mapping.
        if unsafe { libc::madvise(raw, alloc_len, libc::MADV_DONTDUMP) } != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::munlock(raw, alloc_len);
                libc::munmap(raw, alloc_len);
            }
            return Err(OsError::Syscall {
                op: "madvise(MADV_DONTDUMP)",
                source: err,
            });
        }

        // SAFETY: Prevent child processes from inheriting secret pages on fork.
        if unsafe { libc::madvise(raw, alloc_len, libc::MADV_DONTFORK) } != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::munlock(raw, alloc_len);
                libc::munmap(raw, alloc_len);
            }
            return Err(OsError::Syscall {
                op: "madvise(MADV_DONTFORK)",
                source: err,
            });
        }

        let ptr = NonNull::new(raw.cast::<[u8; N]>()).ok_or_else(|| {
            unsafe {
                libc::munlock(raw, alloc_len);
                libc::munmap(raw, alloc_len);
            }
            OsError::InvalidSize(alloc_len)
        })?;

        Ok(Self {
            ptr,
            alloc_len,
            backing: LockedBacking::MmapMlock,
        })
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    fn allocate(_prefer_secret_mem: bool) -> Result<Self, OsError> {
        let alloc_len = page_aligned_len(N)?;
        reserve_budget(alloc_len)?;
        // SAFETY: Anonymous private read/write mapping.
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                alloc_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            release_budget(alloc_len);
            return Err(OsError::Syscall {
                op: "mmap",
                source: std::io::Error::last_os_error(),
            });
        }
        // SAFETY: Lock mapped range into physical RAM.
        if unsafe { libc::mlock(raw, alloc_len) } != 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::munmap(raw, alloc_len) };
            release_budget(alloc_len);
            return Err(OsError::Syscall {
                op: "mlock",
                source: err,
            });
        }
        let ptr = NonNull::new(raw.cast::<[u8; N]>()).ok_or_else(|| {
            unsafe {
                libc::munlock(raw, alloc_len);
                libc::munmap(raw, alloc_len);
            }
            release_budget(alloc_len);
            OsError::InvalidSize(alloc_len)
        })?;
        Ok(Self {
            ptr,
            alloc_len,
            backing: LockedBacking::UnixMmap,
        })
    }

    #[cfg(target_os = "windows")]
    fn allocate(_prefer_secret_mem: bool) -> Result<Self, OsError> {
        use windows_sys::Win32::System::ErrorReporting::WerRegisterExcludedMemoryBlock;
        use windows_sys::Win32::System::Memory::VirtualUnlock;

        Self::allocate_windows(
            |raw, len| {
                // SAFETY: `allocate_windows` owns and has locked this committed region.
                unsafe { WerRegisterExcludedMemoryBlock(raw.as_ptr(), len) }
            },
            |raw, len| {
                // SAFETY: `allocate_windows` owns this region and has successfully locked it.
                unsafe { VirtualUnlock(raw.as_ptr(), len) }
            },
        )
    }

    #[cfg(target_os = "windows")]
    fn allocate_windows(
        register_wer: impl FnOnce(NonNull<core::ffi::c_void>, u32) -> i32,
        unlock_after_wer_failure: impl FnOnce(NonNull<core::ffi::c_void>, usize) -> i32,
    ) -> Result<Self, OsError> {
        use windows_sys::Win32::Foundation::S_OK;
        use windows_sys::Win32::System::Memory::{
            MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
            VirtualLock,
        };

        let alloc_len = page_aligned_len(N)?;
        reserve_budget(alloc_len)?;
        let wer_len = u32::try_from(alloc_len).map_err(|_| {
            release_budget(alloc_len);
            OsError::InvalidSize(alloc_len)
        })?;

        // SAFETY: Request zero-initialized committed read/write pages from Windows VMM.
        let raw = unsafe {
            VirtualAlloc(
                std::ptr::null(),
                alloc_len,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        let Some(raw) = NonNull::new(raw) else {
            let source = std::io::Error::last_os_error();
            release_budget(alloc_len);
            return Err(OsError::Syscall {
                op: "VirtualAlloc",
                source,
            });
        };

        // SAFETY: `raw..raw+alloc_len` is a valid committed region owned by us.
        if unsafe { VirtualLock(raw.as_ptr(), alloc_len) } == 0 {
            let source = std::io::Error::last_os_error();
            // SAFETY: The region is unshared and `raw` is its VirtualAlloc base address.
            unsafe { VirtualFree(raw.as_ptr(), 0, MEM_RELEASE) };
            release_budget(alloc_len);
            return Err(OsError::Syscall {
                op: "VirtualLock",
                source,
            });
        }

        let hr = register_wer(raw, wer_len);
        if hr != S_OK {
            unlock_after_wer_failure(raw, alloc_len);
            // SAFETY: The region is still unshared and holds only its initial zeroes.
            // `raw` is its VirtualAlloc base address and MEM_RELEASE requires size zero.
            unsafe { VirtualFree(raw.as_ptr(), 0, MEM_RELEASE) };
            release_budget(alloc_len);
            return Err(OsError::Syscall {
                op: "WerRegisterExcludedMemoryBlock",
                source: std::io::Error::from_raw_os_error(hr),
            });
        }

        Ok(Self {
            ptr: raw.cast(),
            alloc_len,
            backing: LockedBacking::VirtualLock,
        })
    }
}

impl<const N: usize> Drop for LockedBuf<N> {
    fn drop(&mut self) {
        // 1. Volatile zeroize BEFORE unlocking or unmapping.
        // SAFETY: Exclusive ownership inside `Drop`.
        unsafe {
            let slice =
                std::slice::from_raw_parts_mut(self.ptr.as_ptr().cast::<u8>(), self.alloc_len);
            slice.zeroize();
        }

        // 2. OS unlock & release mapping.
        #[cfg(target_os = "linux")]
        unsafe {
            let raw = self.ptr.as_ptr().cast::<libc::c_void>();
            if self.backing == LockedBacking::MmapMlock {
                let _ = libc::munlock(raw, self.alloc_len);
            }
            let _ = libc::munmap(raw, self.alloc_len);
        }

        #[cfg(all(unix, not(target_os = "linux")))]
        unsafe {
            let raw = self.ptr.as_ptr().cast::<libc::c_void>();
            let _ = libc::munlock(raw, self.alloc_len);
            let _ = libc::munmap(raw, self.alloc_len);
        }

        #[cfg(target_os = "windows")]
        unsafe {
            use windows_sys::Win32::System::ErrorReporting::WerUnregisterExcludedMemoryBlock;
            use windows_sys::Win32::System::Memory::{MEM_RELEASE, VirtualFree, VirtualUnlock};
            let raw = self.ptr.as_ptr().cast::<core::ffi::c_void>();
            let _ = WerUnregisterExcludedMemoryBlock(raw);
            let _ = VirtualUnlock(raw, self.alloc_len);
            let _ = VirtualFree(raw, 0, MEM_RELEASE);
        }

        // 3. Decrement locked-memory accounting.
        release_budget(self.alloc_len);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn locked_buf_roundtrip_and_redacted_debug() -> Result<(), OsError> {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (before, cap) = lock_stats();
        assert!(cap > 0);
        let mut buf = LockedBuf::<32>::zeroed()?;
        let (during, _) = lock_stats();
        assert_eq!(during, before + os_page_size());

        buf.as_bytes_mut().copy_from_slice(&[0x42u8; 32]);
        assert_eq!(buf.as_bytes()[0], 0x42);

        let dbg = format!("{buf:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("42"));

        buf.wipe();
        assert_eq!(buf.as_bytes(), &[0u8; 32]);
        drop(buf);
        assert_eq!(lock_stats().0, before);
        Ok(())
    }

    #[test]
    fn locked_buf_secret_mem_allocates_and_wipes() -> Result<(), OsError> {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (before, _) = lock_stats();
        let buf = LockedBuf::<48>::from_slice_secret_mem(&[0xAAu8; 48])?;
        assert_eq!(buf.as_bytes()[47], 0xAA);
        let dbg = format!("{buf:?}");
        assert!(dbg.contains("REDACTED"));
        #[cfg(target_os = "linux")]
        assert!(matches!(
            buf.backing(),
            LockedBacking::MemfdSecret | LockedBacking::MmapMlock
        ));
        drop(buf);
        assert_eq!(lock_stats().0, before);
        Ok(())
    }

    #[test]
    fn locked_buf_enforces_cap() {
        let cap = effective_max_locked_bytes();
        // Requesting more than the cap must fail cleanly via the public zeroed() API.
        const TOO_BIG: usize = DEFAULT_MAX_LOCKED_BYTES + 4096;
        let res = LockedBuf::<TOO_BIG>::zeroed();
        assert!(matches!(res, Err(OsError::LockedBudgetExceeded { .. })));
        let too_big_runtime = cap.saturating_add(4096);
        assert!(matches!(
            reserve_budget(too_big_runtime),
            Err(OsError::LockedBudgetExceeded { .. })
        ));
        assert!(matches!(
            validate_mlock_cap(1024, 4096),
            Err(OsError::InsufficientMlockLimit {
                cap: 1024,
                page_size: 4096
            })
        ));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_wer_failure_unlocks_frees_and_restores_budget() -> std::io::Result<()> {
        use std::cell::Cell;
        use windows_sys::Win32::Foundation::E_OUTOFMEMORY;
        use windows_sys::Win32::System::Memory::{
            MEM_FREE, MEMORY_BASIC_INFORMATION, VirtualQuery, VirtualUnlock,
        };

        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let before = lock_stats().0;
        let registered = Cell::new(None);
        let unlocked = Cell::new(0);
        let result = LockedBuf::<32>::allocate_windows(
            |raw, len| {
                assert_eq!(len as usize, os_page_size());
                assert_eq!(lock_stats().0, before + os_page_size());
                registered.set(Some(raw));
                E_OUTOFMEMORY
            },
            |raw, len| {
                assert_eq!(Some(raw), registered.get());
                assert_eq!(len, os_page_size());
                // SAFETY: The allocation has successfully locked this still-live region.
                let rc = unsafe { VirtualUnlock(raw.as_ptr(), len) };
                unlocked.set(rc);
                rc
            },
        );
        assert!(matches!(
            result,
            Err(OsError::Syscall { op: "WerRegisterExcludedMemoryBlock", source })
                if source.raw_os_error() == Some(E_OUTOFMEMORY)
        ));
        assert_ne!(unlocked.get(), 0, "VirtualUnlock failed");
        assert_eq!(lock_stats().0, before);

        let address = registered
            .get()
            .ok_or_else(|| std::io::Error::other("WER registration was not attempted"))?;
        let mut info = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: VirtualQuery queries the address's state without dereferencing the
        // released mapping. `info` is writable storage of the required size.
        let queried = unsafe { VirtualQuery(address.as_ptr(), &mut info, size_of_val(&info)) };
        assert_eq!(queried, size_of_val(&info));
        assert_eq!(info.State, MEM_FREE);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn read_vm_lck_kib() -> Result<u64, Box<dyn std::error::Error>> {
        let status = std::fs::read_to_string("/proc/self/status")?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmLck:") {
                let num = rest
                    .split_whitespace()
                    .next()
                    .ok_or("missing VmLck value")?;
                return Ok(num.parse::<u64>()?);
            }
        }
        Err("VmLck not found in /proc/self/status".into())
    }

    #[cfg(target_os = "linux")]
    fn read_smaps_vm_flags_for(addr: usize) -> Result<String, Box<dyn std::error::Error>> {
        let smaps = std::fs::read_to_string("/proc/self/smaps")?;
        let mut matched = false;
        for line in smaps.lines() {
            if let Some((range, _)) = line.split_once(' ')
                && let Some((start_hex, end_hex)) = range.split_once('-')
                && let (Ok(start), Ok(end)) = (
                    usize::from_str_radix(start_hex, 16),
                    usize::from_str_radix(end_hex, 16),
                )
            {
                matched = addr >= start && addr < end;
                continue;
            }
            if matched && let Some(flags) = line.strip_prefix("VmFlags:") {
                return Ok(flags.trim().to_string());
            }
        }
        Err(format!("mapping for {addr:#x} not found in /proc/self/smaps").into())
    }

    #[cfg(target_os = "linux")]
    fn open_fd_count() -> Result<usize, Box<dyn std::error::Error>> {
        Ok(std::fs::read_dir("/proc/self/fd")?.count())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn locked_buf_vm_lck_smaps_flags_and_no_fd_leak() -> Result<(), Box<dyn std::error::Error>> {
        const CHILD: &str = "KMS_TEST_LOCKED_BUF_CHILD";
        if std::env::var_os(CHILD).is_none() {
            // VmLck and the descriptor table are shared with other tests in this process.
            let status = std::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "locked_buf::tests::locked_buf_vm_lck_smaps_flags_and_no_fd_leak",
                ])
                .env(CHILD, "1")
                .status()?;
            assert!(
                status.success(),
                "locked buffer subprocess failed: {status}"
            );
            return Ok(());
        }

        let before_lck = read_vm_lck_kib()?;
        let page_kib = (os_page_size() / 1024) as u64;

        let buf = LockedBuf::<32>::zeroed()?;
        assert_eq!(buf.backing(), LockedBacking::MmapMlock);
        let during_lck = read_vm_lck_kib()?;
        assert!(
            during_lck >= before_lck + page_kib,
            "expected VmLck increase >= {page_kib} kB (before={before_lck}, during={during_lck})"
        );
        let flags = read_smaps_vm_flags_for(buf.as_bytes().as_ptr() as usize)?;
        assert!(
            flags.split_whitespace().any(|f| f == "dd"),
            "missing dd (MADV_DONTDUMP) in VmFlags: {flags}"
        );
        assert!(
            flags.split_whitespace().any(|f| f == "dc"),
            "missing dc (MADV_DONTFORK) in VmFlags: {flags}"
        );
        drop(buf);

        let fds_before = open_fd_count()?;
        let secret = LockedBuf::<48>::zeroed_secret_mem()?;
        let fds_during = open_fd_count()?;
        assert_eq!(
            fds_during, fds_before,
            "zeroed_secret_mem leaked a file descriptor"
        );
        let sflags = read_smaps_vm_flags_for(secret.as_bytes().as_ptr() as usize)?;
        assert!(
            sflags.split_whitespace().any(|f| f == "dd"),
            "secret_mem missing dd in VmFlags: {sflags}"
        );
        assert!(
            sflags.split_whitespace().any(|f| f == "dc"),
            "secret_mem missing dc in VmFlags: {sflags}"
        );
        drop(secret);
        Ok(())
    }
}
