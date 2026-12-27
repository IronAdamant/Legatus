//! Minimal pure-`std` Win32 ABI constants, `#[repr(C)]` structs, and `extern "system"`
//! declarations required by [`super::windows`] for Mandatory Integrity Control (Low-IL)
//! and Job Object process-tree containment. Zero external crates.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

pub(super) type Handle = *mut core::ffi::c_void;
pub(super) type Bool = i32;
pub(super) type Dword = u32;
pub(super) type Word = u16;
pub(super) type Lpcwstr = *const u16;
pub(super) type Lpwstr = *mut u16;
pub(super) type Psid = *mut core::ffi::c_void;
pub(super) type Pvoid = *mut core::ffi::c_void;

pub(super) const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;
pub(super) const TOKEN_ASSIGN_PRIMARY: Dword = 0x0001;
pub(super) const TOKEN_DUPLICATE: Dword = 0x0002;
pub(super) const TOKEN_QUERY: Dword = 0x0008;
pub(super) const TOKEN_ADJUST_DEFAULT: Dword = 0x0080;
pub(super) const MAXIMUM_ALLOWED: Dword = 0x0200_0000;
pub(super) const SECURITY_IMPERSONATION: Dword = 2;
pub(super) const TOKEN_PRIMARY: Dword = 1;
pub(super) const TOKEN_INTEGRITY_LEVEL: Dword = 25;
pub(super) const SE_GROUP_INTEGRITY: Dword = 0x0000_0020;
pub(super) const SECURITY_MANDATORY_MEDIUM_RID: Dword = 0x0000_2000;

pub(super) const CREATE_SUSPENDED: Dword = 0x0000_0004;
pub(super) const CREATE_UNICODE_ENVIRONMENT: Dword = 0x0000_0400;
pub(super) const CREATE_NO_WINDOW: Dword = 0x0800_0000;
pub(super) const STARTF_USESTDHANDLES: Dword = 0x0000_0100;
pub(super) const HANDLE_FLAG_INHERIT: Dword = 0x0000_0001;
pub(super) const WAIT_OBJECT_0: Dword = 0x0000_0000;
pub(super) const WAIT_TIMEOUT: Dword = 0x0000_0102;
pub(super) const INFINITE: Dword = 0xFFFF_FFFF;
pub(super) const CTRL_C_EVENT: Dword = 0;
pub(super) const CTRL_BREAK_EVENT: Dword = 1;
pub(super) const GENERIC_READ: Dword = 0x8000_0000;
pub(super) const FILE_SHARE_RW: Dword = 0x0000_0003;
pub(super) const OPEN_EXISTING: Dword = 3;

pub(super) const JOB_OBJECT_EXTENDED_LIMIT_INFO: Dword = 9;
pub(super) const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: Dword = 0x0000_2000;
pub(super) const SE_FILE_OBJECT: Dword = 1;
pub(super) const LABEL_SECURITY_INFORMATION: Dword = 0x0000_0010;
pub(super) const SDDL_REVISION_1: Dword = 1;

#[repr(C)]
pub(super) struct SidAndAttributes {
    pub(super) sid: Psid,
    pub(super) attributes: Dword,
}

#[repr(C)]
pub(super) struct TokenMandatoryLabel {
    pub(super) label: SidAndAttributes,
}

#[repr(C)]
pub(super) struct SecurityAttributes {
    pub(super) n_length: Dword,
    pub(super) lp_security_descriptor: Pvoid,
    pub(super) b_inherit_handle: Bool,
}

#[repr(C)]
pub(super) struct StartupInfoW {
    pub(super) cb: Dword,
    pub(super) lp_reserved: Lpwstr,
    pub(super) lp_desktop: Lpwstr,
    pub(super) lp_title: Lpwstr,
    pub(super) dw_x: Dword,
    pub(super) dw_y: Dword,
    pub(super) dw_x_size: Dword,
    pub(super) dw_y_size: Dword,
    pub(super) dw_x_count_chars: Dword,
    pub(super) dw_y_count_chars: Dword,
    pub(super) dw_fill_attribute: Dword,
    pub(super) dw_flags: Dword,
    pub(super) w_show_window: Word,
    pub(super) cb_reserved2: Word,
    pub(super) lp_reserved2: *mut u8,
    pub(super) h_std_input: Handle,
    pub(super) h_std_output: Handle,
    pub(super) h_std_error: Handle,
}

#[repr(C)]
pub(super) struct ProcessInformation {
    pub(super) h_process: Handle,
    pub(super) h_thread: Handle,
    pub(super) dw_process_id: Dword,
    pub(super) dw_thread_id: Dword,
}

#[repr(C)]
pub(super) struct JobObjectBasicLimitInformation {
    pub(super) per_process_user_time_limit: i64,
    pub(super) per_job_user_time_limit: i64,
    pub(super) limit_flags: Dword,
    pub(super) minimum_working_set_size: usize,
    pub(super) maximum_working_set_size: usize,
    pub(super) active_process_limit: Dword,
    pub(super) affinity: usize,
    pub(super) priority_class: Dword,
    pub(super) scheduling_class: Dword,
}

#[repr(C)]
pub(super) struct IoCounters {
    pub(super) read_op: u64,
    pub(super) write_op: u64,
    pub(super) other_op: u64,
    pub(super) read_tx: u64,
    pub(super) write_tx: u64,
    pub(super) other_tx: u64,
}

#[repr(C)]
pub(super) struct JobObjectExtendedLimitInformation {
    pub(super) basic_limit_information: JobObjectBasicLimitInformation,
    pub(super) io_info: IoCounters,
    pub(super) process_memory_limit: usize,
    pub(super) job_memory_limit: usize,
    pub(super) peak_process_memory_used: usize,
    pub(super) peak_job_memory_used: usize,
}

#[link(name = "kernel32")]
extern "system" {
    pub(super) fn GetCurrentProcess() -> Handle;
    pub(super) fn GetLastError() -> Dword;
    pub(super) fn CloseHandle(h: Handle) -> Bool;
    pub(super) fn LocalFree(ptr: Pvoid) -> Pvoid;
    pub(super) fn CreateJobObjectW(attrs: Pvoid, name: Lpcwstr) -> Handle;
    pub(super) fn SetInformationJobObject(
        job: Handle,
        class: Dword,
        info: Pvoid,
        len: Dword,
    ) -> Bool;
    pub(super) fn AssignProcessToJobObject(job: Handle, proc_h: Handle) -> Bool;
    pub(super) fn TerminateJobObject(job: Handle, exit_code: Dword) -> Bool;
    pub(super) fn ResumeThread(thread: Handle) -> Dword;
    pub(super) fn WaitForSingleObject(h: Handle, ms: Dword) -> Dword;
    pub(super) fn GetExitCodeProcess(h: Handle, code: *mut Dword) -> Bool;
    pub(super) fn SetConsoleCtrlHandler(
        handler: Option<extern "system" fn(Dword) -> Bool>,
        add: Bool,
    ) -> Bool;
    pub(super) fn CreatePipe(
        read: *mut Handle,
        write: *mut Handle,
        sa: *const SecurityAttributes,
        size: Dword,
    ) -> Bool;
    pub(super) fn SetHandleInformation(h: Handle, mask: Dword, flags: Dword) -> Bool;
    pub(super) fn CreateFileW(
        name: Lpcwstr,
        access: Dword,
        share: Dword,
        sa: *const SecurityAttributes,
        disp: Dword,
        flags: Dword,
        tmpl: Handle,
    ) -> Handle;
}

#[link(name = "advapi32")]
extern "system" {
    pub(super) fn OpenProcessToken(proc_h: Handle, access: Dword, token: *mut Handle) -> Bool;
    pub(super) fn DuplicateTokenEx(
        existing: Handle,
        access: Dword,
        attrs: Pvoid,
        imp: Dword,
        tok_type: Dword,
        new_tok: *mut Handle,
    ) -> Bool;
    pub(super) fn ConvertStringSidToSidW(s: Lpcwstr, sid: *mut Psid) -> Bool;
    pub(super) fn SetTokenInformation(token: Handle, class: Dword, info: Pvoid, len: Dword)
        -> Bool;
    pub(super) fn GetTokenInformation(
        token: Handle,
        class: Dword,
        info: Pvoid,
        len: Dword,
        ret_len: *mut Dword,
    ) -> Bool;
    pub(super) fn GetSidSubAuthorityCount(sid: Psid) -> *mut u8;
    pub(super) fn GetSidSubAuthority(sid: Psid, sub_authority: Dword) -> *mut Dword;
    pub(super) fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        s: Lpcwstr,
        rev: Dword,
        sd: *mut Pvoid,
        size: *mut Dword,
    ) -> Bool;
    pub(super) fn GetSecurityDescriptorSacl(
        sd: Pvoid,
        present: *mut Bool,
        sacl: *mut Pvoid,
        defaulted: *mut Bool,
    ) -> Bool;
    pub(super) fn SetNamedSecurityInfoW(
        name: Lpwstr,
        obj_type: Dword,
        sec_info: Dword,
        owner: Psid,
        group: Psid,
        dacl: Pvoid,
        sacl: Pvoid,
    ) -> Dword;
    pub(super) fn CreateProcessAsUserW(
        token: Handle,
        app: Lpcwstr,
        cmdline: Lpwstr,
        proc_attr: Pvoid,
        thread_attr: Pvoid,
        inherit: Bool,
        flags: Dword,
        env: Pvoid,
        cwd: Lpcwstr,
        si: *const StartupInfoW,
        pi: *mut ProcessInformation,
    ) -> Bool;
}

/// RAII owner for a Win32 kernel handle closed automatically on `Drop`.
pub(super) struct OwnedHandle(pub(super) Handle);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `OwnedHandle` exclusively owns a valid Win32 kernel handle.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Encodes `s` as a NUL-terminated UTF-16 buffer for Win32 `*W` APIs.
pub(super) fn wide_nul(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(core::iter::once(0)).collect()
}

/// Builds a case-insensitively sorted, double-NUL-terminated UTF-16 Win32 environment block.
pub(super) fn build_utf16_env_block(pairs: &[(String, String)]) -> Vec<u16> {
    let mut sorted = pairs.to_vec();
    sorted.sort_by(|a, b| a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase()));
    let mut block = Vec::new();
    for (k, v) in sorted {
        if k.is_empty() || k.contains(['=', '\0']) || v.contains('\0') {
            continue;
        }
        block.extend(OsStr::new(&k).encode_wide());
        block.push(b'=' as u16);
        block.extend(OsStr::new(&v).encode_wide());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

#[repr(C)]
struct EmptyAcl {
    acl_revision: u8,
    sbz1: u8,
    acl_size: u16,
    ace_count: u16,
    sbz2: u16,
}

/// Clears any explicit mandatory integrity label on `path` by applying a valid
/// empty 8-byte Win32 `ACL` (`AclRevision = 2, AceCount = 0`), returning `path`
/// and its descendants to Windows' default unlabeled (= Medium-IL) state.
pub(super) fn clear_integrity_label(path: &Path) -> Result<(), String> {
    let mut name_w = wide_nul(path.as_os_str());
    let mut empty = EmptyAcl {
        acl_revision: 2,
        sbz1: 0,
        acl_size: 8,
        ace_count: 0,
        sbz2: 0,
    };
    // SAFETY: `empty` is a valid Win32 `ACL` header (`sizeof == 8`, `AceCount == 0`)
    // passed with `LABEL_SECURITY_INFORMATION` (leaves DACLs untouched, zero elevation).
    let status = unsafe {
        SetNamedSecurityInfoW(
            name_w.as_mut_ptr(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            (&mut empty as *mut EmptyAcl).cast(),
        )
    };
    if status != 0 {
        return Err(format!(
            "SetNamedSecurityInfoW(clear '{}') status={status}",
            path.display()
        ));
    }
    Ok(())
}

/// Applies an SDDL mandatory integrity label to `path` without requiring admin privileges.
pub(super) fn set_integrity_label(path: &Path, sddl: &str) -> Result<(), String> {
    let sddl_w = wide_nul(OsStr::new(sddl));
    let mut name_w = wide_nul(path.as_os_str());
    let mut sd: Pvoid = ptr::null_mut();
    let mut present: Bool = 0;
    let mut sacl: Pvoid = ptr::null_mut();
    let mut defaulted: Bool = 0;
    // SAFETY: `sd` is freed via `LocalFree` on every path after `SetNamedSecurityInfoW`.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        ) == 0
        {
            return Err(format!("ConvertStringSD err={}", GetLastError()));
        }
        if GetSecurityDescriptorSacl(sd, &mut present, &mut sacl, &mut defaulted) == 0 {
            LocalFree(sd);
            return Err(format!("GetSecurityDescriptorSacl err={}", GetLastError()));
        }
        let status = SetNamedSecurityInfoW(
            name_w.as_mut_ptr(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            sacl,
        );
        LocalFree(sd);
        if status != 0 {
            if status == 5 {
                return Err(format!(
                    "SetNamedSecurityInfoW('{}') status=5 (Access Denied: Windows Low-IL labeling requires Full Control / WRITE_OWNER; secondary drives like D:\\ default to Modify-only — grant Full Control once with: icacls \"{}\" /grant \"%USERNAME%:(OI)(CI)F\" /T /C)",
                    path.display(),
                    path.display()
                ));
            }
            return Err(format!(
                "SetNamedSecurityInfoW('{}') status={status}",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Creates a Win32 anonymous pipe with only the child-facing end inheritable.
pub(super) fn make_pipe(parent_reads: bool) -> Result<(Handle, Handle), String> {
    let sa = SecurityAttributes {
        n_length: core::mem::size_of::<SecurityAttributes>() as Dword,
        lp_security_descriptor: ptr::null_mut(),
        b_inherit_handle: 1,
    };
    let (mut rd, mut wr): (Handle, Handle) = (ptr::null_mut(), ptr::null_mut());
    // SAFETY: `CreatePipe` initializes both valid handles when returning non-zero.
    unsafe {
        if CreatePipe(&mut rd, &mut wr, &sa, 0) == 0 {
            return Err(format!("CreatePipe err={}", GetLastError()));
        }
        let non_inherit = if parent_reads { rd } else { wr };
        if SetHandleInformation(non_inherit, HANDLE_FLAG_INHERIT, 0) == 0 {
            CloseHandle(rd);
            CloseHandle(wr);
            return Err(format!("SetHandleInformation err={}", GetLastError()));
        }
    }
    Ok((rd, wr))
}

/// Opens the Windows `NUL` device as an inheritable read-only handle for child stdin.
pub(super) fn open_nul_read() -> Result<OwnedHandle, String> {
    let sa = SecurityAttributes {
        n_length: core::mem::size_of::<SecurityAttributes>() as Dword,
        lp_security_descriptor: ptr::null_mut(),
        b_inherit_handle: 1,
    };
    let nul_w = wide_nul(OsStr::new("NUL"));
    // SAFETY: Opens Windows `NUL` device as an inheritable read-only handle for child stdin.
    let h = unsafe {
        CreateFileW(
            nul_w.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_RW,
            &sa,
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        // SAFETY: `GetLastError` reads the calling thread's last Win32 error code with no side effects.
        let err = unsafe { GetLastError() };
        return Err(format!("CreateFileW(NUL) err={err}"));
    }
    Ok(OwnedHandle(h))
}
