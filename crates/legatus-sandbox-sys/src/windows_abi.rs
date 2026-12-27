//! Minimal pure-`std` Win32 ABI constants, `#[repr(C)]` structs, and `extern "system"`
//! declarations required by [`super::windows`] for Mandatory Integrity Control (Low-IL)
//! and Job Object process-tree containment. Zero external crates.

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

pub(super) const CREATE_SUSPENDED: Dword = 0x0000_0004;
pub(super) const CREATE_UNICODE_ENVIRONMENT: Dword = 0x0000_0400;
pub(super) const CREATE_NO_WINDOW: Dword = 0x0800_0000;
pub(super) const STARTF_USESTDHANDLES: Dword = 0x0000_0100;
pub(super) const HANDLE_FLAG_INHERIT: Dword = 0x0000_0001;
pub(super) const WAIT_OBJECT_0: Dword = 0x0000_0000;
pub(super) const WAIT_TIMEOUT: Dword = 0x0000_0102;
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
