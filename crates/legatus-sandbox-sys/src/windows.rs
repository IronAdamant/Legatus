//! Windows native kernel write-fence and process-tree sandbox (`WindowsLowIlSandbox`).
//!
//! First principles:
//! - Uses Windows Mandatory Integrity Control (Low Integrity `S-1-16-4096` + `NO_WRITE_UP`)
//!   derived directly from the current non-elevated user's process token (`DuplicateTokenEx`
//!   + `SetTokenInformation(TokenIntegrityLevel)`), requiring ZERO admin privileges.
//! - Spawns the child `CREATE_SUSPENDED` via `CreateProcessAsUserW`, attaches it to a
//!   Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), and resumes it so
//!   timeout/Drop terminates the entire descendant process tree atomically in the kernel.
//! - Stamps Low Integrity (`S:(ML;OICI;NW;;;LW)`) strictly on explicitly allowed writable
//!   paths, protects `.git`/`.sigillum` at Medium Integrity (`S:(ML;OICI;NW;;;ME)`), and
//!   restores Medium Integrity on non-ephemeral user directories in `Drop`.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;

use crate::windows_abi::{
    AssignProcessToJobObject, Bool, CloseHandle,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, CreateFileW,
    CreateJobObjectW, CreatePipe, CreateProcessAsUserW, DuplicateTokenEx, Dword, GetCurrentProcess,
    GetExitCodeProcess, GetLastError, GetSecurityDescriptorSacl, Handle,
    JobObjectExtendedLimitInformation, LocalFree, OpenProcessToken, ProcessInformation, Psid,
    Pvoid, ResumeThread, SecurityAttributes, SetHandleInformation, SetInformationJobObject,
    SetNamedSecurityInfoW, SetTokenInformation, SidAndAttributes, StartupInfoW, TerminateJobObject,
    TokenMandatoryLabel, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT, FILE_SHARE_RW, GENERIC_READ, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE, JOB_OBJECT_EXTENDED_LIMIT_INFO, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    LABEL_SECURITY_INFORMATION, MAXIMUM_ALLOWED, OPEN_EXISTING, SDDL_REVISION_1,
    SECURITY_IMPERSONATION, SE_FILE_OBJECT, SE_GROUP_INTEGRITY, STARTF_USESTDHANDLES,
    TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_INTEGRITY_LEVEL,
    TOKEN_PRIMARY, TOKEN_QUERY, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use crate::{
    quote_windows_arg, strip_win_verbatim, IsolationTier, KernelProbe, KernelSandboxSpec,
    SandboxSysError,
};

struct OwnedHandle(Handle);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `OwnedHandle` owns a valid Win32 kernel handle opened by this module.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Live Windows Low-IL + Job-Object child handle with RAII cleanup.
pub(crate) struct WindowsKernelChild {
    pid: u32,
    process: OwnedHandle,
    job: OwnedHandle,
    stdin: Option<File>,
    stdout: Option<File>,
    stderr: Option<File>,
    restore_medium: Vec<PathBuf>,
    exited_code: Option<i32>,
}

// SAFETY: Win32 process/job handles are kernel objects safe to move across threads.
unsafe impl Send for WindowsKernelChild {}

impl WindowsKernelChild {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn take_stdin(&mut self) -> Option<File> {
        self.stdin.take()
    }

    pub fn take_stdout(&mut self) -> Option<File> {
        self.stdout.take()
    }

    pub fn take_stderr(&mut self) -> Option<File> {
        self.stderr.take()
    }

    pub fn try_wait(&mut self) -> Result<Option<i32>, String> {
        if let Some(code) = self.exited_code {
            return Ok(Some(code));
        }
        // SAFETY: `self.process.0` is a valid process handle owned by `self`.
        let wait = unsafe { WaitForSingleObject(self.process.0, 0) };
        match wait {
            WAIT_TIMEOUT => Ok(None),
            WAIT_OBJECT_0 => {
                let mut code: Dword = 0;
                // SAFETY: `self.process.0` is signaled (exited); `code` is valid stack storage.
                let ok = unsafe { GetExitCodeProcess(self.process.0, &mut code) };
                if ok == 0 {
                    return Err("GetExitCodeProcess failed".into());
                }
                let signed = code as i32;
                self.exited_code = Some(signed);
                Ok(Some(signed))
            }
            other => Err(format!("WaitForSingleObject failed: status={other}")),
        }
    }

    pub fn kill_tree(&mut self) {
        if !self.job.0.is_null() {
            // SAFETY: Terminating the Job Object atomically kills child + all descendants.
            unsafe {
                TerminateJobObject(self.job.0, 1);
                WaitForSingleObject(self.process.0, 2_000);
            }
        }
    }
}

impl Drop for WindowsKernelChild {
    fn drop(&mut self) {
        if self.exited_code.is_none() {
            self.kill_tree();
        }
        for path in &self.restore_medium {
            let _ = set_medium_integrity(path);
        }
    }
}

/// Probes whether the current Windows process can derive a Low-IL token and Job Object.
pub(crate) fn probe() -> KernelProbe {
    match create_low_il_token().and_then(|_| create_kill_job()) {
        Ok(_) => KernelProbe {
            supported: true,
            tier: IsolationTier::KernelWindowsLowIl,
            detail: "Windows Mandatory Integrity Control (Low-IL NO_WRITE_UP) + Job Object ready"
                .into(),
        },
        Err(e) => KernelProbe {
            supported: false,
            tier: IsolationTier::PolicyOnly,
            detail: format!("Windows Low-IL / Job Object unavailable: {e}"),
        },
    }
}

/// Spawns `spec` inside a Windows Low-IL token + Job Object with RAII SACL fencing.
pub(crate) fn spawn(spec: &KernelSandboxSpec) -> Result<WindowsKernelChild, SandboxSysError> {
    let resolved_exe = resolve_windows_exe(&spec.binary, &spec.env_pairs)?;
    let low_tok = create_low_il_token().map_err(SandboxSysError::SpawnFailed)?;
    let job = create_kill_job().map_err(SandboxSysError::SpawnFailed)?;

    let mut restore_medium: Vec<PathBuf> = Vec::new();
    for raw in &spec.writable_paths {
        let p = strip_win_verbatim(&fs::canonicalize(raw).unwrap_or_else(|_| raw.clone()));
        if !p.exists() {
            continue;
        }
        let sddl = if p.is_dir() {
            "S:(ML;OICI;NW;;;LW)"
        } else {
            "S:(ML;;NW;;;LW)"
        };
        if let Err(e) = set_integrity_label(&p, sddl) {
            for prev in &restore_medium {
                let _ = set_medium_integrity(prev);
            }
            return Err(SandboxSysError::SpawnFailed(e));
        }
        let is_ephemeral = spec.ephemeral_writable_paths.iter().any(|e| {
            let ec = strip_win_verbatim(&fs::canonicalize(e).unwrap_or_else(|_| e.clone()));
            let ps = p.to_string_lossy().to_ascii_lowercase();
            let es = ec.to_string_lossy().to_ascii_lowercase();
            ps == es || ps.starts_with(&format!("{es}\\"))
        });
        if !is_ephemeral {
            restore_medium.push(p);
        }
    }
    for denied in &spec.denied_write_paths {
        let p = strip_win_verbatim(&fs::canonicalize(denied).unwrap_or_else(|_| denied.clone()));
        if p.exists() {
            let _ = set_medium_integrity(&p);
        }
    }

    match spawn_with_handles(spec, &resolved_exe, low_tok.0, job, restore_medium.clone()) {
        Ok(child) => Ok(child),
        Err(e) => {
            for p in &restore_medium {
                let _ = set_medium_integrity(p);
            }
            Err(e)
        }
    }
}

fn spawn_with_handles(
    spec: &KernelSandboxSpec,
    exe: &Path,
    low_tok: Handle,
    job: OwnedHandle,
    restore_medium: Vec<PathBuf>,
) -> Result<WindowsKernelChild, SandboxSysError> {
    let (stdin_child, stdin_parent) = if spec.stdin_piped {
        let (r, w) = make_pipe(false).map_err(SandboxSysError::SpawnFailed)?;
        // SAFETY: `w` is a fresh pipe write handle exclusively owned by `File`.
        let file = unsafe { File::from_raw_handle(w) };
        (OwnedHandle(r), Some(file))
    } else {
        (open_nul_read().map_err(SandboxSysError::SpawnFailed)?, None)
    };
    let (out_r, out_w) = make_pipe(true).map_err(SandboxSysError::SpawnFailed)?;
    let (err_r, err_w) = make_pipe(true).map_err(SandboxSysError::SpawnFailed)?;
    let (out_w_guard, err_w_guard) = (OwnedHandle(out_w), OwnedHandle(err_w));
    // SAFETY: `out_r` is a fresh pipe read handle exclusively owned by `stdout_file`.
    let stdout_file = unsafe { File::from_raw_handle(out_r) };
    // SAFETY: `err_r` is a fresh pipe read handle exclusively owned by `stderr_file`.
    let stderr_file = unsafe { File::from_raw_handle(err_r) };

    let mut cmdline = quote_windows_arg(&exe.to_string_lossy());
    for a in &spec.args {
        cmdline.push(' ');
        cmdline.push_str(&quote_windows_arg(a));
    }
    let app_w = wide_nul(exe.as_os_str());
    let mut cmd_w = wide_nul(OsStr::new(&cmdline));
    let cwd_w = wide_nul(strip_win_verbatim(&spec.cwd).as_os_str());
    let mut env_block = build_utf16_env_block(&spec.env_pairs);

    // SAFETY: All pointers reference live stack/Vec buffers for the duration of `CreateProcessAsUserW`.
    unsafe {
        let mut si: StartupInfoW = core::mem::zeroed();
        si.cb = core::mem::size_of::<StartupInfoW>() as Dword;
        si.dw_flags = STARTF_USESTDHANDLES;
        si.h_std_input = stdin_child.0;
        si.h_std_output = out_w_guard.0;
        si.h_std_error = err_w_guard.0;

        let mut pi: ProcessInformation = core::mem::zeroed();
        let ok = CreateProcessAsUserW(
            low_tok,
            app_w.as_ptr(),
            cmd_w.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
            1,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
            env_block.as_mut_ptr().cast(),
            cwd_w.as_ptr(),
            &si,
            &mut pi,
        );
        drop(stdin_child);
        drop(out_w_guard);
        drop(err_w_guard);
        if ok == 0 {
            return Err(SandboxSysError::SpawnFailed(format!(
                "CreateProcessAsUserW('{}') failed: err={}",
                exe.display(),
                GetLastError()
            )));
        }
        let proc_h = OwnedHandle(pi.h_process);
        let thread_h = OwnedHandle(pi.h_thread);
        if AssignProcessToJobObject(job.0, proc_h.0) == 0 {
            let err = GetLastError();
            TerminateJobObject(job.0, 1);
            return Err(SandboxSysError::SpawnFailed(format!(
                "AssignProcessToJobObject failed: err={err}"
            )));
        }
        ResumeThread(thread_h.0);
        drop(thread_h);
        Ok(WindowsKernelChild {
            pid: pi.dw_process_id,
            process: proc_h,
            job,
            stdin: stdin_parent,
            stdout: Some(stdout_file),
            stderr: Some(stderr_file),
            restore_medium,
            exited_code: None,
        })
    }
}

fn create_low_il_token() -> Result<OwnedHandle, String> {
    // SAFETY: Standard Win32 token derivation with checked return codes and owned handles.
    unsafe {
        let mut cur: Handle = ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_ADJUST_DEFAULT | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY,
            &mut cur,
        ) == 0
        {
            return Err(format!("OpenProcessToken err={}", GetLastError()));
        }
        let cur_g = OwnedHandle(cur);
        let mut low: Handle = ptr::null_mut();
        if DuplicateTokenEx(
            cur_g.0,
            MAXIMUM_ALLOWED,
            ptr::null_mut(),
            SECURITY_IMPERSONATION,
            TOKEN_PRIMARY,
            &mut low,
        ) == 0
        {
            return Err(format!("DuplicateTokenEx err={}", GetLastError()));
        }
        let low_g = OwnedHandle(low);
        let sid_w = wide_nul(OsStr::new("S-1-16-4096"));
        let mut sid: Psid = ptr::null_mut();
        if ConvertStringSidToSidW(sid_w.as_ptr(), &mut sid) == 0 {
            return Err(format!("ConvertStringSidToSidW err={}", GetLastError()));
        }
        let mut tml = TokenMandatoryLabel {
            label: SidAndAttributes {
                sid,
                attributes: SE_GROUP_INTEGRITY,
            },
        };
        let ok = SetTokenInformation(
            low_g.0,
            TOKEN_INTEGRITY_LEVEL,
            (&mut tml as *mut TokenMandatoryLabel).cast(),
            core::mem::size_of::<TokenMandatoryLabel>() as Dword,
        );
        LocalFree(sid);
        if ok == 0 {
            return Err(format!("SetTokenInformation err={}", GetLastError()));
        }
        Ok(low_g)
    }
}

fn create_kill_job() -> Result<OwnedHandle, String> {
    // SAFETY: Standard anonymous Job Object creation with `KILL_ON_JOB_CLOSE`.
    unsafe {
        let job = CreateJobObjectW(ptr::null_mut(), ptr::null());
        if job.is_null() {
            return Err(format!("CreateJobObjectW err={}", GetLastError()));
        }
        let job_g = OwnedHandle(job);
        let mut info: JobObjectExtendedLimitInformation = core::mem::zeroed();
        info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if SetInformationJobObject(
            job_g.0,
            JOB_OBJECT_EXTENDED_LIMIT_INFO,
            (&mut info as *mut JobObjectExtendedLimitInformation).cast(),
            core::mem::size_of::<JobObjectExtendedLimitInformation>() as Dword,
        ) == 0
        {
            return Err(format!("SetInformationJobObject err={}", GetLastError()));
        }
        Ok(job_g)
    }
}

fn set_medium_integrity(path: &Path) -> Result<(), String> {
    let sddl = if path.is_dir() {
        "S:(ML;OICI;NW;;;ME)"
    } else {
        "S:(ML;;NW;;;ME)"
    };
    set_integrity_label(path, sddl)
}

fn set_integrity_label(path: &Path, sddl: &str) -> Result<(), String> {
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
            return Err(format!(
                "SetNamedSecurityInfoW('{}') status={status}",
                path.display()
            ));
        }
    }
    Ok(())
}

fn make_pipe(parent_reads: bool) -> Result<(Handle, Handle), String> {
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

fn open_nul_read() -> Result<OwnedHandle, String> {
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

fn resolve_windows_exe(
    binary: &Path,
    env_pairs: &[(String, String)],
) -> Result<PathBuf, SandboxSysError> {
    if binary.components().count() > 1 {
        if binary.is_file() {
            return Ok(strip_win_verbatim(binary));
        }
        let with_exe = binary.with_extension("exe");
        if with_exe.is_file() {
            return Ok(strip_win_verbatim(&with_exe));
        }
        return Err(SandboxSysError::SpawnFailed(format!(
            "binary not found: '{}'",
            binary.display()
        )));
    }
    let name = binary.to_string_lossy();
    let path_val = env_pairs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
        .map(|(_, v)| v.clone())
        .or_else(|| std::env::var("PATH").ok())
        .unwrap_or_default();
    for dir in std::env::split_paths(&path_val) {
        let direct = dir.join(name.as_ref());
        if direct.is_file() {
            return Ok(strip_win_verbatim(&direct));
        }
        let exe = dir.join(format!("{name}.exe"));
        if exe.is_file() {
            return Ok(strip_win_verbatim(&exe));
        }
    }
    Err(SandboxSysError::SpawnFailed(format!(
        "executable '{}' not found on PATH",
        binary.display()
    )))
}

fn build_utf16_env_block(pairs: &[(String, String)]) -> Vec<u16> {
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

fn wide_nul(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(core::iter::once(0)).collect()
}
