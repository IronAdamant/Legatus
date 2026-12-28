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
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;

use crate::deny_placeholder::{materialize_missing_denied, remove_placeholders};
use crate::policy_win::is_under_any_win_path;
use crate::windows_abi::{
    build_utf16_env_block, clear_integrity_label, make_pipe, open_nul_read, set_integrity_label,
    wide_nul, AssignProcessToJobObject, Bool, ConvertStringSidToSidW, CreateJobObjectW,
    CreateProcessAsUserW, DuplicateTokenEx, Dword, GetCurrentProcess, GetExitCodeProcess,
    GetLastError, GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, Handle,
    JobObjectExtendedLimitInformation, LocalFree, OpenProcessToken, OwnedHandle,
    ProcessInformation, Psid, ResumeThread, SetConsoleCtrlHandler, SetInformationJobObject,
    SetTokenInformation, SidAndAttributes, StartupInfoW, TerminateJobObject, TokenMandatoryLabel,
    WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    CTRL_BREAK_EVENT, CTRL_C_EVENT, INFINITE, JOB_OBJECT_EXTENDED_LIMIT_INFO,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, MAXIMUM_ALLOWED, SECURITY_IMPERSONATION,
    SECURITY_MANDATORY_MEDIUM_RID, SE_GROUP_INTEGRITY, STARTF_USESTDHANDLES, TOKEN_ADJUST_DEFAULT,
    TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_INTEGRITY_LEVEL, TOKEN_PRIMARY, TOKEN_QUERY,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use crate::{
    quote_windows_arg, strip_win_verbatim, IsolationTier, KernelProbe, KernelSandboxSpec,
    SandboxSysError,
};

extern "system" fn ignore_ctrl_c_in_wrapper(ctrl_type: Dword) -> Bool {
    i32::from(ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT)
}

pub(crate) struct CtrlHandlerGuard;

impl CtrlHandlerGuard {
    pub(crate) fn install() -> Self {
        // SAFETY: Registers a pure signal-safe Win32 console handler matching the ABI signature.
        unsafe {
            SetConsoleCtrlHandler(Some(ignore_ctrl_c_in_wrapper), 1);
        }
        Self
    }
}

pub(crate) fn wait_interactive_child(child: &mut std::process::Child) -> Result<i32, String> {
    let _ctrl_guard = CtrlHandlerGuard::install();
    let st = child.wait().map_err(|e| e.to_string())?;
    Ok(st.code().unwrap_or(1))
}

impl Drop for CtrlHandlerGuard {
    fn drop(&mut self) {
        // SAFETY: Removes the exact handler registered by `CtrlHandlerGuard::install`.
        unsafe {
            SetConsoleCtrlHandler(Some(ignore_ctrl_c_in_wrapper), 0);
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
    inherit_stdio: bool,
    exited_code: Option<i32>,
    placeholders: Vec<PathBuf>,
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

    pub fn wait_blocking(&mut self) -> Result<i32, String> {
        if let Some(code) = self.exited_code {
            return Ok(code);
        }
        let _ctrl_guard = self.inherit_stdio.then(CtrlHandlerGuard::install);
        // SAFETY: `self.process.0` is a valid Win32 process handle owned by `self`.
        let wait = unsafe { WaitForSingleObject(self.process.0, INFINITE) };
        if wait != WAIT_OBJECT_0 {
            return Err(format!("WaitForSingleObject(INFINITE) failed: {wait}"));
        }
        let mut code: Dword = 0;
        // SAFETY: `self.process.0` is signaled (exited); `code` is valid stack storage.
        if unsafe { GetExitCodeProcess(self.process.0, &mut code) } == 0 {
            return Err("GetExitCodeProcess failed".into());
        }
        let signed = code as i32;
        self.exited_code = Some(signed);
        Ok(signed)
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
        restore_default_labels(&self.restore_medium);
        remove_placeholders(&self.placeholders);
    }
}

/// Probes whether the current Windows process can derive a lower-privilege Low-IL token.
pub(crate) fn probe() -> KernelProbe {
    match ensure_can_lower_integrity()
        .and_then(|_| create_low_il_token())
        .and_then(|_| create_kill_job())
    {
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
    ensure_can_lower_integrity().map_err(SandboxSysError::Unsupported)?;
    let resolved_exe = resolve_windows_exe(&spec.binary, &spec.env_pairs)?;
    let low_tok = create_low_il_token().map_err(SandboxSysError::SpawnFailed)?;
    let job = create_kill_job().map_err(SandboxSysError::SpawnFailed)?;
    let placeholders = materialize_missing_denied(&spec.denied_write_paths, &spec.writable_paths);

    let canonical_ephemeral: Vec<PathBuf> = spec
        .ephemeral_writable_paths
        .iter()
        .map(|e| strip_win_verbatim(&fs::canonicalize(e).unwrap_or_else(|_| e.clone())))
        .collect();
    let mut canonical_writable: Vec<PathBuf> = Vec::new();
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
            restore_default_labels(&restore_medium);
            remove_placeholders(&placeholders);
            return Err(SandboxSysError::SpawnFailed(e));
        }
        canonical_writable.push(p.clone());
        if !is_under_any_win_path(&p, &canonical_ephemeral) {
            restore_medium.push(p);
        }
    }
    for denied in &spec.denied_write_paths {
        let p = strip_win_verbatim(&fs::canonicalize(denied).unwrap_or_else(|_| denied.clone()));
        // On Windows MIC, paths outside `writable_paths` are already Medium-IL by default;
        // skip them so we never rewrite NTFS SACLs on unrelated sibling repos in `cwd`.
        if !p.exists() || !is_under_any_win_path(&p, &canonical_writable) {
            continue;
        }
        if let Err(e) = set_medium_integrity(&p) {
            restore_default_labels(&restore_medium);
            remove_placeholders(&placeholders);
            return Err(SandboxSysError::SpawnFailed(format!(
                "failed protecting denied path '{}' at Medium Integrity: {e}",
                p.display()
            )));
        }
        if !is_under_any_win_path(&p, &canonical_ephemeral) && !restore_medium.contains(&p) {
            restore_medium.push(p);
        }
    }

    match spawn_with_handles(
        spec,
        &resolved_exe,
        low_tok.0,
        job,
        restore_medium.clone(),
        placeholders.clone(),
    ) {
        Ok(child) => Ok(child),
        Err(e) => {
            restore_default_labels(&restore_medium);
            remove_placeholders(&placeholders);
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
    placeholders: Vec<PathBuf>,
) -> Result<WindowsKernelChild, SandboxSysError> {
    let (child_handles, stdin_parent, stdout_file, stderr_file) = if spec.inherit_stdio {
        (None, None, None, None)
    } else {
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
        // SAFETY: `out_r` is a fresh pipe read handle exclusively owned by `stdout_file`.
        let stdout_file = unsafe { File::from_raw_handle(out_r) };
        // SAFETY: `err_r` is a fresh pipe read handle exclusively owned by `stderr_file`.
        let stderr_file = unsafe { File::from_raw_handle(err_r) };
        (
            Some((stdin_child, OwnedHandle(out_w), OwnedHandle(err_w))),
            stdin_parent,
            Some(stdout_file),
            Some(stderr_file),
        )
    };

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
        let mut flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT;
        if let Some((ref in_h, ref out_h, ref err_h)) = child_handles {
            si.dw_flags = STARTF_USESTDHANDLES;
            si.h_std_input = in_h.0;
            si.h_std_output = out_h.0;
            si.h_std_error = err_h.0;
            flags |= CREATE_NO_WINDOW;
        }

        let mut pi: ProcessInformation = core::mem::zeroed();
        let ok = CreateProcessAsUserW(
            low_tok,
            app_w.as_ptr(),
            cmd_w.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
            1,
            flags,
            env_block.as_mut_ptr().cast(),
            cwd_w.as_ptr(),
            &si,
            &mut pi,
        );
        drop(child_handles);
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
            stdout: stdout_file,
            stderr: stderr_file,
            restore_medium,
            inherit_stdio: spec.inherit_stdio,
            exited_code: None,
            placeholders,
        })
    }
}

fn ensure_can_lower_integrity() -> Result<(), String> {
    // SAFETY: Standard read-only `GetTokenInformation(TokenIntegrityLevel)` query on current process.
    unsafe {
        let mut tok: Handle = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return Err(format!("OpenProcessToken(QUERY) err={}", GetLastError()));
        }
        let tok_g = OwnedHandle(tok);
        let mut needed: Dword = 0;
        let _ = GetTokenInformation(
            tok_g.0,
            TOKEN_INTEGRITY_LEVEL,
            ptr::null_mut(),
            0,
            &mut needed,
        );
        if needed == 0 {
            return Err(format!("GetTokenInformation size err={}", GetLastError()));
        }
        let mut aligned = vec![0u64; (needed as usize).div_ceil(8)];
        let buf_bytes = (aligned.len() * 8) as Dword;
        if GetTokenInformation(
            tok_g.0,
            TOKEN_INTEGRITY_LEVEL,
            aligned.as_mut_ptr().cast(),
            buf_bytes,
            &mut needed,
        ) == 0
        {
            return Err(format!("GetTokenInformation err={}", GetLastError()));
        }
        let tml = &*aligned.as_ptr().cast::<TokenMandatoryLabel>();
        let count_ptr = GetSidSubAuthorityCount(tml.label.sid);
        if count_ptr.is_null() || *count_ptr == 0 {
            return Err("invalid integrity SID sub-authority count".into());
        }
        let rid_ptr = GetSidSubAuthority(tml.label.sid, (*count_ptr - 1) as Dword);
        if rid_ptr.is_null() {
            return Err("invalid integrity SID sub-authority".into());
        }
        let rid = *rid_ptr;
        if rid < SECURITY_MANDATORY_MEDIUM_RID {
            return Err(format!(
                "host process already runs below Medium Integrity Level (RID=0x{rid:x}); \
                 run from a normal Medium-IL terminal for nested write-fencing"
            ));
        }
        Ok(())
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

fn restore_default_labels(paths: &[PathBuf]) {
    // Clear in reverse order (denied children first, then allowed parents) back to
    // Windows' default unlabeled (= Medium-IL) state, falling back to explicit ME only if clear fails.
    for path in paths.iter().rev() {
        if clear_integrity_label(path).is_err() {
            let _ = set_medium_integrity(path);
        }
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
