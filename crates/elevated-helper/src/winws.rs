#[cfg(windows)]
mod imp {
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use agent_ai_proxy_core::KillOnDropJob;
    use agent_ai_proxy_dns_engine::windows_dns::validate_domain_label;

    use crate::staging::{system32_exe, verify_staged_by_filename, write_atomic_in_dir};
    use crate::{HelperError, Result};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const SC_STOP_TIMEOUT: Duration = Duration::from_secs(5);
    const HOSTLIST_FILENAME: &str = "winws-hosts.txt";

    /// Manages the optional elevated `winws.exe` packet DPI engine strictly from the
    /// Admin-ACL'd `%ProgramData%\AgentAIProxy\bin\` directory.
    #[derive(Debug, Default)]
    pub struct WinwsManager {
        child: Option<Child>,
        job: Option<KillOnDropJob>,
        hostlist_path: Option<PathBuf>,
    }

    impl WinwsManager {
        /// Validates `preset` (`"multisplit"` | `"fake"`) and `hosts`, verifies that `winws.exe`
        /// and `WinDivert64.sys` match `core::sidecars::pinned_artifacts()`, writes the hostlist
        /// inside `elevated_bin_dir`, and starts `winws.exe` inside a `KillOnDropJob`.
        pub fn start(
            &mut self,
            elevated_bin_dir: &Path,
            preset: &str,
            hosts: &[String],
        ) -> Result<()> {
            let clean_preset = validate_preset(preset)?;
            let clean_hosts = validate_hosts(hosts)?;

            let winws_exe = verify_staged_by_filename("winws.exe", elevated_bin_dir)?;
            let _windivert_sys = verify_staged_by_filename("WinDivert64.sys", elevated_bin_dir)?;

            self.stop();

            let hostlist_path = elevated_bin_dir.join(HOSTLIST_FILENAME);
            let mut body = clean_hosts.join("\n");
            body.push('\n');
            write_atomic_in_dir(&hostlist_path, body.as_bytes())?;

            let hostlist_arg = format!("--hostlist={}", hostlist_path.display());
            let mut args = vec![
                "--wf-tcp=443".to_string(),
                "--wf-udp=443".to_string(),
                "--filter-tcp=443".to_string(),
                hostlist_arg,
            ];
            match clean_preset {
                "multisplit" => {
                    args.push("--dpi-desync=multisplit".to_string());
                    args.push("--dpi-desync-split-pos=1,sniext+1".to_string());
                    args.push("--dpi-desync-split-seqovl=1".to_string());
                }
                "fake" => {
                    args.push("--dpi-desync=fake,multisplit".to_string());
                    args.push("--dpi-desync-ttl=4".to_string());
                    args.push("--dpi-desync-fooling=md5sig".to_string());
                }
                _ => unreachable!("preset already validated"),
            }

            let job = KillOnDropJob::new()?;
            let child = Command::new(&winws_exe)
                .args(&args)
                .current_dir(elevated_bin_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()?;

            if let Err(err) = job.assign_pid(child.id()) {
                let mut c = child;
                let _ = c.kill();
                let _ = c.wait();
                return Err(HelperError::Core(err));
            }

            self.child = Some(child);
            self.job = Some(job);
            self.hostlist_path = Some(hostlist_path);
            Ok(())
        }

        /// Terminates any running `winws.exe` process, stops the `WinDivert` driver service,
        /// and removes the temporary hostlist file.
        pub fn stop(&mut self) {
            if let Some(mut child) = self.child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
            self.job.take();
            stop_windivert_service_best_effort();
            if let Some(path) = self.hostlist_path.take() {
                let _ = std::fs::remove_file(path);
            }
        }

        pub fn is_running(&mut self) -> bool {
            let Some(child) = self.child.as_mut() else {
                return false;
            };
            matches!(child.try_wait(), Ok(None))
        }
    }

    impl Drop for WinwsManager {
        fn drop(&mut self) {
            self.stop();
        }
    }

    fn validate_preset(preset: &str) -> Result<&'static str> {
        match preset.trim() {
            "multisplit" => Ok("multisplit"),
            "fake" => Ok("fake"),
            other => Err(HelperError::InvalidInput(format!(
                "invalid winws preset `{other}`; expected `multisplit` or `fake`"
            ))),
        }
    }

    fn validate_hosts(hosts: &[String]) -> Result<Vec<String>> {
        if hosts.is_empty() {
            return Err(HelperError::InvalidInput(
                "winws host list must not be empty".into(),
            ));
        }
        let mut clean = Vec::with_capacity(hosts.len());
        for raw in hosts {
            validate_domain_label(raw)?;
            let normalized = raw.trim().trim_start_matches('.').to_ascii_lowercase();
            if !clean.contains(&normalized) {
                clean.push(normalized);
            }
        }
        Ok(clean)
    }

    fn stop_windivert_service_best_effort() {
        let Ok(sc_exe) = system32_exe("sc.exe") else {
            return;
        };
        let Ok(mut child) = Command::new(&sc_exe)
            .args(["stop", "WinDivert"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
        else {
            return;
        };

        let deadline = Instant::now() + SC_STOP_TIMEOUT;
        loop {
            match child.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::Path;

    use crate::{HelperError, Result};

    #[derive(Debug, Default)]
    pub struct WinwsManager;

    impl WinwsManager {
        pub fn start(
            &mut self,
            _elevated_bin_dir: &Path,
            _preset: &str,
            _hosts: &[String],
        ) -> Result<()> {
            Err(HelperError::InvalidInput(
                "winws/WinDivert packet DPI desync is Windows-only; use TLS fragmentation or proxy profiles on Linux".into(),
            ))
        }

        pub fn stop(&mut self) {}

        pub fn is_running(&mut self) -> bool {
            false
        }
    }
}

pub use imp::WinwsManager;
