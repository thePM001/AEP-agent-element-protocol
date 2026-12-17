use super::*;

/// The programs and tables of user handling, from the operator.
#[derive(Clone, Debug)]
pub struct UserTools {
    pub dir: PathBuf,
    pub passwd: PathBuf,
    pub group: PathBuf,
    pub path: String,
}

impl UserTools {
    fn run(&self, tool: &str, args: &[&str]) -> Result<(), String> {
        let child = {
            let _lowered = privilege::acquire_lowered(tool)?;
            Command::new(self.dir.join(tool))
                .args(args)
                .env_clear()
                .env("PATH", &self.path)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("{}: {}", tool, e))?
        };
        let o = child
            .wait_with_output()
            .map_err(|e| format!("{}: {}", tool, e))?;
        if o.status.success() {
            Ok(())
        } else {
            Err(format!(
                "{} {}: {}",
                tool,
                args.join(" "),
                String::from_utf8_lossy(&o.stderr).trim()
            ))
        }
    }

    pub fn tables(&self) -> (String, String) {
        (
            fs::read_to_string(&self.passwd).unwrap_or_default(),
            fs::read_to_string(&self.group).unwrap_or_default(),
        )
    }

    /// Create the users of the manifest that do not exist. Every created user lands in
    /// `out` at once, so a failure later can still remove it.
    pub fn create(
        &self,
        users: &[UserSpec],
        avoid: &dyn Fn(u32) -> bool,
        out: &mut Vec<CreatedUser>,
    ) -> Result<(), String> {
        for u in users {
            let (passwd, group) = self.tables();
            if id_in(&passwd, &u.name).is_some() {
                continue;
            }
            let id = pick_id(&passwd, &group, avoid).ok_or("no free system id")?;
            let idt = id.to_string();
            let (gid, group_created) = match id_in(&group, &u.name) {
                Some(g) => (g, false),
                None => {
                    self.run("groupadd", &["-r", "-g", &idt, &u.name])?;
                    (id, true)
                }
            };
            if group_created {
                out.push(CreatedUser {
                    name: u.name.clone(),
                    uid: 0,
                    gid,
                    group_created: true,
                });
            }
            self.run(
                "useradd",
                &[
                    "-r", "-M", "-s", &u.shell, "-u", &idt, "-g", &u.name, &u.name,
                ],
            )?;
            match out.last_mut() {
                Some(c) if c.name == u.name => c.uid = id,
                _ => out.push(CreatedUser {
                    name: u.name.clone(),
                    uid: id,
                    gid,
                    group_created: false,
                }),
            }
            let (passwd, _) = self.tables();
            if id_in(&passwd, &u.name) != Some(id) {
                return Err(format!("the user {} did not get the id {}", u.name, id));
            }
        }
        Ok(())
    }

    /// Remove the users and groups the stage created, newest first.
    pub fn remove(&self, created: &[CreatedUser]) -> Vec<String> {
        let mut errs = Vec::new();
        for c in created.iter().rev() {
            let (passwd, group) = self.tables();
            if c.uid != 0 && id_in(&passwd, &c.name) == Some(c.uid) {
                if let Err(e) = self.run("userdel", &[&c.name]) {
                    errs.push(e);
                }
            }
            if c.group_created && id_in(&group, &c.name) == Some(c.gid) {
                if let Err(e) = self.run("groupdel", &[&c.name]) {
                    errs.push(e);
                }
            }
        }
        errs
    }
}

/// Put the files of a stage in place, invoking `on_target` BEFORE mutating each target so
/// the caller persists the sealed StageRecord ahead of every host mutation.
pub fn apply_with_persist(
    record_root: &Path,
    draft: &str,
    files: &[Planned],
    out: &mut Vec<TargetState>,
    mut on_target: impl FnMut(&[TargetState]) -> Result<(), String>,
) -> Result<(), String> {
    for (path, bytes, uid, gid, mode) in files {
        if *mode > 0o0777 {
            return Err(format!(
                "refusing special permission bits {:o} on {}",
                mode,
                path.display()
            ));
        }
        let old = read_target(path)?;
        let index = out.len();
        let mut t = TargetState {
            path: path.clone(),
            existed: old.is_some(),
            old_sha: String::new(),
            old_uid: 0,
            old_gid: 0,
            old_mode: 0,
            new_sha: seal::sha256_hex(bytes),
            uid: *uid,
            gid: *gid,
            mode: *mode,
        };
        if let Some((ob, ou, og, om)) = &old {
            save_copy(record_root, draft, index, ob)?;
            t.old_sha = seal::sha256_hex(ob);
            t.old_uid = *ou;
            t.old_gid = *og;
            t.old_mode = *om;
        }
        out.push(t);
        on_target(out)?;
        put_file(path, bytes, *uid, *gid, *mode)?;
    }
    Ok(())
}

/// Put the files of a stage in place. Every target lands in `out` with its old state
/// before it changes, so a failure can be reverted to the last byte.
pub fn apply(
    record_root: &Path,
    draft: &str,
    files: &[Planned],
    out: &mut Vec<TargetState>,
) -> Result<(), String> {
    apply_with_persist(record_root, draft, files, out, |_| Ok(()))
}

/// Put every target back as it was, newest first, and prove it. Returns the errors.
pub fn revert(record_root: &Path, draft: &str, targets: &[TargetState]) -> Vec<String> {
    let mut errs = Vec::new();
    for (i, t) in targets.iter().enumerate().rev() {
        if t.existed {
            match load_copy(record_root, draft, i) {
                Ok(b) if seal::sha256_hex(&b) == t.old_sha => {
                    if let Err(e) = put_file(&t.path, &b, t.old_uid, t.old_gid, t.old_mode) {
                        errs.push(e);
                    }
                }
                Ok(_) => errs.push(format!(
                    "the saved copy of {} does not hold its old bytes",
                    t.path.display()
                )),
                Err(e) => errs.push(e),
            }
        } else if let Err(e) = fs::remove_file(&t.path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                errs.push(format!("{}: {}", t.path.display(), e));
            }
        }
    }
    for t in targets {
        let now = read_target(&t.path);
        let back = match (&now, t.existed) {
            (Ok(None), false) => true,
            (Ok(Some((b, u, g, m))), true) => {
                seal::sha256_hex(b) == t.old_sha
                    && *u == t.old_uid
                    && *g == t.old_gid
                    && *m == t.old_mode
            }
            _ => false,
        };
        if !back {
            errs.push(format!("{} is not back in its old state", t.path.display()));
        }
    }
    errs
}

/// Run a shell command with a time limit in its own process group. The answer is the exit
/// code and the last line of its output (bounded to 1 MiB per stream).
pub fn run_timed(mut c: Command, secs: u64) -> Result<(i32, String), String> {
    use std::os::unix::process::CommandExt;
    c.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = {
        let _lowered = privilege::acquire_lowered("a stage command")?;
        c.spawn().map_err(|e| format!("start: {}", e))?
    };
    let pgid = child.id();
    let mut so = child.stdout.take();
    let mut se = child.stderr.take();
    let ro = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(s) = so.as_mut() {
            let _ = s.take(MAX_TIMED_OUTPUT_BYTES).read_to_end(&mut b);
        }
        b
    });
    let re = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(s) = se.as_mut() {
            let _ = s.take(MAX_TIMED_OUTPUT_BYTES).read_to_end(&mut b);
        }
        b
    });
    let until = Instant::now() + Duration::from_secs(secs.max(1));
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(50)),
            Ok(None) => {
                privilege::kill_process_group(pgid);
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("no end within {} s", secs));
            }
            Err(e) => {
                privilege::kill_process_group(pgid);
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("wait: {}", e));
            }
        }
    };
    let out = ro.join().unwrap_or_default();
    let err = re.join().unwrap_or_default();
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(&err)
    );
    let last = text
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim()
        .to_string();
    Ok((status.code().unwrap_or(-1), one_line(&last)))
}
