// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Drop-in CLI argument parser and command dispatcher for `elygit`.
//!
//! Supports `init`, `hash-object`, `cat-file`, `mktree`, `ls-tree`,
//! `write-tree`, `commit-tree`, `rev-parse`, `update-ref`, `show-ref`,
//! `status`, `add`, `commit` (with `-s` DCO 1.1 and `-S` pure-Rust OpenSSH
//! ED25519 signing), `log`, and `config`.

use crate::repo::{
    OwnedIndexEntry, OwnedTreeEntry, Repository, decode_commit, decode_tree, encode_tree,
    hash_object, mode_display_octal, now_git_timestamp,
};
use crate::signing::{append_dco_signoff, verify_commit_ssh};
use crate::{CliError, EXIT_OK};
use elygit_core::fsck::{EntryMode, validate_repo_path};
use elygit_core::object::{HashAlgo, ObjectId, ObjectKind};
use ssh_key::{PrivateKey, PublicKey};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// Runs the `elygit` CLI with `args` (excluding `argv[0]`), returning a
/// Git-compatible exit code (`0`, `1`, `128`, or `129`).
pub fn run_cli(args: &[String], cwd: &Path) -> i32 {
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    let mut stdin = io::stdin();
    match execute_cli(args, cwd, &mut stdin, &mut stdout) {
        Ok(()) => EXIT_OK,
        Err(err) => {
            let msg = err.to_string();
            if !msg.is_empty() {
                let _ = writeln!(stderr, "{msg}");
            }
            err.exit_code()
        }
    }
}

/// Dispatches a parsed `elygit` command using caller-supplied streams.
pub fn execute_cli(
    args: &[String],
    cwd: &Path,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
) -> Result<(), CliError> {
    let (work_dir, cmd_args) = strip_global_flags(args, cwd)?;
    let Some((cmd, rest)) = cmd_args.split_first() else {
        return Err(CliError::Usage("missing subcommand".into()));
    };
    match cmd.as_str() {
        "init" => cmd_init(rest, &work_dir, stdout),
        "hash-object" => cmd_hash_object(rest, &work_dir, stdin, stdout),
        "cat-file" => cmd_cat_file(rest, &work_dir, stdout),
        "mktree" => cmd_mktree(rest, &work_dir, stdin, stdout),
        "ls-tree" => cmd_ls_tree(rest, &work_dir, stdout),
        "write-tree" => cmd_write_tree(rest, &work_dir, stdout),
        "commit-tree" => cmd_commit_tree(rest, &work_dir, stdin, stdout),
        "rev-parse" => cmd_rev_parse(rest, &work_dir, stdout),
        "update-ref" => cmd_update_ref(rest, &work_dir),
        "show-ref" => cmd_show_ref(rest, &work_dir, stdout),
        "status" => cmd_status(rest, &work_dir, stdout),
        "add" => cmd_add(rest, &work_dir),
        "commit" => cmd_commit(rest, &work_dir, stdout),
        "log" => cmd_log(rest, &work_dir, stdout),
        "config" => cmd_config(rest, &work_dir, stdout),
        "branch" => crate::porcelain::cmd_branch(rest, &work_dir, stdout),
        "checkout" => crate::porcelain::cmd_checkout_or_switch("checkout", rest, &work_dir, stdout),
        "switch" => crate::porcelain::cmd_checkout_or_switch("switch", rest, &work_dir, stdout),
        "tag" => crate::porcelain::cmd_tag(rest, &work_dir, stdout),
        "remote" => crate::porcelain::cmd_remote(rest, &work_dir, stdout),
        "rev-list" => crate::porcelain::cmd_rev_list(rest, &work_dir, stdout),
        "show" => crate::porcelain::cmd_show(rest, &work_dir, stdout),
        "diff" => crate::porcelain::cmd_diff(rest, &work_dir, stdout),
        "reset" => crate::porcelain::cmd_reset(rest, &work_dir, stdout),
        "stash" => crate::porcelain::cmd_stash(rest, &work_dir, stdout),
        "cherry-pick" => crate::porcelain::cmd_cherry_pick(rest, &work_dir, stdout),
        "merge" => crate::porcelain::cmd_merge(rest, &work_dir, stdout),
        "rebase" => crate::porcelain::cmd_rebase(rest, &work_dir, stdout),
        "worktree" => crate::porcelain::cmd_worktree(rest, &work_dir, stdout),
        "clone" => crate::porcelain::cmd_clone(rest, &work_dir, stdout),
        "fetch" => crate::porcelain::cmd_fetch(rest, &work_dir, stdout),
        "pull" => crate::porcelain::cmd_pull(rest, &work_dir, stdout),
        "push" => crate::porcelain::cmd_push(rest, &work_dir, stdout),
        "--version" | "version" => {
            writeln!(stdout, "elygit version 0.1.0")?;
            Ok(())
        }
        other => Err(CliError::Usage(format!("unknown subcommand '{other}'"))),
    }
}

fn strip_global_flags<'a>(
    args: &'a [String],
    cwd: &Path,
) -> Result<(PathBuf, &'a [String]), CliError> {
    let mut dir = cwd.to_path_buf();
    let mut idx = 0;
    while idx < args.len() {
        if args[idx] == "-C" {
            let Some(next) = args.get(idx + 1) else {
                return Err(CliError::Usage("-C requires a directory path".into()));
            };
            dir = dir.join(next);
            idx += 2;
        } else {
            break;
        }
    }
    Ok((dir, &args[idx..]))
}

const fn parse_hash_algo_bytes(s: &[u8]) -> Option<HashAlgo> {
    match s {
        b"sha1" => Some(HashAlgo::Sha1),
        b"sha256" => Some(HashAlgo::Sha256),
        _ => None,
    }
}

fn parse_hash_algo(s: &str) -> Result<HashAlgo, CliError> {
    parse_hash_algo_bytes(s.as_bytes())
        .ok_or_else(|| CliError::Usage(format!("unknown object format '{s}'")))
}

fn parse_object_kind(s: &str) -> Result<ObjectKind, CliError> {
    ObjectKind::from_bytes(s.as_bytes())
        .ok_or_else(|| CliError::Usage(format!("invalid object type '{s}'")))
}

fn cmd_init(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    let mut bare = false;
    let mut algo = HashAlgo::Sha1;
    let mut branch = "main".to_owned();
    let mut target: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bare" => bare = true,
            "--object-format" => {
                let v = args.get(i + 1).ok_or_else(|| {
                    CliError::Usage("--object-format requires sha1|sha256".into())
                })?;
                algo = parse_hash_algo(v)?;
                i += 1;
            }
            s if s.starts_with("--object-format=") => {
                algo = parse_hash_algo(&s["--object-format=".len()..])?;
            }
            "-b" | "--initial-branch" => {
                branch = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::Usage("-b requires a branch name".into()))?
                    .clone();
                i += 1;
            }
            s if s.starts_with("--initial-branch=") => {
                branch = s["--initial-branch=".len()..].to_owned();
            }
            "-q" | "--quiet" => {}
            s if s.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown init flag '{s}'")));
            }
            p => target = Some(cwd.join(p)),
        }
        i += 1;
    }
    let dir = target.unwrap_or_else(|| cwd.to_path_buf());
    let repo = Repository::init(&dir, algo, bare, &branch)?;
    writeln!(
        stdout,
        "Initialized empty Git repository in {}/",
        repo.git_dir.display()
    )?;
    Ok(())
}

fn cmd_hash_object(
    args: &[String],
    cwd: &Path,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
) -> Result<(), CliError> {
    let mut write = false;
    let mut use_stdin = false;
    let mut kind = ObjectKind::Blob;
    let mut file_arg: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-w" => write = true,
            "--stdin" => use_stdin = true,
            "-t" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::Usage("-t requires object type".into()))?;
                kind = parse_object_kind(v)?;
                i += 1;
            }
            s if s.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown hash-object flag '{s}'")));
            }
            p => file_arg = Some(p.to_owned()),
        }
        i += 1;
    }
    let payload = if use_stdin {
        let mut buf = Vec::new();
        stdin.read_to_end(&mut buf)?;
        buf
    } else if let Some(p) = file_arg {
        fs::read(cwd.join(p))?
    } else {
        return Err(CliError::Usage(
            "hash-object requires --stdin or a file".into(),
        ));
    };

    let oid = if write {
        let repo = Repository::discover(cwd)?;
        repo.write_object(kind, &payload)?
    } else {
        let algo = Repository::discover(cwd).map_or(HashAlgo::Sha1, |r| r.algo);
        hash_object(algo, kind, &payload).0
    };
    writeln!(stdout, "{}", oid.to_hex_string())?;
    Ok(())
}

fn cmd_cat_file(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    let mut mode: Option<&str> = None;
    let mut target: Option<&str> = None;
    for arg in args {
        match arg.as_str() {
            "-t" | "-s" | "-p" | "-e" => mode = Some(arg.as_str()),
            s if s.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown cat-file flag '{s}'")));
            }
            t => target = Some(t),
        }
    }
    let (Some(flag), Some(spec)) = (mode, target) else {
        return Err(CliError::Usage(
            "cat-file requires (-t|-s|-p|-e) <object>".into(),
        ));
    };
    if flag == "-e" {
        return repo
            .resolve_rev(spec)
            .map(|_| ())
            .map_err(|e| CliError::CheckFailed(e.to_string()));
    }
    let oid = repo.resolve_rev(spec)?;
    let (kind, payload) = repo.read_object(oid)?;
    match flag {
        "-t" => writeln!(stdout, "{}", kind.as_str())?,
        "-s" => writeln!(stdout, "{}", payload.len())?,
        "-p" => match kind {
            ObjectKind::Tree => {
                for entry in decode_tree(repo.algo, &payload)? {
                    let obj_type = if entry.mode.is_tree() { "tree" } else { "blob" };
                    writeln!(
                        stdout,
                        "{} {} {}\t{}",
                        mode_display_octal(entry.mode),
                        obj_type,
                        entry.oid.to_hex_string(),
                        String::from_utf8_lossy(&entry.name)
                    )?;
                }
            }
            _ => stdout.write_all(&payload)?,
        },
        _ => unreachable!(),
    }
    Ok(())
}

fn cmd_mktree(
    args: &[String],
    cwd: &Path,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
) -> Result<(), CliError> {
    if !args.is_empty() {
        return Err(CliError::Usage(
            "mktree takes no positional arguments".into(),
        ));
    }
    let repo = Repository::discover(cwd)?;
    let mut input = String::new();
    stdin.read_to_string(&mut input)?;
    let mut entries = Vec::new();
    for line in input.lines() {
        if line.is_empty() {
            continue;
        }
        let (meta, name) = line
            .split_once('\t')
            .ok_or_else(|| CliError::Format("mktree line missing tab separator".into()))?;
        let mut parts = meta.split_whitespace();
        let mode_str = parts
            .next()
            .ok_or_else(|| CliError::Format("mktree line missing mode".into()))?;
        let _type_str = parts
            .next()
            .ok_or_else(|| CliError::Format("mktree line missing type".into()))?;
        let oid_str = parts
            .next()
            .ok_or_else(|| CliError::Format("mktree line missing oid".into()))?;
        let mode = EntryMode::from_octal_bytes(mode_str.as_bytes())?;
        let oid = ObjectId::from_hex(oid_str.as_bytes())?;
        entries.push(OwnedTreeEntry {
            mode,
            name: name.as_bytes().to_vec(),
            oid,
        });
    }
    let raw = encode_tree(entries)?;
    let oid = repo.write_object(ObjectKind::Tree, &raw)?;
    writeln!(stdout, "{}", oid.to_hex_string())?;
    Ok(())
}

fn cmd_ls_tree(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    let mut recursive = false;
    let mut name_only = false;
    let mut target: Option<&str> = None;
    for arg in args {
        match arg.as_str() {
            "-r" => recursive = true,
            "--name-only" => name_only = true,
            s if s.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown ls-tree flag '{s}'")));
            }
            t => target = Some(t),
        }
    }
    let spec = target.ok_or_else(|| CliError::Usage("ls-tree requires <tree-ish>".into()))?;
    let oid = repo.resolve_rev(spec)?;
    let (kind, payload) = repo.read_object(oid)?;
    let tree_oid = match kind {
        ObjectKind::Tree => oid,
        ObjectKind::Commit => decode_commit(&payload)?.tree,
        _ => return Err(CliError::Format("ls-tree target is not a tree-ish".into())),
    };
    print_tree(&repo, tree_oid, "", recursive, name_only, stdout)
}

fn print_tree(
    repo: &Repository,
    tree_oid: ObjectId,
    prefix: &str,
    recursive: bool,
    name_only: bool,
    stdout: &mut dyn Write,
) -> Result<(), CliError> {
    let (_, payload) = repo.read_object(tree_oid)?;
    for entry in decode_tree(repo.algo, &payload)? {
        let name = String::from_utf8_lossy(&entry.name);
        let full = if prefix.is_empty() {
            name.into_owned()
        } else {
            format!("{prefix}/{name}")
        };
        if recursive && entry.mode.is_tree() {
            print_tree(repo, entry.oid, &full, true, name_only, stdout)?;
            continue;
        }
        if name_only {
            writeln!(stdout, "{full}")?;
        } else {
            let kind_str = if entry.mode.is_tree() { "tree" } else { "blob" };
            writeln!(
                stdout,
                "{} {} {}\t{}",
                mode_display_octal(entry.mode),
                kind_str,
                entry.oid.to_hex_string(),
                full
            )?;
        }
    }
    Ok(())
}

fn cmd_write_tree(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    if !args.is_empty() {
        return Err(CliError::Usage("write-tree takes no arguments".into()));
    }
    let repo = Repository::discover(cwd)?;
    let oid = repo.write_tree_from_index()?;
    writeln!(stdout, "{}", oid.to_hex_string())?;
    Ok(())
}

fn cmd_commit_tree(
    args: &[String],
    cwd: &Path,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    let mut tree: Option<ObjectId> = None;
    let mut parents = Vec::new();
    let mut message: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-p" => {
                let p = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::Usage("-p requires parent commit".into()))?;
                parents.push(repo.resolve_rev(p)?);
                i += 1;
            }
            "-m" => {
                let m = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::Usage("-m requires message".into()))?;
                message = Some(m.clone());
                i += 1;
            }
            s if s.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown commit-tree flag '{s}'")));
            }
            t => tree = Some(ObjectId::from_hex(t.as_bytes())?),
        }
        i += 1;
    }
    let tree_oid = tree.ok_or_else(|| CliError::Usage("commit-tree requires <tree>".into()))?;
    let msg = match message {
        Some(m) => m,
        None => {
            let mut buf = String::new();
            stdin.read_to_string(&mut buf)?;
            buf
        }
    };
    let (name, email) = repo.identity()?;
    let ts = now_git_timestamp();
    let ident = format!("{name} <{email}> {ts}");
    let oid = repo.create_commit_object(tree_oid, &parents, &ident, &ident, &msg, None)?;
    writeln!(stdout, "{}", oid.to_hex_string())?;
    Ok(())
}

fn cmd_rev_parse(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    let mut abbrev_ref = false;
    let mut verify = false;
    let mut target: Option<&str> = None;
    for arg in args {
        match arg.as_str() {
            "--git-dir" => {
                writeln!(stdout, "{}", repo.git_dir.display())?;
                return Ok(());
            }
            "--show-toplevel" => {
                let top = repo
                    .worktree
                    .as_ref()
                    .ok_or_else(|| CliError::Format("bare repository has no work tree".into()))?;
                writeln!(stdout, "{}", top.display())?;
                return Ok(());
            }
            "--abbrev-ref" => abbrev_ref = true,
            "--verify" => verify = true,
            "-q" | "--quiet" => {}
            s if s.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown rev-parse flag '{s}'")));
            }
            t => target = Some(t),
        }
    }
    let spec = target.ok_or_else(|| CliError::Usage("rev-parse requires a revision".into()))?;
    if abbrev_ref && spec == "HEAD" {
        if let Some(sym) = repo.head_symref()? {
            let short = sym.strip_prefix("refs/heads/").unwrap_or(&sym);
            writeln!(stdout, "{short}")?;
            return Ok(());
        }
        writeln!(stdout, "HEAD")?;
        return Ok(());
    }
    match repo.resolve_rev(spec) {
        Ok(oid) => {
            writeln!(stdout, "{}", oid.to_hex_string())?;
            Ok(())
        }
        Err(e) if verify => Err(CliError::CheckFailed(e.to_string())),
        Err(e) => Err(e),
    }
}

fn cmd_update_ref(args: &[String], cwd: &Path) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    if args.first().map(String::as_str) == Some("-d") {
        let refname = args
            .get(1)
            .ok_or_else(|| CliError::Usage("update-ref -d requires <ref>".into()))?;
        let old = args
            .get(2)
            .map(|s| ObjectId::from_hex(s.as_bytes()))
            .transpose()?;
        return repo.delete_ref(refname, old);
    }
    let refname = args
        .first()
        .ok_or_else(|| CliError::Usage("update-ref requires <ref> <new> [<old>]".into()))?;
    let new_hex = args
        .get(1)
        .ok_or_else(|| CliError::Usage("update-ref requires <ref> <new> [<old>]".into()))?;
    let new_oid = ObjectId::from_hex(new_hex.as_bytes())?;
    let old = args
        .get(2)
        .map(|s| ObjectId::from_hex(s.as_bytes()))
        .transpose()?;
    repo.update_ref(refname, new_oid, old)
}

fn cmd_show_ref(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    let mut heads_only = false;
    let mut tags_only = false;
    let mut hash_only = false;
    let mut verify = false;
    let mut patterns: Vec<&str> = Vec::new();
    for arg in args {
        match arg.as_str() {
            "--heads" => heads_only = true,
            "--tags" => tags_only = true,
            "--hash" => hash_only = true,
            "--verify" => verify = true,
            s if s.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown show-ref flag '{s}'")));
            }
            p => patterns.push(p),
        }
    }
    let refs = repo.list_refs()?;
    let mut matched = 0usize;
    for (name, oid) in refs {
        if heads_only && !name.starts_with("refs/heads/") {
            continue;
        }
        if tags_only && !name.starts_with("refs/tags/") {
            continue;
        }
        if !patterns.is_empty() {
            let ok = if verify {
                patterns.iter().any(|p| *p == name)
            } else {
                patterns
                    .iter()
                    .any(|p| name == *p || name.ends_with(&format!("/{p}")))
            };
            if !ok {
                continue;
            }
        }
        matched += 1;
        if hash_only {
            writeln!(stdout, "{}", oid.to_hex_string())?;
        } else {
            writeln!(stdout, "{} {name}", oid.to_hex_string())?;
        }
    }
    if matched == 0 && verify {
        return Err(CliError::NotFound(format!(
            "'{}' - not a valid ref",
            patterns.first().copied().unwrap_or("")
        )));
    }
    if matched == 0 && (!patterns.is_empty() || heads_only || tags_only) {
        return Err(CliError::CheckFailed(String::new()));
    }
    Ok(())
}

fn cmd_add(args: &[String], cwd: &Path) -> Result<(), CliError> {
    if args.is_empty() {
        return Err(CliError::Usage("add requires at least one path".into()));
    }
    let repo = Repository::discover(cwd)?;
    let root = repo
        .worktree
        .clone()
        .ok_or_else(|| CliError::Format("add must be run in a work tree".into()))?;
    let mut index_map: BTreeMap<Vec<u8>, OwnedIndexEntry> = repo
        .read_index()?
        .into_iter()
        .filter(|e| e.stage == 0)
        .map(|e| (e.path.clone(), e))
        .collect();

    let mut to_add: Vec<Vec<u8>> = Vec::new();
    for arg in args {
        if arg == "." || arg == "-A" || arg == "--all" {
            to_add.extend(repo.list_worktree_files()?);
        } else {
            let candidate = cwd.join(arg);
            let rel = candidate
                .strip_prefix(&root)
                .map_err(|_| CliError::Format(format!("path '{arg}' is outside repository")))?;
            let rel_bytes = rel.to_string_lossy().replace('\\', "/").into_bytes();
            validate_repo_path(&rel_bytes)?;
            if candidate.is_dir() {
                for f in repo.list_worktree_files()? {
                    if f.starts_with(&rel_bytes)
                        && (f.len() == rel_bytes.len() || f[rel_bytes.len()] == b'/')
                    {
                        to_add.push(f);
                    }
                }
            } else {
                to_add.push(rel_bytes);
            }
        }
    }

    for rel in to_add {
        validate_repo_path(&rel)?;
        let full_path = root.join(String::from_utf8_lossy(&rel).as_ref());
        let mode = file_mode(&full_path)?;
        // Store symlink target bytes directly instead of dereferencing links
        // that may escape the repository root.
        let data = if mode == EntryMode::Symlink {
            read_symlink_bytes(&full_path)?
        } else {
            fs::read(&full_path)?
        };
        let oid = repo.write_object(ObjectKind::Blob, &data)?;
        index_map.insert(
            rel.clone(),
            OwnedIndexEntry {
                path: rel,
                mode,
                stage: 0,
                oid,
                size: data.len() as u32,
            },
        );
    }

    repo.write_index(index_map.into_values().collect())
}

#[cfg(unix)]
fn read_symlink_bytes(path: &Path) -> Result<Vec<u8>, CliError> {
    use std::os::unix::ffi::OsStrExt;
    Ok(fs::read_link(path)?.as_os_str().as_bytes().to_vec())
}

#[cfg(not(unix))]
fn read_symlink_bytes(path: &Path) -> Result<Vec<u8>, CliError> {
    Ok(fs::read_link(path)?
        .to_string_lossy()
        .into_owned()
        .into_bytes())
}

#[cfg(unix)]
fn file_mode(path: &Path) -> Result<EntryMode, CliError> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::symlink_metadata(path)?;
    if meta.is_symlink() {
        return Ok(EntryMode::Symlink);
    }
    if (meta.permissions().mode() & 0o111) != 0 {
        Ok(EntryMode::Exec)
    } else {
        Ok(EntryMode::Blob)
    }
}

#[cfg(not(unix))]
fn file_mode(path: &Path) -> Result<EntryMode, CliError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_symlink() {
        Ok(EntryMode::Symlink)
    } else {
        Ok(EntryMode::Blob)
    }
}

fn cmd_status(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    let mut short = false;
    for arg in args {
        match arg.as_str() {
            "-s" | "--short" | "--porcelain" => short = true,
            s if s.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown status flag '{s}'")));
            }
            _ => {}
        }
    }
    let repo = Repository::discover(cwd)?;
    let root = repo
        .worktree
        .clone()
        .ok_or_else(|| CliError::Format("status must be run in a work tree".into()))?;
    let head_tree: BTreeMap<Vec<u8>, (EntryMode, ObjectId)> = match repo.resolve_rev("HEAD") {
        Ok(commit_oid) => {
            let (_, payload) = repo.read_object(commit_oid)?;
            let commit = decode_commit(&payload)?;
            repo.flatten_tree(commit.tree)?
        }
        Err(_) => BTreeMap::new(),
    };
    let index: BTreeMap<Vec<u8>, OwnedIndexEntry> = repo
        .read_index()?
        .into_iter()
        .map(|e| (e.path.clone(), e))
        .collect();
    let wt_files: BTreeSet<Vec<u8>> = repo.list_worktree_files()?.into_iter().collect();

    let mut all_paths: BTreeSet<Vec<u8>> = BTreeSet::new();
    all_paths.extend(head_tree.keys().cloned());
    all_paths.extend(index.keys().cloned());
    all_paths.extend(wt_files.iter().cloned());

    let mut lines = Vec::new();
    for path in all_paths {
        let p_str = String::from_utf8_lossy(&path);
        let in_head = head_tree.get(&path).map(|(_, oid)| *oid);
        let in_idx = index.get(&path).map(|e| e.oid);
        let x = match (in_head, in_idx) {
            (None, Some(_)) => 'A',
            (Some(_), None) => 'D',
            (Some(a), Some(b)) if a != b => 'M',
            _ => ' ',
        };
        let y = if let Some(idx_entry) = index.get(&path) {
            let full = root.join(p_str.as_ref());
            if !full.is_file() {
                'D'
            } else {
                let data = fs::read(full)?;
                let (wt_oid, _) = hash_object(repo.algo, ObjectKind::Blob, &data);
                if wt_oid != idx_entry.oid { 'M' } else { ' ' }
            }
        } else if wt_files.contains(&path) {
            '?'
        } else {
            ' '
        };
        if x == ' ' && y == ' ' {
            continue;
        }
        if x == ' ' && y == '?' {
            lines.push(format!("?? {p_str}"));
        } else {
            lines.push(format!("{x}{y} {p_str}"));
        }
    }

    if short {
        for line in lines {
            writeln!(stdout, "{line}")?;
        }
    } else if lines.is_empty() {
        writeln!(stdout, "nothing to commit, working tree clean")?;
    } else {
        for line in lines {
            writeln!(stdout, "{line}")?;
        }
    }
    Ok(())
}

fn cmd_commit(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    let mut message: Option<String> = None;
    let mut signoff = false;
    let mut sign = false;
    let mut allow_empty = false;
    let mut signing_key_path: Option<PathBuf> = None;
    let mut verify_pub_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-m" | "--message" => {
                message = Some(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::Usage("-m requires message".into()))?
                        .clone(),
                );
                i += 1;
            }
            "-s" | "--signoff" => signoff = true,
            "-S" | "--gpg-sign" => sign = true,
            "--allow-empty" => allow_empty = true,
            "--signing-key" => {
                let p = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::Usage("--signing-key requires a path".into()))?;
                signing_key_path = Some(cwd.join(p));
                sign = true;
                i += 1;
            }
            "--verify-sig" => {
                let p = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::Usage("--verify-sig requires a pubkey path".into()))?;
                verify_pub_path = Some(cwd.join(p));
                i += 1;
            }
            s if s.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown commit flag '{s}'")));
            }
            _ => {}
        }
        i += 1;
    }

    if let Some(pub_path) = verify_pub_path {
        let oid = repo.resolve_rev("HEAD")?;
        let (_, payload) = repo.read_object(oid)?;
        let pub_text = fs::read_to_string(pub_path)?;
        let pubkey = PublicKey::from_openssh(pub_text.trim())
            .map_err(|e| CliError::CheckFailed(format!("invalid public key: {e}")))?;
        let fp = verify_commit_ssh(&payload, &[pubkey])?;
        writeln!(stdout, "Good \"git\" signature ({fp})")?;
        return Ok(());
    }

    let raw_msg = message.ok_or_else(|| CliError::Usage("commit requires -m <message>".into()))?;
    let (name, email) = repo.identity()?;
    let final_msg = if signoff {
        append_dco_signoff(&raw_msg, &name, &email)
    } else {
        raw_msg
    };

    let cfg = repo.load_config()?;
    let should_sign = sign || cfg.get("commit.gpgsign") == Some("true");
    let signing_key = if should_sign {
        let key_path = signing_key_path
            .or_else(|| cfg.get("user.signingkey").map(PathBuf::from))
            .ok_or_else(|| CliError::Signing("user.signingkey is not configured".into()))?;
        let key_text = fs::read_to_string(key_path)?;
        Some(
            PrivateKey::from_openssh(key_text)
                .map_err(|e| CliError::Signing(format!("invalid SSH private key: {e}")))?,
        )
    } else {
        None
    };

    let tree_oid = repo.write_tree_from_index()?;
    let parent = repo.resolve_rev("HEAD").ok();
    if !allow_empty && let Some(p_oid) = parent {
        let (_, p_payload) = repo.read_object(p_oid)?;
        let p_commit = decode_commit(&p_payload)?;
        if p_commit.tree == tree_oid {
            return Err(CliError::CheckFailed(
                "nothing to commit, working tree clean".into(),
            ));
        }
    }

    let parents: Vec<ObjectId> = parent.into_iter().collect();
    let ts = now_git_timestamp();
    let ident = format!("{name} <{email}> {ts}");
    let commit_oid = repo.create_commit_object(
        tree_oid,
        &parents,
        &ident,
        &ident,
        &final_msg,
        signing_key.as_ref(),
    )?;

    let target_ref = repo
        .head_symref()?
        .unwrap_or_else(|| "refs/heads/main".into());
    repo.update_ref(&target_ref, commit_oid, parent)?;
    writeln!(
        stdout,
        "[{}] {}",
        target_ref
            .strip_prefix("refs/heads/")
            .unwrap_or(&target_ref),
        &commit_oid.to_hex_string()[..7]
    )?;
    Ok(())
}

fn cmd_log(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    let mut limit: Option<usize> = None;
    let mut oneline = false;
    let mut start: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-n" | "--max-count" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::Usage("-n requires a count".into()))?;
                limit = Some(
                    v.parse::<usize>()
                        .map_err(|_| CliError::Usage(format!("invalid count '{v}'")))?,
                );
                i += 1;
            }
            "--oneline" => oneline = true,
            s if s.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown log flag '{s}'")));
            }
            rev => start = Some(rev),
        }
        i += 1;
    }

    let mut cur = Some(repo.resolve_rev(start.unwrap_or("HEAD"))?);
    let mut count = 0usize;
    while let Some(oid) = cur {
        if let Some(max) = limit
            && count >= max
        {
            break;
        }
        let (_, payload) = repo.read_object(oid)?;
        let commit = decode_commit(&payload)?;
        let subject = commit.message.lines().next().unwrap_or("");
        if oneline {
            writeln!(stdout, "{} {subject}", &oid.to_hex_string()[..7])?;
        } else {
            writeln!(stdout, "commit {}", oid.to_hex_string())?;
            writeln!(stdout, "Author: {}", commit.author)?;
            writeln!(stdout)?;
            for line in commit.message.lines() {
                writeln!(stdout, "    {line}")?;
            }
            writeln!(stdout)?;
        }
        cur = commit.parents.first().copied();
        count += 1;
    }
    Ok(())
}

fn cmd_config(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    let mut list = false;
    let mut get = false;
    let mut positional: Vec<&str> = Vec::new();
    for arg in args {
        match arg.as_str() {
            "--local" => {}
            "--list" | "-l" => list = true,
            "--get" => get = true,
            s if s.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown config flag '{s}'")));
            }
            p => positional.push(p),
        }
    }
    let mut cfg = repo.load_config()?;
    if list {
        for (k, v) in cfg.entries() {
            writeln!(stdout, "{k}={v}")?;
        }
        return Ok(());
    }
    match positional.as_slice() {
        [key] if get || !list => match cfg.get(key) {
            Some(v) => {
                writeln!(stdout, "{v}")?;
                Ok(())
            }
            None => Err(CliError::CheckFailed(String::new())),
        },
        [key, value] => {
            cfg.set(key, value);
            repo.save_config(&cfg)
        }
        _ => Err(CliError::Usage(
            "config requires [--list | [--get] <key> [<value>]]".into(),
        )),
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use crate::{EXIT_FAILURE, EXIT_FATAL, EXIT_USAGE};

    #[kani::proof]
    fn kani_cli_exit_code_in_canonical_set() {
        let sel: u8 = kani::any();
        let err = match sel & 7 {
            0 => CliError::Usage(String::new()),
            1 => CliError::CheckFailed(String::new()),
            2 => CliError::NotARepository,
            3 => CliError::NotFound(String::new()),
            4 => CliError::Zlib(String::new()),
            5 => CliError::Format(String::new()),
            6 => CliError::Signing(String::new()),
            _ => CliError::Io(String::new()),
        };
        let code = err.exit_code();
        assert!(code == EXIT_FAILURE || code == EXIT_FATAL || code == EXIT_USAGE);
        assert_ne!(code, EXIT_OK);
    }

    #[kani::proof]
    fn kani_parse_hash_algo_exact() {
        let sel: u8 = kani::any();
        match sel & 3 {
            0 => {
                assert_eq!(parse_hash_algo_bytes(b"sha1"), Some(HashAlgo::Sha1));
            }
            1 => {
                assert_eq!(parse_hash_algo_bytes(b"sha256"), Some(HashAlgo::Sha256));
            }
            _ => {
                assert!(parse_hash_algo_bytes(b"md5").is_none());
            }
        }
    }
}
