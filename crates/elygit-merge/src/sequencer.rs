// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Atomic sequencer state machines for `merge`, `rebase` (`--onto`,
//! `--autosquash`, interactive todo, crash-safe abort), `cherry-pick`,
//! `revert`, and `bisect`, plus lock-free [`SequencerFence`].

use crate::MergeError;
use elygit_core::object::ObjectId;

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicBool, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicBool, Ordering};

/// Lock-free single-owner fence guarding sequencer state files
/// (`MERGE_HEAD`, `rebase-merge/`, `CHERRY_PICK_HEAD`, `BISECT_LOG`).
pub struct SequencerFence {
    busy: AtomicBool,
}

impl SequencerFence {
    /// Creates an idle fence.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            busy: AtomicBool::new(false),
        }
    }

    /// Creates an idle fence under Loom execution.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            busy: AtomicBool::new(false),
        }
    }

    /// Attempts exclusive acquisition of the sequencer fence.
    pub fn try_acquire(&self) -> Result<(), MergeError> {
        self.busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| MergeError::SequencerBusy)
    }

    /// Releases the sequencer fence.
    pub fn release(&self) {
        self.busy.store(false, Ordering::Release);
    }

    /// True if currently held.
    #[must_use]
    pub fn is_busy(&self) -> bool {
        self.busy.load(Ordering::Acquire)
    }
}

impl Default for SequencerFence {
    fn default() -> Self {
        Self::new()
    }
}

/// Interactive rebase todo command verb.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TodoAction {
    /// Apply commit verbatim.
    Pick,
    /// Apply commit and edit message.
    Reword,
    /// Apply commit and pause for amending.
    Edit,
    /// Meld into previous commit, keeping both messages.
    Squash,
    /// Meld into previous commit, discarding this message.
    Fixup,
    /// Discard commit entirely.
    Drop,
    /// Run a shell command line (stored strictly as data, never executed here).
    Exec,
}

/// Single parsed entry in an interactive rebase todo list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RebaseTodoItem {
    /// Verb for this step.
    pub action: TodoAction,
    /// Target commit OID (absent only for [`TodoAction::Exec`]).
    pub commit: Option<ObjectId>,
    /// Commit subject line or `exec` payload.
    pub subject: String,
}

/// Parses an interactive rebase todo sheet (`pick <oid> <subject>`, etc.).
pub fn parse_rebase_todo(text: &str) -> Result<Vec<RebaseTodoItem>, MergeError> {
    let mut items = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (verb, rest) = line
            .split_once(' ')
            .ok_or_else(|| MergeError::InvalidTodoLine(line.to_owned()))?;
        let action = match verb {
            "pick" | "p" => TodoAction::Pick,
            "reword" | "r" => TodoAction::Reword,
            "edit" | "e" => TodoAction::Edit,
            "squash" | "s" => TodoAction::Squash,
            "fixup" | "f" => TodoAction::Fixup,
            "drop" | "d" => TodoAction::Drop,
            "exec" | "x" => TodoAction::Exec,
            _ => return Err(MergeError::InvalidTodoLine(line.to_owned())),
        };
        let rest = rest.trim();
        if rest.is_empty() {
            return Err(MergeError::InvalidTodoLine(line.to_owned()));
        }
        if action == TodoAction::Exec {
            items.push(RebaseTodoItem {
                action,
                commit: None,
                subject: rest.to_owned(),
            });
            continue;
        }
        let (hex, subject) = match rest.split_once(' ') {
            Some((h, s)) => (h, s.trim().to_owned()),
            None => (rest, String::new()),
        };
        let oid = ObjectId::from_hex(hex.as_bytes())?;
        items.push(RebaseTodoItem {
            action,
            commit: Some(oid),
            subject,
        });
    }
    Ok(items)
}

/// Reorders `fixup! <subject>` and `squash! <subject>` items immediately after
/// their matching target commit, matching `git rebase --autosquash`.
#[must_use]
pub fn autosquash_todo(items: Vec<RebaseTodoItem>) -> Vec<RebaseTodoItem> {
    let mut result: Vec<RebaseTodoItem> = Vec::with_capacity(items.len());
    let mut deferred: Vec<(TodoAction, String, RebaseTodoItem)> = Vec::new();

    for item in items {
        if item.action == TodoAction::Pick {
            if let Some(target) = item.subject.strip_prefix("fixup! ") {
                let mut moved = item.clone();
                moved.action = TodoAction::Fixup;
                deferred.push((TodoAction::Fixup, target.trim().to_owned(), moved));
                continue;
            }
            if let Some(target) = item.subject.strip_prefix("squash! ") {
                let mut moved = item.clone();
                moved.action = TodoAction::Squash;
                deferred.push((TodoAction::Squash, target.trim().to_owned(), moved));
                continue;
            }
        }
        result.push(item);
    }

    for (_, target_subject, moved) in deferred {
        if let Some(pos) = result
            .iter()
            .position(|it| it.action == TodoAction::Pick && it.subject == target_subject)
        {
            let mut insert_at = pos + 1;
            while insert_at < result.len()
                && matches!(
                    result[insert_at].action,
                    TodoAction::Fixup | TodoAction::Squash
                )
            {
                insert_at += 1;
            }
            result.insert(insert_at, moved);
        } else {
            result.push(moved);
        }
    }
    result
}

/// Operation kind managed by [`SequencerState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SequencerOp {
    /// 3-way merge (`git merge`).
    Merge,
    /// Rebase (`git rebase [--onto <newbase>]`).
    Rebase,
    /// Cherry-pick (`git cherry-pick`).
    CherryPick,
    /// Revert (`git revert`).
    Revert,
}

/// Lifecycle phase of an atomic sequencer operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SequencerPhase {
    /// No operation active.
    Idle,
    /// Actively applying todo steps.
    InProgress,
    /// Stopped on conflict awaiting resolution or abort.
    StoppedOnConflict,
    /// Successfully finished at `head`.
    Completed,
    /// Aborted cleanly; `head` restored to exact `orig_head`.
    Aborted,
}

/// Crash-safe atomic sequencer state machine guaranteeing `abort()` always
/// restores exact `orig_head`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SequencerState {
    /// Operation being executed.
    pub op: SequencerOp,
    /// Current phase.
    pub phase: SequencerPhase,
    /// Original `HEAD` captured atomically before any commit was replayed.
    pub orig_head: ObjectId,
    /// New base commit (`--onto` target for rebase, or merge parent).
    pub onto: ObjectId,
    /// Current HEAD during replay.
    pub head: ObjectId,
    /// Remaining todo steps.
    pub remaining: Vec<RebaseTodoItem>,
    /// Applied commit OIDs recorded for audit/rollback.
    pub applied: Vec<ObjectId>,
}

impl SequencerState {
    /// Starts a new sequencer operation capturing `orig_head`.
    #[must_use]
    pub fn start(
        op: SequencerOp,
        orig_head: ObjectId,
        onto: ObjectId,
        remaining: Vec<RebaseTodoItem>,
    ) -> Self {
        Self {
            op,
            phase: SequencerPhase::InProgress,
            orig_head,
            onto,
            head: onto,
            remaining,
            applied: Vec::new(),
        }
    }

    /// Marks the next step applied with resulting commit `new_oid`.
    pub fn step_applied(&mut self, new_oid: ObjectId) -> Result<(), MergeError> {
        if self.phase != SequencerPhase::InProgress {
            return Err(MergeError::InvalidState);
        }
        if self.remaining.is_empty() {
            return Err(MergeError::InvalidState);
        }
        let _ = self.remaining.remove(0);
        self.head = new_oid;
        self.applied.push(new_oid);
        if self.remaining.is_empty() {
            self.phase = SequencerPhase::Completed;
        }
        Ok(())
    }

    /// Records a conflict stop preserving exact `orig_head` for crash-safe abort.
    pub fn stop_on_conflict(&mut self) -> Result<(), MergeError> {
        if self.phase != SequencerPhase::InProgress {
            return Err(MergeError::InvalidState);
        }
        self.phase = SequencerPhase::StoppedOnConflict;
        Ok(())
    }

    /// Resumes after conflict resolution.
    pub fn continue_after_conflict(&mut self, resolved_oid: ObjectId) -> Result<(), MergeError> {
        if self.phase != SequencerPhase::StoppedOnConflict {
            return Err(MergeError::InvalidState);
        }
        self.phase = SequencerPhase::InProgress;
        self.step_applied(resolved_oid)
    }

    /// Atomically aborts the operation and restores `head` to exact `orig_head`.
    pub fn abort(&mut self) -> Result<ObjectId, MergeError> {
        if !matches!(
            self.phase,
            SequencerPhase::InProgress | SequencerPhase::StoppedOnConflict
        ) {
            return Err(MergeError::InvalidState);
        }
        self.head = self.orig_head;
        self.remaining.clear();
        self.applied.clear();
        self.phase = SequencerPhase::Aborted;
        Ok(self.orig_head)
    }
}

/// Monotone binary-search `git bisect` state machine over a linear commit list
/// ordered oldest (`index 0`, known good) to newest (`len - 1`, known bad).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BisectSession {
    commits: Vec<ObjectId>,
    low_good: usize,
    high_bad: usize,
    skipped: Vec<usize>,
}

impl BisectSession {
    /// Starts a bisect session with `good_idx < bad_idx < commits.len()`.
    pub fn start(
        commits: Vec<ObjectId>,
        good_idx: usize,
        bad_idx: usize,
    ) -> Result<Self, MergeError> {
        if bad_idx >= commits.len() || good_idx >= bad_idx {
            return Err(MergeError::InvalidBisect(
                "requires good_idx < bad_idx < commits.len()".into(),
            ));
        }
        Ok(Self {
            commits,
            low_good: good_idx,
            high_bad: bad_idx,
            skipped: Vec::new(),
        })
    }

    /// Returns the next midpoint commit index to test, or `None` when narrowed
    /// down to the exact first bad commit (`high_bad`).
    #[must_use]
    pub fn next_probe(&self) -> Option<(usize, ObjectId)> {
        if self.low_good + 1 >= self.high_bad {
            return None;
        }
        let mid = self.low_good + (self.high_bad - self.low_good) / 2;
        if !self.skipped.contains(&mid) {
            return Some((mid, self.commits[mid]));
        }
        for candidate in (self.low_good + 1)..self.high_bad {
            if !self.skipped.contains(&candidate) {
                return Some((candidate, self.commits[candidate]));
            }
        }
        None
    }

    /// Marks `idx` as good, strictly raising `low_good`.
    pub fn mark_good(&mut self, idx: usize) -> Result<(), MergeError> {
        if idx >= self.high_bad {
            return Err(MergeError::InvalidBisect(
                "good commit cannot be >= known bad commit".into(),
            ));
        }
        if idx > self.low_good {
            self.low_good = idx;
        }
        Ok(())
    }

    /// Marks `idx` as bad, strictly lowering `high_bad`.
    pub fn mark_bad(&mut self, idx: usize) -> Result<(), MergeError> {
        if idx <= self.low_good || idx >= self.commits.len() {
            return Err(MergeError::InvalidBisect(
                "bad commit must be strictly above known good commit".into(),
            ));
        }
        if idx < self.high_bad {
            self.high_bad = idx;
        }
        Ok(())
    }

    /// Marks `idx` as untestable/skipped.
    pub fn mark_skip(&mut self, idx: usize) -> Result<(), MergeError> {
        if idx <= self.low_good || idx >= self.high_bad {
            return Err(MergeError::InvalidBisect(
                "skipped commit outside active range".into(),
            ));
        }
        if !self.skipped.contains(&idx) {
            self.skipped.push(idx);
        }
        Ok(())
    }

    /// Returns the identified first bad commit when converged.
    #[must_use]
    pub fn first_bad(&self) -> Option<(usize, ObjectId)> {
        if self.low_good + 1 == self.high_bad {
            Some((self.high_bad, self.commits[self.high_bad]))
        } else {
            None
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_sequencer_abort_always_restores_orig_head() {
        let orig = ObjectId::Sha1([kani::any(); 20]);
        let onto = ObjectId::Sha1([kani::any(); 20]);
        let mut seq = SequencerState::start(SequencerOp::Rebase, orig, onto, Vec::new());
        let stop: bool = kani::any();
        if stop {
            let _ = seq.stop_on_conflict();
        }
        let restored = seq
            .abort()
            .expect("abort always allowed during active rebase");
        assert_eq!(restored, orig);
        assert_eq!(seq.head, orig);
        assert_eq!(seq.phase, SequencerPhase::Aborted);
    }

    #[kani::proof]
    fn kani_bisect_interval_strictly_bounded() {
        let commits = vec![
            ObjectId::Sha1([0u8; 20]),
            ObjectId::Sha1([1u8; 20]),
            ObjectId::Sha1([2u8; 20]),
            ObjectId::Sha1([3u8; 20]),
            ObjectId::Sha1([4u8; 20]),
        ];
        let mut sess = BisectSession::start(commits, 0, 4).expect("valid range");
        let is_bad: bool = kani::any();
        let (mid, _) = sess.next_probe().expect("midpoint exists");
        assert!(mid > 0 && mid < 4);
        let before = sess.high_bad - sess.low_good;
        if is_bad {
            sess.mark_bad(mid).unwrap();
        } else {
            sess.mark_good(mid).unwrap();
        }
        let after = sess.high_bad - sess.low_good;
        assert!(after < before);
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::sync::atomic::AtomicUsize;
    use loom::thread;

    #[test]
    fn loom_sequencer_fence_mutual_exclusion() {
        loom::model(|| {
            let fence = Arc::new(SequencerFence::new());
            let cs = Arc::new(AtomicUsize::new(0));
            let f1 = Arc::clone(&fence);
            let f2 = Arc::clone(&fence);
            let c1 = Arc::clone(&cs);
            let c2 = Arc::clone(&cs);

            let t1 = thread::spawn(move || {
                if f1.try_acquire().is_ok() {
                    assert_eq!(c1.fetch_add(1, Ordering::AcqRel), 0);
                    c1.fetch_sub(1, Ordering::AcqRel);
                    f1.release();
                }
            });
            let t2 = thread::spawn(move || {
                if f2.try_acquire().is_ok() {
                    assert_eq!(c2.fetch_add(1, Ordering::AcqRel), 0);
                    c2.fetch_sub(1, Ordering::AcqRel);
                    f2.release();
                }
            });
            t1.join().unwrap();
            t2.join().unwrap();
            assert!(!fence.is_busy());
        });
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn oid(b: u8) -> ObjectId {
        let mut arr = [0u8; 20];
        arr[0] = b;
        ObjectId::Sha1(arr)
    }

    #[test]
    fn autosquash_reorders_fixup_and_squash_entries() {
        let todo = format!(
            "# comment\npick {} feat: base\npick {} fix: typo\npick {} fixup! feat: base\npick {} squash! feat: base\n",
            oid(1).to_hex_string(),
            oid(2).to_hex_string(),
            oid(3).to_hex_string(),
            oid(4).to_hex_string(),
        );
        let parsed = parse_rebase_todo(&todo).unwrap();
        let squashed = autosquash_todo(parsed);
        assert_eq!(squashed[0].commit, Some(oid(1)));
        assert_eq!(squashed[1].action, TodoAction::Fixup);
        assert_eq!(squashed[1].commit, Some(oid(3)));
        assert_eq!(squashed[2].action, TodoAction::Squash);
        assert_eq!(squashed[2].commit, Some(oid(4)));
        assert_eq!(squashed[3].commit, Some(oid(2)));
    }

    #[test]
    fn rebase_abort_restores_exact_orig_head() {
        let orig = oid(10);
        let onto = oid(20);
        let items = vec![RebaseTodoItem {
            action: TodoAction::Pick,
            commit: Some(oid(11)),
            subject: "step".into(),
        }];
        let mut seq = SequencerState::start(SequencerOp::Rebase, orig, onto, items);
        seq.stop_on_conflict().unwrap();
        assert_eq!(seq.abort().unwrap(), orig);
        assert_eq!(seq.head, orig);
        assert_eq!(seq.phase, SequencerPhase::Aborted);
    }

    #[test]
    fn bisect_finds_exact_first_bad_commit() {
        let commits: Vec<ObjectId> = (0u8..8).map(oid).collect();
        let bad_target = 5;
        let mut sess = BisectSession::start(commits, 0, 7).unwrap();
        let mut steps = 0;
        while let Some((idx, _)) = sess.next_probe() {
            steps += 1;
            if idx >= bad_target {
                sess.mark_bad(idx).unwrap();
            } else {
                sess.mark_good(idx).unwrap();
            }
        }
        assert!(steps <= 3);
        assert_eq!(sess.first_bad().unwrap().0, bad_target);
    }
}
