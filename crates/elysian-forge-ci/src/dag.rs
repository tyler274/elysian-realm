//! Workflow DAG parser (`.github/workflows/*.yml` subset and native Rust
//! pipeline specs) with deterministic cycle detection and topological ordering.

use std::collections::BTreeMap;

/// Maximum number of jobs accepted in a single workflow DAG.
pub const MAX_JOBS: usize = 32;
/// Maximum number of steps permitted in a single job.
pub const MAX_STEPS_PER_JOB: usize = 32;
/// Maximum number of `needs` dependencies permitted on a single job.
pub const MAX_DEPS_PER_JOB: usize = 16;
/// Maximum byte length for a job identifier.
pub const MAX_JOB_ID_LEN: usize = 64;

/// Event that can trigger a workflow run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TriggerEvent {
    /// Push to a branch or default ref.
    Push,
    /// Pull request open/synchronize event.
    PullRequest,
    /// Git tag push event.
    Tag,
    /// Manual owner-dispatched run (`workflow_dispatch`).
    Manual,
}

/// Ephemeral virtualized runner backend requested by a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JobRunnerKind {
    /// Firecracker microVM over KVM.
    FirecrackerKvm,
    /// QEMU KVM guest.
    QemuKvm,
}

/// Single shell step within a job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepSpec {
    /// Human-readable step name.
    pub name: String,
    /// Command line string executed inside the ephemeral guest.
    pub command: String,
}

/// Job definition inside a [`WorkflowDag`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobSpec {
    /// Stable job identifier (ASCII alphanumeric, `-`, `_`).
    pub id: String,
    /// Optional human-readable display name.
    pub name: String,
    /// Runner backend kind.
    pub runner: JobRunnerKind,
    /// Job IDs that must finish before this job begins.
    pub needs: Vec<String>,
    /// Ordered step list.
    pub steps: Vec<StepSpec>,
    /// Whether this job requests read-only Cargo-ZFS CAS mounts.
    pub requires_cas: bool,
    /// Job execution timeout in seconds.
    pub timeout_secs: u64,
}

/// Parsed or natively constructed workflow DAG.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowDag {
    /// Workflow display name.
    pub name: String,
    /// Trigger events activating this workflow.
    pub triggers: Vec<TriggerEvent>,
    /// Ordered list of job definitions.
    pub jobs: Vec<JobSpec>,
}

/// Errors produced by workflow parsing, validation, or cycle detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DagError {
    /// Workflow name was empty or omitted.
    EmptyWorkflowName,
    /// No jobs were defined.
    EmptyJobs,
    /// Job count exceeded [`MAX_JOBS`].
    TooManyJobs,
    /// Step count in a job exceeded [`MAX_STEPS_PER_JOB`].
    TooManySteps {
        /// Offending job ID.
        job_id: String,
    },
    /// Dependency count in a job exceeded [`MAX_DEPS_PER_JOB`].
    TooManyDependencies {
        /// Offending job ID.
        job_id: String,
    },
    /// Job ID failed strict ASCII identifier validation or length cap.
    InvalidJobId {
        /// Offending raw identifier.
        job_id: String,
    },
    /// Two jobs shared the same identifier.
    DuplicateJobId {
        /// Duplicated identifier.
        job_id: String,
    },
    /// A job referenced an unknown dependency ID.
    UnknownDependency {
        /// Declaring job ID.
        job_id: String,
        /// Missing dependency ID.
        dependency: String,
    },
    /// A job listed itself in `needs`.
    SelfDependency {
        /// Offending job ID.
        job_id: String,
    },
    /// The dependency graph contains at least one cycle.
    CycleDetected,
    /// A job requested an unknown or unsupported runner label.
    UnsupportedRunner {
        /// Offending job ID.
        job_id: String,
        /// Unsupported runner string.
        runner: String,
    },
    /// Malformed YAML line encountered while parsing the workflow subset.
    SyntaxError {
        /// 1-based line number.
        line: usize,
        /// Short diagnostic message.
        message: String,
    },
}

/// Pure scalar topological-rank ordering check matching the formal model.
#[must_use]
pub const fn is_valid_topo_rank(dep_rank: usize, job_rank: usize) -> bool {
    dep_rank < job_rank
}

/// Returns `true` when `id` is a valid bounded workflow job identifier.
#[must_use]
pub fn is_valid_job_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_JOB_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Validates a native Rust [`WorkflowDag`] and returns a deterministic
/// topological execution order (indices into `dag.jobs`).
pub fn validate_native_pipeline(dag: &WorkflowDag) -> Result<Vec<usize>, DagError> {
    if dag.name.trim().is_empty() {
        return Err(DagError::EmptyWorkflowName);
    }
    detect_cycle_and_topo_order(dag)
}

/// Checks bounds, job ID uniqueness, dependency resolution, and acyclicity,
/// returning a deterministic lexicographic topological order using Kahn's
/// algorithm.
pub fn detect_cycle_and_topo_order(dag: &WorkflowDag) -> Result<Vec<usize>, DagError> {
    if dag.jobs.is_empty() {
        return Err(DagError::EmptyJobs);
    }
    if dag.jobs.len() > MAX_JOBS {
        return Err(DagError::TooManyJobs);
    }

    let mut id_to_idx: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, job) in dag.jobs.iter().enumerate() {
        if !is_valid_job_id(&job.id) {
            return Err(DagError::InvalidJobId {
                job_id: job.id.clone(),
            });
        }
        if job.steps.len() > MAX_STEPS_PER_JOB {
            return Err(DagError::TooManySteps {
                job_id: job.id.clone(),
            });
        }
        if job.needs.len() > MAX_DEPS_PER_JOB {
            return Err(DagError::TooManyDependencies {
                job_id: job.id.clone(),
            });
        }
        if id_to_idx.insert(job.id.as_str(), idx).is_some() {
            return Err(DagError::DuplicateJobId {
                job_id: job.id.clone(),
            });
        }
    }

    let n = dag.jobs.len();
    let mut in_degree = vec![0usize; n];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];

    for (idx, job) in dag.jobs.iter().enumerate() {
        let mut seen_deps: Vec<usize> = Vec::with_capacity(job.needs.len());
        for dep in &job.needs {
            if dep == &job.id {
                return Err(DagError::SelfDependency {
                    job_id: job.id.clone(),
                });
            }
            let Some(&dep_idx) = id_to_idx.get(dep.as_str()) else {
                return Err(DagError::UnknownDependency {
                    job_id: job.id.clone(),
                    dependency: dep.clone(),
                });
            };
            if !seen_deps.contains(&dep_idx) {
                seen_deps.push(dep_idx);
                in_degree[idx] += 1;
                dependents[dep_idx].push(idx);
            }
        }
    }

    let mut order = Vec::with_capacity(n);
    let mut emitted = vec![false; n];
    while order.len() < n {
        let next = (0..n).find(|&i| !emitted[i] && in_degree[i] == 0);
        let Some(curr) = next else {
            return Err(DagError::CycleDetected);
        };
        emitted[curr] = true;
        order.push(curr);
        for &dep in &dependents[curr] {
            in_degree[dep] = in_degree[dep].saturating_sub(1);
        }
    }

    Ok(order)
}

/// Verifies that `order` is a permutation of `0..dag.jobs.len()` respecting
/// every `needs` dependency edge.
#[must_use]
pub fn verify_topo_order(dag: &WorkflowDag, order: &[usize]) -> bool {
    let n = dag.jobs.len();
    if order.len() != n {
        return false;
    }
    let mut rank: Vec<Option<usize>> = vec![None; n];
    for (r, &idx) in order.iter().enumerate() {
        if idx >= n || rank[idx].is_some() {
            return false;
        }
        rank[idx] = Some(r);
    }
    let mut id_to_idx: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, job) in dag.jobs.iter().enumerate() {
        id_to_idx.insert(job.id.as_str(), idx);
    }
    for (job_idx, job) in dag.jobs.iter().enumerate() {
        let Some(job_rank) = rank[job_idx] else {
            return false;
        };
        for dep in &job.needs {
            let Some(&dep_idx) = id_to_idx.get(dep.as_str()) else {
                return false;
            };
            let Some(dep_rank) = rank[dep_idx] else {
                return false;
            };
            if !is_valid_topo_rank(dep_rank, job_rank) {
                return false;
            }
        }
    }
    true
}

/// Parses a strict, deterministic `.github/workflows/*.yml` subset into a
/// validated [`WorkflowDag`].
pub fn parse_workflow_yaml(input: &str) -> Result<WorkflowDag, DagError> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Root,
        On,
        Jobs,
        JobBody,
        NeedsList,
        Steps,
    }

    let mut workflow_name = String::new();
    let mut triggers: Vec<TriggerEvent> = Vec::new();
    let mut jobs: Vec<JobSpec> = Vec::new();
    let mut section = Section::Root;
    let mut current_job: Option<JobSpec> = None;
    let mut current_step: Option<StepSpec> = None;

    for (zero_idx, raw_line) in input.lines().enumerate() {
        let line_no = zero_idx + 1;
        if raw_line.contains('\t') {
            return Err(DagError::SyntaxError {
                line: line_no,
                message: "tabs are disallowed in workflow indentation".to_owned(),
            });
        }
        if raw_line
            .bytes()
            .any(|b| b < 0x20 && !matches!(b, b'\r' | b'\n'))
        {
            return Err(DagError::SyntaxError {
                line: line_no,
                message: "control characters disallowed in workflow YAML".to_owned(),
            });
        }

        let trimmed_end = raw_line.trim_end();
        let trimmed = trimmed_end.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = trimmed_end.len() - trimmed.len();

        if indent == 0 {
            flush_step(&mut current_job, &mut current_step);
            if let Some(job) = current_job.take() {
                jobs.push(job);
            }
            if let Some(val) = trimmed.strip_prefix("name:") {
                workflow_name = strip_quotes(val.trim()).to_owned();
                section = Section::Root;
            } else if let Some(val) = trimmed.strip_prefix("on:") {
                let rest = val.trim();
                if rest.is_empty() {
                    section = Section::On;
                } else {
                    for item in parse_inline_list(rest) {
                        if let Some(ev) = parse_trigger(item)
                            && !triggers.contains(&ev)
                        {
                            triggers.push(ev);
                        }
                    }
                    section = Section::Root;
                }
            } else if trimmed == "jobs:" {
                section = Section::Jobs;
            } else {
                return Err(DagError::SyntaxError {
                    line: line_no,
                    message: format!("unsupported top-level key: {trimmed}"),
                });
            }
            continue;
        }

        if section == Section::On && indent >= 2 {
            let key = trimmed.trim_end_matches(':').trim();
            if let Some(ev) = parse_trigger(key)
                && !triggers.contains(&ev)
            {
                triggers.push(ev);
            }
            continue;
        }

        if indent == 2
            && matches!(
                section,
                Section::Jobs | Section::JobBody | Section::NeedsList | Section::Steps
            )
        {
            flush_step(&mut current_job, &mut current_step);
            if let Some(job) = current_job.take() {
                jobs.push(job);
            }
            let Some(job_id) = trimmed.strip_suffix(':').map(str::trim) else {
                return Err(DagError::SyntaxError {
                    line: line_no,
                    message: format!("expected job mapping key, got: {trimmed}"),
                });
            };
            if !is_valid_job_id(job_id) {
                return Err(DagError::InvalidJobId {
                    job_id: job_id.to_owned(),
                });
            }
            current_job = Some(JobSpec {
                id: job_id.to_owned(),
                name: job_id.to_owned(),
                runner: JobRunnerKind::FirecrackerKvm,
                needs: Vec::new(),
                steps: Vec::new(),
                requires_cas: true,
                timeout_secs: 1800,
            });
            section = Section::JobBody;
            continue;
        }

        if indent == 4
            && matches!(
                section,
                Section::JobBody | Section::NeedsList | Section::Steps
            )
        {
            flush_step(&mut current_job, &mut current_step);
            let Some(job) = current_job.as_mut() else {
                return Err(DagError::SyntaxError {
                    line: line_no,
                    message: "job property without enclosing job".to_owned(),
                });
            };
            if let Some(val) = trimmed.strip_prefix("name:") {
                job.name = strip_quotes(val.trim()).to_owned();
                section = Section::JobBody;
            } else if let Some(val) = trimmed.strip_prefix("runs-on:") {
                let raw_runner = strip_quotes(val.trim());
                job.runner =
                    parse_runner(raw_runner).ok_or_else(|| DagError::UnsupportedRunner {
                        job_id: job.id.clone(),
                        runner: raw_runner.to_owned(),
                    })?;
                section = Section::JobBody;
            } else if let Some(val) = trimmed.strip_prefix("needs:") {
                let rest = val.trim();
                if rest.is_empty() {
                    section = Section::NeedsList;
                } else {
                    for dep in parse_inline_list(rest) {
                        job.needs.push(strip_quotes(dep).to_owned());
                    }
                    section = Section::JobBody;
                }
            } else if let Some(val) = trimmed.strip_prefix("timeout-minutes:") {
                let mins: u64 = val.trim().parse().map_err(|_| DagError::SyntaxError {
                    line: line_no,
                    message: "invalid timeout-minutes integer".to_owned(),
                })?;
                job.timeout_secs = mins.saturating_mul(60);
                section = Section::JobBody;
            } else if let Some(val) = trimmed.strip_prefix("cas:") {
                match val.trim() {
                    "true" => job.requires_cas = true,
                    "false" => job.requires_cas = false,
                    _ => {
                        return Err(DagError::SyntaxError {
                            line: line_no,
                            message: "cas must be true or false".to_owned(),
                        });
                    }
                }
                section = Section::JobBody;
            } else if trimmed == "steps:" {
                section = Section::Steps;
            } else {
                return Err(DagError::SyntaxError {
                    line: line_no,
                    message: format!("unsupported job key: {trimmed}"),
                });
            }
            continue;
        }

        if section == Section::NeedsList && indent >= 6 {
            let Some(job) = current_job.as_mut() else {
                return Err(DagError::SyntaxError {
                    line: line_no,
                    message: "needs entry without enclosing job".to_owned(),
                });
            };
            let Some(dep) = trimmed.strip_prefix("- ").map(str::trim) else {
                return Err(DagError::SyntaxError {
                    line: line_no,
                    message: "expected '- <job_id>' in needs list".to_owned(),
                });
            };
            job.needs.push(strip_quotes(dep).to_owned());
            continue;
        }

        if section == Section::Steps && indent >= 6 {
            if let Some(rest) = trimmed.strip_prefix("- ") {
                flush_step(&mut current_job, &mut current_step);
                let mut step = StepSpec {
                    name: String::new(),
                    command: String::new(),
                };
                if let Some(val) = rest.strip_prefix("name:") {
                    step.name = strip_quotes(val.trim()).to_owned();
                } else if let Some(val) = rest.strip_prefix("run:") {
                    step.command = strip_quotes(val.trim()).to_owned();
                } else {
                    return Err(DagError::SyntaxError {
                        line: line_no,
                        message: format!("unsupported step key: {rest}"),
                    });
                }
                current_step = Some(step);
            } else if let Some(step) = current_step.as_mut() {
                if let Some(val) = trimmed.strip_prefix("name:") {
                    step.name = strip_quotes(val.trim()).to_owned();
                } else if let Some(val) = trimmed.strip_prefix("run:") {
                    step.command = strip_quotes(val.trim()).to_owned();
                } else {
                    return Err(DagError::SyntaxError {
                        line: line_no,
                        message: format!("unsupported step field: {trimmed}"),
                    });
                }
            } else {
                return Err(DagError::SyntaxError {
                    line: line_no,
                    message: "step field without enclosing '- ' item".to_owned(),
                });
            }
            continue;
        }

        return Err(DagError::SyntaxError {
            line: line_no,
            message: format!("unexpected indentation ({indent}) for: {trimmed}"),
        });
    }

    flush_step(&mut current_job, &mut current_step);
    if let Some(job) = current_job.take() {
        jobs.push(job);
    }

    let dag = WorkflowDag {
        name: workflow_name,
        triggers,
        jobs,
    };
    let _order = validate_native_pipeline(&dag)?;
    Ok(dag)
}

fn flush_step(current_job: &mut Option<JobSpec>, current_step: &mut Option<StepSpec>) {
    if let (Some(job), Some(step)) = (current_job.as_mut(), current_step.take()) {
        job.steps.push(step);
    }
}

fn strip_quotes(s: &str) -> &str {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn parse_inline_list(raw: &str) -> Vec<&str> {
    let inner = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    inner
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse_trigger(raw: &str) -> Option<TriggerEvent> {
    match raw {
        "push" => Some(TriggerEvent::Push),
        "pull_request" => Some(TriggerEvent::PullRequest),
        "tag" | "tags" => Some(TriggerEvent::Tag),
        "workflow_dispatch" | "manual" => Some(TriggerEvent::Manual),
        _ => None,
    }
}

fn parse_runner(raw: &str) -> Option<JobRunnerKind> {
    match raw {
        "firecracker-kvm" | "elysia-firecracker" => Some(JobRunnerKind::FirecrackerKvm),
        "qemu-kvm" | "elysia-qemu" => Some(JobRunnerKind::QemuKvm),
        _ => None,
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_workflow_and_computes_topo_order() {
        let yaml = r#"
name: forge-ci
on: [push, pull_request]
jobs:
  lint:
    name: Clippy and fmt
    runs-on: firecracker-kvm
    timeout-minutes: 15
    steps:
      - name: Check fmt
        run: cargo fmt --check
  verify:
    runs-on: qemu-kvm
    needs: [lint]
    steps:
      - name: Kani
        run: cargo kani
  report:
    runs-on: firecracker-kvm
    needs:
      - lint
      - verify
    steps:
      - run: echo ok
"#;
        let dag = parse_workflow_yaml(yaml).expect("valid workflow");
        assert_eq!(dag.name, "forge-ci");
        assert_eq!(
            dag.triggers,
            vec![TriggerEvent::Push, TriggerEvent::PullRequest]
        );
        let order = detect_cycle_and_topo_order(&dag).expect("acyclic");
        assert_eq!(order, vec![0, 1, 2]);
        assert!(verify_topo_order(&dag, &order));
    }

    #[test]
    fn detects_cycles_and_self_deps() {
        let cyclic = r#"
name: cyclic
on: push
jobs:
  a:
    runs-on: firecracker-kvm
    needs: [b]
  b:
    runs-on: firecracker-kvm
    needs: [a]
"#;
        assert_eq!(parse_workflow_yaml(cyclic), Err(DagError::CycleDetected));

        let self_dep = r#"
name: self-dep
on: push
jobs:
  a:
    runs-on: firecracker-kvm
    needs: [a]
"#;
        assert_eq!(
            parse_workflow_yaml(self_dep),
            Err(DagError::SelfDependency {
                job_id: "a".to_owned()
            })
        );
    }

    #[test]
    fn rejects_tabs_unknown_deps_and_unsupported_runner() {
        let tabbed = "name: bad\n\tjobs:\n";
        assert!(matches!(
            parse_workflow_yaml(tabbed),
            Err(DagError::SyntaxError { .. })
        ));

        let unknown = "name: bad\non: push\njobs:\n  a:\n    runs-on: firecracker-kvm\n    needs: [missing]\n";
        assert_eq!(
            parse_workflow_yaml(unknown),
            Err(DagError::UnknownDependency {
                job_id: "a".to_owned(),
                dependency: "missing".to_owned(),
            })
        );

        let bad_runner = "name: bad\non: push\njobs:\n  a:\n    runs-on: host-shell\n";
        assert_eq!(
            parse_workflow_yaml(bad_runner),
            Err(DagError::UnsupportedRunner {
                job_id: "a".to_owned(),
                runner: "host-shell".to_owned(),
            })
        );
    }
}
