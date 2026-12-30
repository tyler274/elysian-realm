# elysian-cri-runtime

Pure-safe (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`) Kubernetes CRI v1 runtime foundation (`DAB-601`):

- CRI v1 PodSandbox and Container finite-state machines with permanently absorbing `Removed` teardown.
- Lock-free 64-bit epoch-tagged `AtomicSandboxLatch` (`Acquire`/`AcqRel` CAS loops, 61-bit monotonic epoch preventing ABA reuse, verified with Loom DPOR).
- BuildKit DAG cycle validator (iterative 3-color DFS) and OCI manifest/layer validator blocking zip-slip (`..`, leading `/`, `\`, duplicate slashes, control bytes), case-insensitive `.zfs`, malformed digests, and duplicate layers.
- Rootless network-namespace and port-forward policy validator blocking `host_network`, `privileged`, missing userns/netns isolation, privileged host ports, and SSRF loopback/metadata/Tailscale targets.
