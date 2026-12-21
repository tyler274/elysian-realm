# Preface

*As I've Written - The Design and Implementation of the Elysian Realm Operating System* documents the
architecture, safety invariants, storage stack, networking protocols, and
formal verification methodology of the **Elysia** operating system stack,
authored by **Tyler Port**.

Inspired by the clear, subsystem-by-subsystem organization of classic BSD
systems texts {{cite:mckusick2014freebsd}}, this 17-chapter book is written
entirely as original engineering prose. Every citation opens an offline
hover/focus popover summarizing the referenced work, its verified DOI (or
explicit pre-DOI waiver), and its rights status.

Quantitative claims are synchronized mechanically from kernel proof and TCB
ratchet files via `scripts/sync-metrics.py`. See
[Verification Metrics Snapshot](metrics-snapshot.md) for the current recorded
baseline.
