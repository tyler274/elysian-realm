# Citation Index

Every citation in this book resolves offline from `docs/references/references.bib`
and `docs/references/excerpts.toml`. Every peer-reviewed paper or standard
carries a verified DOI; pre-DOI classics, textbooks, and narrative references
carry an explicit `doi_waiver` documenting rights status.

## Peer-Reviewed Papers & Standards (Verified DOIs)

| Key | Reference | DOI |
| --- | --- | --- |
| `abeni1998cbs` | Abeni & Buttazzo, *Integrating Multimedia Applications in Hard Real-Time Systems*, IEEE RTSS '98 {{cite:abeni1998cbs}} | `10.1109/REAL.1998.739726` |
| `chen2025asterinas` | Chen et al., *Asterinas: A Linux ABI-Compatible, Rust-Based Framekernel OS*, USENIX ATC '25 {{cite:chen2025asterinas}} | `10.48550/arXiv.2506.03876` |
| `donenfeld2017wireguard` | Donenfeld, *WireGuard: Next Generation Kernel Network Tunnel*, NDSS '17 {{cite:donenfeld2017wireguard}} | `10.14722/NDSS.2017.23160` |
| `hawblitzel2015ironfleet` | Hawblitzel et al., *IronFleet: Proving Practical Distributed Systems Correct*, SOSP '15 {{cite:hawblitzel2015ironfleet}} | `10.1145/2815400.2815428` |
| `jung2020stackedborrows` | Jung et al., *Stacked Borrows: An Aliasing Model for Rust*, POPL '20 {{cite:jung2020stackedborrows}} | `10.1145/3371109` |
| `klein2009sel4` | Klein et al., *seL4: Formal Verification of an OS Kernel*, SOSP '09 {{cite:klein2009sel4}} | `10.1145/1629575.1629596` |
| `klein2014sel4tocs` | Klein et al., *Comprehensive Formal Verification of an OS Microkernel*, ACM TOCS '14 {{cite:klein2014sel4tocs}} | `10.1145/2560537` |
| `kroening2014cbmc` | Kroening & Tautschnig, *CBMC — C Bounded Model Checker*, TACAS '14 {{cite:kroening2014cbmc}} | `10.1007/978-3-642-54862-8_26` |
| `lattuada2023verus` | Lattuada et al., *Verus: Verifying Rust Programs using Linear Ghost Types*, OOPSLA '23 {{cite:lattuada2023verus}} | `10.1145/3586037` |
| `leijen2019mimalloc` | Leijen, Zorn & de Moura, *Mimalloc: Free List Sharding in Action*, APLAS '19 {{cite:leijen2019mimalloc}} | `10.1007/978-3-030-34175-6_13` |
| `levy2017tock` | Levy et al., *Multiprogramming a 64 kB Computer Safely and Efficiently*, SOSP '17 {{cite:levy2017tock}} | `10.1145/3132747.3132786` |
| `levy2025tock` | Levy et al., *Tock: From Research To Securing 10 Million Computers*, SOSP '25 {{cite:levy2025tock}} | `10.1145/3731569.3764828` |
| `necula1997pcc` | Necula, *Proof-Carrying Code*, POPL '97 {{cite:necula1997pcc}} | `10.1145/263699.263712` |
| `nist2024fips203` | NIST, *Module-Lattice-Based Key-Encapsulation Mechanism Standard (FIPS 203)*, 2024 {{cite:nist2024fips203}} | `10.6028/NIST.FIPS.203` |
| `nist2024fips204` | NIST, *Module-Lattice-Based Digital Signature Standard (FIPS 204)*, 2024 {{cite:nist2024fips204}} | `10.6028/NIST.FIPS.204` |
| `villani2025treeborrows` | Villani et al., *Tree Borrows*, PLDI '25 {{cite:villani2025treeborrows}} | `10.1145/3735592` |

## Pre-DOI Classics, Textbooks & Narrative References (Explicit Waivers)

| Key | Reference | Waiver Basis |
| --- | --- | --- |
| `bonwick2003zfs` | Bonwick et al., *The Zettabyte File System*, USENIX FAST '03 {{cite:bonwick2003zfs}} | Pre-DOI open-access USENIX proceedings |
| `hi3_elysian_realm` | HoYoverse, *Honkai Impact 3rd — Elysian Realm and Elysia*, 2022 {{cite:hi3_elysian_realm}} | Interactive game narrative / wiki reference |
| `hsr_amphoreus` | HoYoverse, *Honkai: Star Rail — Amphoreus, Scepter δ-me13, and the Eternal Recurrence*, 2025 {{cite:hsr_amphoreus}} | Interactive game narrative / wiki reference |
| `hsr_as_ive_written` | HoYoverse, *Honkai: Star Rail — As I've Written*, 2025 {{cite:hsr_as_ive_written}} | Interactive game narrative / wiki reference |
| `khronos2022vulkan13` | Khronos Group, *Vulkan 1.3 Specification*, 2022 {{cite:khronos2022vulkan13}} | Khronos Registry specification (no DOI) |
| `khronos2024spirv15` | Khronos Group, *SPIR-V Unified Specification* (incl. 1.5), 2024 {{cite:khronos2024spirv15}} | Khronos Registry specification (no DOI) |
| `linux2024bpf_token` | Linux Kernel, *`BPF_TOKEN` Documentation*, 2024 {{cite:linux2024bpf_token}} | Linux kernel in-tree documentation (no DOI) |
| `linux2024sched_ext` | Linux Kernel, *`sched_ext` Documentation*, 2024 {{cite:linux2024sched_ext}} | Linux kernel in-tree documentation (no DOI) |
| `mckusick2014freebsd` | McKusick, Neville-Neil & Watson, *The Design and Implementation of the FreeBSD Operating System* (2nd ed.), 2014 {{cite:mckusick2014freebsd}} | Commercial textbook (ISBN `978-0321968975`, structural reference only) |
| `watson2010capsicum` | Watson et al., *Capsicum: Practical Capabilities for UNIX*, USENIX Security '10 {{cite:watson2010capsicum}} | Pre-DOI open-access USENIX proceedings |
| `zhang2010zfs` | Zhang et al., *End-to-End Data Integrity for File Systems: A ZFS Case Study*, USENIX FAST '10 {{cite:zhang2010zfs}} | Pre-DOI open-access USENIX proceedings |

Total registered entries: **27** (**16** verified DOIs, **11** explicit waivers).
Validate consistency with `python3 -W error -B scripts/sync-citations.py`.
