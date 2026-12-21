# Chapter 13. Capabilities, Landlock & Exploit Mitigations

Security in Elysia follows least privilege and defense in depth across
syscalls, namespaces, and memory protections.

## Containment Layers

- **Object Capabilities:** Descriptor-scoped rights inspired by Capsicum
  {{cite:watson2010capsicum}} remove ambient filesystem and network authority
  from sandboxed tasks.
- **Landlock & LSM:** Stackable rulesets mediate path access, `REFER`
  renames/links, namespace creation, and capability grants with fail-closed
  checks across ancestor chains.
- **Memory & Kernel Lockdown:** `mseal(2)`, PKU `XOM`, CET shadow stacks,
  ARM `PAC`/`BTI`, strict module signing, and `lockdown=integrity` policies
  close common post-exploitation primitives.
