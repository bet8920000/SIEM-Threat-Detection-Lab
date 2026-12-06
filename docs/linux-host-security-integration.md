# Linux Host Security Integration Roadmap

## Current capability boundary

The lab currently has a bounded cgroup v2 resource-test harness for a controlled worker. It requires an already delegated cgroup subtree. It does not install host policy, attach eBPF programs, configure seccomp or LSM rules, change nftables, or deploy an endpoint agent. A successful synthetic resource test is evidence only for that test configuration, not proof of host-wide protection.

The stages below adapt useful Linux-native ideas from the project brief. They are proposed integration work unless a component is explicitly listed as current. Never substitute a simulation when a required kernel or runtime capability is unavailable; record `not_run` and the missing prerequisite.

## Staged architecture

### 1. Host event collection

Begin with existing authorized operating-system and Wazuh telemetry, such as journald and audit records. Normalize a minimal event contract containing UTC time, host identity, source, event type, process/workload identity where available, policy version, result, and evidence reference. Avoid copying command-line arguments, environment variables, file contents, credentials, or unrelated personal data by default.

A later isolated-lab study may evaluate read-only eBPF tracing for selected, documented tracepoints or security-relevant events. Pin the kernel version, BTF/CO-RE assumptions, object hash, attachment points, required capabilities, and event-loss counters. eBPF must observe or enforce only the declared scope; it must not modify kernel memory or bypass existing operating-system protections. A missing kernel feature must fail closed as unsupported, not silently fall back to an unverified sensor.

### 2. Workload isolation and resource bounds

Use cgroups v2 for declared CPU, memory, and process-count limits, with namespaces for workload separation and seccomp for a reviewed syscall allowlist where practical. Consider an LSM policy only after the target distribution, LSM stack, policy owner, and recovery path are known. Test each layer independently and in combination inside a disposable VM or equivalent isolated lab.

Test a below-limit control and a bounded over-limit case. Verify that the intended workload is constrained, an unrelated sentinel is unaffected, the decision is audited, and cleanup or rollback succeeds. Unsupported features and failed measurements are not passes. The existing [resource guardrail harness](../scripts/resource_guardrails.py) covers selected cgroup v2 limits only.

### 3. Network visibility and policy

For authorized lab networks, evaluate Zeek or Suricata metadata and correlate it with host events and the existing temporal capability graph. Keep observation separate from authorization: a connection in telemetry is not an approved capability. If nftables policy is later added, begin with reviewed rules, dry-run or canary validation where supported, exact change approval, out-of-band recovery, and independent verification of the resulting rule set and traffic behavior. Do not auto-isolate a production segment from an anomaly score alone.

### 4. Integrity and trusted state

Evaluate signed package and configuration verification first. Consider Secure Boot, TPM-backed attestation, and Linux IMA/EVM only on platforms that support and correctly configure them. Record the measured policy, platform/kernel version, trust root, verification result, and recovery procedure. These mechanisms provide evidence about specific measured components; they do not establish that the whole host is uncompromised.

### 5. Offline operation

A future offline node may retain a signed, versioned local policy snapshot, local event queue, and bounded synchronization backlog. Define key rotation, policy expiry, replay protection, conflict handling, tamper evidence, and safe behavior when policy is stale. After reconnection, synchronize idempotently and preserve provenance. Radio or other emergency links remain out of scope without a separate lawful use case and security review.

## Common validation gate

Before calling any host control effective, retain the supported-feature report, exact kernel/runtime and policy versions, declared scope, positive and negative test fixture, raw or bounded measurement evidence, independent enforcement observation, audit record, non-interference check, and rollback/recovery result. Separate `observed`, `configured`, `enforced`, and `verified` statuses. An AI component may recommend a response, but it receives no unrestricted root privilege and cannot modify its own capabilities.

The project roadmap treats these controls as staged work. No eBPF, LSM, seccomp, nftables, IMA/EVM, Secure Boot, TPM, or offline-agent deployment is claimed by this document.
