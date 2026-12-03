# Polaris fork maintenance and scope

The source-owned production plan pins upstream `v1.15.0-alpha.16` / `21ce047e1941eddc15f3bb99e77f99f3163a1f05`. The pinned upstream release is the production baseline. Self-check fetches it into `refs/polaris/upstream-baseline` and compares the exact peeled commit.

## Core release versions

Publish integration candidates from the work branch. Keep the Polaris product tag and append a dot and an iteration number to the upstream version suffix. For example, candidates for an upstream `v1.15.0-alpha.17` would use `v1.15.0-polaris-alpha.17.1`, `v1.15.0-polaris-alpha.17.2`, and so on.

After the candidate passes all acceptance for that release, merge the accepted revision into `polaris-main`. Publish the formal Core release from that revision on `polaris-main` with the upstream version suffix, `v1.15.0-polaris-alpha.17` in this example. Keep existing tags and their artifacts at their original revisions.

The existing `v1.15.0-polaris-alpha.16` tag identifies an earlier revision. For this release only, keep the actual Polaris patch number in the formal tag. The series has already used `.16.1` through `.16.4`, so reserve `v1.15.0-polaris-alpha.16.5` for the accepted release.

Reuse each verified platform archive for the frozen release, including archives from separate workflow runs or attempts. A failed sibling job leaves a successful platform's archive eligible. Record the original build and native test for each platform and verify that the test covered the exact archive being published. Build only missing or invalid archives and repeat only the checks whose evidence is missing or no longer applies.

## Original functionality and later additions

The original capabilities are API listener close ownership, Naive inbound HTTP/3 keep-alive, clash-mode synchronization/default mode, Windows system DNS refresh, local search domains, sticky box close result, construction-scope cleanup, Tailscale state-store retirement, transient command server, Android interface binding, per-instance default-interface monitor, mobile DNS cancellation/sealing, strict command server and structured config validation. Dial-side DNS rules are opt-in, retaining bootstrap/IPv6/cancellation/cache and existing default behavior. Deployment of a server using the keep-alive patch is owned by the separate server project.

The CLI presets and Android/Apple build helper retain `with_gvisor` and preserve the default stack. `DEFAULT_BUILD_TAGS_OTHERS` is the source preset for non-Naive builds. The [published asset matrix](POLARIS_ASSETS.md#published-cli-matrix) describes the five desktop archives used by the current publisher. The historical publisher also defined four OpenWrt packages with static musl Cronet. The 12.42 OpenWrt fw4 acceptance used a separate same-source static build without Naive. Android JNI and Apple framework helpers link matching prebuilt libraries. The App's mobile production, carrier, and on-device receipts cover their own acceptance stages.

Source inventory plus per-file upstream differences supports the periodic semantic review; it cannot decide that upstream replaced a patch. The reviewer compares actual normal/error/cancellation/default/platform behavior and the patch's regression assertions at the selected released commit. Record retained/adjusted/retired decisions with exact source, upstream evidence and rationale. Do this at startup and once before candidate freeze; after freeze do not switch input beneath in-flight gates. Additional scheduled monitoring or an automatic force-sync bot is not implied by this maintenance contract.

Use the last released Polaris Core as the behavior baseline when updating upstream. Preserve protocol registration, options, dialing and cleanup, and hot reload including rejection, rollback, repeated reloads and TUN ownership. When upstream removes an implementation, check its replacement against the existing consumers and regressions. Retire the fork delta once the replacement covers its behavior or the capability has explicitly been retired. Keep unresolved changes on the integration branch and record the upstream commit, remaining gap and affected platforms.

### Moving raw configurations from alpha.12 to alpha.16

Polaris already generates direct routing rules with `action: "route"` and a named direct outbound. For hand-written sing-box JSON, replace the removed [`action: "direct"`](https://github.com/SagerNet/sing-box/commit/b6fc3a486355f4298dabd9b99083848c00db081b) with that form and put any required dial options on the direct outbound. Upstream also [removed `auto_redirect_tproxy_mark`](https://github.com/SagerNet/sing-box/commit/ad81bb3776bc8686110343508d905d2564c3a8a2). Review any external firewall rules that depended on the old mark before removing the field. The current TUN implementation chooses the mark internally.

## Go source and test ownership

Preserve upstream source paths, including `box.go`. Keep newly added diagnostics with the component that reports them, and test-only helpers with the tests they support. Keep Box assembly, lifecycle, and runtime coordinator tests in `internal/boxruntime`. Put reusable graph algorithms and their tests in `internal/runtimegraph`, and keep platform or protocol behavior with its existing owner. The separate `test` module covers end-to-end scenarios through the public API and runs through its own test entry point.

Extend an existing test or fixture when it covers the same contract. Add a file or case when it covers a distinct behavior or requires a different build constraint. Use Go for fork-owned checks and keep CI tooling and its tests in `cmd/internal/ci`. Preserve upstream and vendored fixture ownership. Verify the affected packages and their regular CI entry points when moving code or tests.

At sing-tun `f1dd9d4d8bb9`, the Linux `TestGoKernelSACKReneging` fixture withholds partial SACKs until the receiver acknowledges the full out-of-order block. This lets all eight segments reach the wire before fast recovery. The test then shrinks the receive buffer and verifies reneging, data integrity and EOF. The opted-in Linux CI runs the six `TestGoKernelSequenceWrap` transfers serially to give each transfer the original 60-second deadline on the shared runner.

Reserve root Go files for the public module entry and upstream-owned paths. Keep fork-owned implementation, regressions, and fixtures with their existing package owners, and keep acceptance scripts with the existing tooling. Update CI package selections, acceptance commands, and their artifact receipts when moving a test owner.

## Authorized baseline migration

1. Record current released baseline, actual upstream tag object/peeled commit/tree, live testing heads, active consumer tags/releases and fixed source receipt identities. Check the complete source/module/preset/CLI/API/tests/documentation impact; neither a mutable testing tip nor a GitHub compare merge-base summary is sufficient.
2. Preserve the original main/branch/worktree and necessary source/log/ELF recovery. Use the existing isolated task branch and fixed workspace. Replay/merge only the user-agreed runtime and producer scope, retaining common-before-mobile ordering. Record actual per-path conflicts, resolutions and any upstream replacement decisions; refresh the catalog after collective review, without dropping unexplained features.
3. Update the source-owned baseline/version/tag and self-check defaults together. Keep Go/gomobile/NDK/SDK pins explicit; do not upgrade global tools. Historical manual self-check inputs must supply the matching full `base_commit` and `base_ref`.
4. Complete the entire implementation and related revisions before unified independent review and accurate-source remote gates. Compiler/interface errors join the aggregate repair; no per-item CI exception. Record the actual conflict count (zero only after an actual conflict-free migration), observed newer releases and security-adoption timing from real events, never invent an SLA or infer security acceptance from the count.
5. Reacquire every invalidated receipt listed in the catalog: source/module/replacement, native byte/signature, guest lifecycle/runtime, corresponding source/license, immutable publication and actual consumer identities. Old greens or old byte hashes remain historical. App/mobile owners reacquire their own carrier/ABI/load/network evidence; producer receipts do not replace it.
6. Follow the branch and tag sequence in [Core release versions](#core-release-versions) under the existing release authorization. Preserve immutable active tags/assets until actual consumers migrate; deletion/ref replacement requires the precise authorized cleanup plan. The read-only audit does not grant remote writes, deployment or device-network actions.

## Pending boundaries

Apple local DNS queries use mDNSResponder and keep its per-interface and split DNS behavior. On macOS, `dns_server_address` and `dns_search_domain` can report the effective default values that public SystemConfiguration records corroborate for one active physical service. Conflicting services, supplemental-only data, and unverified fields remain unknown. During a managed tunnel, these rules require DNS fields supplied explicitly for the selected physical interface because the App can install its own DNS on the physical service. On iOS the rules use only those host fields. The current Polaris Packet Tunnel reports the physical interface identity without DNS addresses or search domains.

Live `testing` synchronization is a separately controlled ref operation when histories diverge; no sync is performed by this code. New tag/index/release/asset IDs and public pins must come from final original bytes. Actual App downloads, safe extraction, library loading, gvisor/mixed behavior and final carriers are App-owned. Android four ABI/Apple device plus simulator slices/final native links, real physical TUN/VpnService/Network Extension, distribution trust and unsupported legacy-OS runtime remain explicit validation boundaries. Refer to `POLARIS_ASSETS.md` for the platform contract.
