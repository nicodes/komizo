<!-- Generated from private documentation source. Do not edit directly. Source SHA256: 56820ab5ccd61a80e13745e2d7ae7476723ec7b7d4c1fb44d13e3f80cb6d8df2 -->

# komizo

Komizo installs immutable application releases on an Alpine Linux host using rootful Podman, OpenRC and cgroup v2. Applications declare services, one-shot jobs, static assets, private networks, retained volumes, routes and readiness. Protected host policy grants artifact, resource, hostname and secret authority.

A host Caddy service serves installed static files and routes to private application addresses. Static applications require no application containers. Container services publish no host ports. Workload processes use the numeric identities and capabilities declared by their application.

## Install the owner client

Linux and macOS, x86_64 and arm64:

```sh
curl -fsSL https://komizo.dev/install | sh
```

The installer requires an authenticated GitHub CLI session for release attestation verification. It verifies the selected archive checksum and signing workflow, then atomically installs `komizo` to `~/.local/bin`. It starts no services.

The four owner archives contain the workstation-native client and its embedded local Rust API/UI. Linux host executors and audited Caddy executables with build receipts are separate release assets. Host installation uses verified executable artifacts; it requires no source compiler on the server.

## Operate a host

Pin the host's SSH key in the owner's known-hosts file before connecting. The client uses the owner's root SSH identity with strict host-key verification. `--identity` selects an optional absolute private-key path.

```sh
komizo capabilities
komizo status --host server.example
komizo inspect --host server.example --application mailroom
komizo stop --host server.example --application mailroom
komizo start --host server.example --application mailroom
komizo restart --host server.example --application mailroom
komizo backup --host server.example --application mailroom
komizo logs --host server.example --application mailroom --service migrate
komizo ui --host server.example
```

`--instance` selects `production` or an admitted `pr-N` preview. Logical Backup is available for production instances. The UI listens on an OS-assigned loopback port and supervises its local API. Open the printed private `file://` launcher for each launch; it passes a fresh owner capability to the browser without exposing it in process arguments or a public page. All API observations and actions require that capability. It displays observed source, resources, operation history and bounded service or job logs. Actions bind the displayed release and a proposed operation identity. A failed or lost acknowledgment requires inspection before retrying.

Commands return typed JSON. Failed mutation receipts remain on stdout with a nonzero exit status; diagnostics use stderr. `inspect` accepts `--operation` with an exact operation ID and `--release` with its release digest. The owner client exposes a finite command set and a typed request-file transport:

```sh
komizo request --host server.example --file request.json
```

Request files can contain credentials. Keep them private. Requests travel over SSH stdin; secrets and bearer proofs are never command arguments.

## Prepare the host

The supported host baseline is Alpine Linux 3.24, Podman 5.8.10, OpenRC, a unified cgroup v2 hierarchy and enabled AppArmor. Komizo uses Podman's cgroupfs manager and crun, and installs its reviewed enforcing profiles. The executor requires enforced memory, CPU and PID controllers. Capacity policy accounts for measured RAM, CPU, storage, operating-system reserve, application pools, shared helpers and ingress.

Install the verified `komizo-box` and native Caddy artifacts at their protected paths, including the matching Caddy build receipt. Prepare root-owned capacity, proxy and application policies under `/etc/komizo`. Then the owner installs the restricted submission boundary:

```sh
komizo-box install --authorized-keys /absolute/path/submission-public-keys
```

Bootstrap verifies the Caddy executable and provenance receipt, manages fixed OpenRC infrastructure services and creates the restricted `komizo-submit` account and independent unprivileged `komizo-proxy` account. Individual applications do not receive host SSH accounts. GitHub application/action authorization is checked independently inside the protected controller; possession of a submission key grants no application authority.

To enable SSH host key discovery for CI, add `"ssh_host_keys": {"hostname": "server.example", "port": 22}` to `/etc/komizo/proxy.json`. Assign that hostname to the host's public ingress and reserve it for the platform. Caddy manages TLS and serves the public key document at `https://server.example/.well-known/komizo-ssh-host-keys`. Bootstrap publishes the document from the system `sshd` configuration. When enabling discovery on an installed host or after reloading `sshd` with rotated keys, run `komizo-box publish-ssh-host-keys` as root and verify a fresh HTTPS fetch and strict SSH connection before relying on discovery.

Policy types and finite constraints are defined in [the deployment model](src/deployment/model.rs) and [validation](src/deployment/validation.rs). Protected policy, state and secret files remain private. Installed public assets use a separate readable, immutable serving cache.

## Author and deliver an application

`deploy/application.toml` contains the versioned `komizo.application` definition and its complete workload. Services and jobs reference immutable image artifacts. Static assets reference bounded immutable archives. Dependencies explicitly select started, healthy or completed conditions. Environment files and mounted secrets select named operator grants; application source contains no secret values or host paths.

A canonical `komizo.release` descriptor binds the source repository and revision, immutable artifact inventory, workload and optional stateful compatibility contract. Its SHA256 is the release identity. Source revision, release digest, application instance and operation ID are separate facts.

```sh
komizo-box application validate deploy/application.toml
komizo-box release validate release.json
komizo-box policy validate policy.json release.json --instance production
```

Policy validation reads only the explicitly supplied local documents. It checks the workload against host grants and limits without reading secret files or changing the host.

Applications build and test with their own tools. [Akros](https://github.com/nicodes/akros) verifies contributor workflows and builds immutable release packets. [komizo-actions](https://github.com/nicodes/komizo-actions) submits bounded requests and fresh audience-bound GitHub proofs. The host independently checks the approved repository, workflow, source, action and artifact family before accepting effects. Owner-authorized applications use the separately authenticated local owner authority.

The release packet contains its exact descriptor and inventory, explicitly inventoried metadata, image archives where required and static archives where required. There is no configuration image. Podman imports the accepted image configuration IDs without retagging unrelated images or pulling a mutable execution target.

## State, secrets and recovery

The controller manages Podman services directly from protected canonical configurations and journals effects before executing them. It survives submitter disconnects. One-shot job receipts bind code, secrets, retained objects, native lifetime and exit evidence. Execution reserves native startup and independent watchdog time inside the remaining admitted deadline; a short or exhausted budget refuses Start. Failed or uncertain migrations never replay automatically. Native boot uses only installed artifacts and retains deliberate stop intent.

Release retention keeps a host from filling with superseded releases. Per installed instance the host keeps the current release, the previous successfully deployed release, a prepared release, the newest failed deploy, and any release named by an unresolved operation. It collects everything else a superseded release left behind: extracted asset trees, exited one-shot job containers, and images that no kept release names and no container uses. Images are removed by exact ID and nothing is pruned. Volumes, release records and job receipts are never touched. Collection runs automatically after a deploy becomes ready, and once during staging when the disk reserve would otherwise refuse the deploy; the disk is then measured again. A collection failure is journalled and never changes the deploy's outcome. A collected older release can still be deployed again; staging fetches it from the registry.

The owner can also run collection on the host, as root:

```sh
komizo-box gc [--dry-run]
```

It prints a `komizo.retention` JSON report with the keep set and its reasons, and the trees, containers and images removed (or, with `--dry-run`, that would be removed), with bytes and per-item errors. It refuses while a deploy is staging or any operation is live, and exits nonzero if any item could not be removed.

Deploying to a stopped instance stages an accepted prepared release without starting databases, jobs or public routes. Start selects that exact prepared release. Restart, Stop and ordinary Backup select the installed release.

Volume-bearing production applications require explicit owner enrollment. Owner-only `data-prepare` creates stopped owned data resources from the reviewed descriptor. Owner-only `data-accept` binds their actual volume fingerprints to explicit empty initialization or an exact hashed transfer-verification report. Empty initialization refuses existing data. Transfer acceptance records database, authorization and file verification evidence. Data preparation alone cannot activate application source; the admitted delivery must stage that source first.

To retire production, stop the instance and inspect its installed release and volume fingerprints. Submit an owner `remove` request for that release with `remove_volumes` set to the complete map of logical volume names to their native fingerprints. An empty map confirms a volume-free instance. The request authorizes permanent deletion of the selected volumes. Export any backup you want to keep before stopping. Removal preserves encrypted backups and operation history. A later deployment under the same name must enroll its own volumes.

Protected backup bundles capture the actual installed descriptor and data, encrypt snapshots to the owner's public recovery certificate and export exact ciphertext/receipt pairs. The private recovery key stays with the owner. Retained data can be captured when an API never started. Migration or credential recovery requires independently verified owner evidence.

Secret values live in private immutable versions. Owner `secret-set` requests contain a finite `secret_updates` batch with expected generations. Komizo validates the complete batch and changes policy references in one atomic commit. Installed secret snapshots remain immutable until a later activation.

Owner `recover` requests select an exact uncertain operation. Recovery verifies protected creation/removal intents, actual native IDs, complete retained mount bindings, unit hashes and task quiescence. It repairs only proven metadata and finishes only accepted cleanup; it never starts an application or replays a migration. Capture helper cleanup uses the exact original protected bundle and removes only its recorded helper containers and owned plaintext staging.

Previews use the same full workload graph, private database, volumes, resource admission and lifecycle as production. They receive isolated secret grants and a bounded lifetime. Expiry or explicit removal deletes only their owned resources, including retained one-shot job containers. The removal receipt preserves job outcomes and uncertainty. Start cannot restore a removed preview; a newly admitted deployment creates a fresh graph. Deliberately stopped instances retain their data and remain stopped when a release is staged. The initial preview policy supports disposable data; a host may refuse a complete preview allocation when capacity is insufficient. Public preview routes also require a root-owned `/etc/komizo/preview-tls.json` allocation for their registered domain. Its `komizo.preview-tls` version-1 document contains `domains` entries with `registered_domain` and `max_new_names_per_seven_days` (1–40). All applications share this host allowance. Actual route names are reserved before preparation; failed attempts remain charged and expiry does not refund them. This bounds hostname growth and preserves distinct browser origins. The owner must allocate this host share from global issuer headroom, including other hosts and production; admission does not guarantee certificate issuance. Preserve Caddy certificate storage across upgrades and recovery.

## Contributor verification

Contributor tools are pinned in `mise.toml`. The repository owns the native build, acceptance tests, and release workflows. Akros checks the repository contract and verifies release inputs.

```sh
mise run help
mise run setup
mise run build
mise run test
```

Setup prepares declared SDKs and fixtures. Build produces the UI, local API, owner clients, separate host executors and audited Caddy companions. Test verifies current-source outputs; it does not install tools or build missing shipping artifacts. Verification evidence stays in `.artifacts/verification`.

The matrix covers Linux and macOS owner clients on both architectures. Disposable Alpine hosts verify actual boot, Podman lifecycle, data capture/restore, deliberately stopped state, network isolation and kernel limits. Release acceptance separately measures the reviewed one-CPU/one-GiB host profile and cold owner operations. Source, package, installed and application acceptance remain separate evidence.
