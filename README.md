<!-- Generated from private documentation source. Do not edit directly. Source SHA256: 95cca7d26477e7baeaa170113636eb1da4d7b7b8639a57336d3e0a99a9c47ebd -->

# komizo

Komizo installs immutable application releases on an Alpine Linux host using rootful Podman, OpenRC and cgroup v2. Applications declare services, one-shot jobs, static assets, private networks, retained volumes, routes and readiness. Protected host policy grants artifact, resource, hostname and secret authority.

A host Caddy service serves installed static files and routes to private application addresses. A route change of one application reloads this shared proxy; open WebSocket and other upgraded connections of every application stay open through the reload for up to ten minutes, unless their own upstream stops first. Then they are closed, WebSocket peers with a close frame, so clients reconnect to the current routes. Static applications require no application containers. Container services publish no host ports, except one [public UDP port](#public-udp-ports) that an application declares and host policy grants. Workload processes use the numeric identities and capabilities declared by their application.

## Install the owner client

Linux and macOS, x86_64 and arm64:

```sh
curl -fsSL https://komizo.dev/install | sh
```

The installer requires an authenticated GitHub CLI session for release attestation verification. It verifies the selected archive checksum and signing workflow, then atomically installs `komizo` to `~/.local/bin`. It starts no services.

The four owner archives contain the workstation-native client. Linux host executors and audited Caddy executables with build receipts are separate release assets. Host installation uses verified executable artifacts; it requires no source compiler on the server.

## Get CLI help

Run `komizo --help` to list the commands. Put `--help` or `-h` after a command or subcommand to see its arguments. You can also run `komizo help COMMAND [SUBCOMMAND]`.

```sh
komizo packet plan --help
komizo help operation show
komizo release validate -h
komizo recover --help
komizo --version
```

Help does not read input files, write files, or connect to a host. `komizo version`, `komizo --version` and `komizo -V` print the same version.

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
komizo operations --host server.example --application mailroom --failed
komizo operation show OPERATION_ID --host server.example
komizo recover --host server.example --application mailroom --operation OPERATION_ID
```

`--instance` selects `production` or an admitted `pr-N` preview. Logical Backup is available for production instances. If an action fails or its reply is lost, inspect the application before you try again.

Commands return typed JSON. Failed mutation receipts remain on stdout with a nonzero exit status; diagnostics use stderr. `inspect` accepts `--operation` with an exact operation ID and `--release` with its release digest. The owner client exposes a finite command set and a typed request-file transport:

```sh
komizo request --host server.example --file request.json
```

Request files can contain credentials. Keep them private. Requests travel over SSH stdin; secrets and bearer proofs are never command arguments.

`operations` lists the host's operations as a `komizo.operations` document, newest admission first and at most 200, including failed first deploys and previews that `status` does not show. `--unresolved` selects operations that are still running or await owner reconciliation; `--failed` selects operations that ended without success. `operation show` prints one operation's record, admission, failure, protected task evidence, retention records, jobs and reconciliation as a `komizo.operation-evidence` document. If the operation needs its owner, `operation show` also prints on stderr why, and the exact commands that work now. Both are read-only and take no locks. A journal file that cannot be read is reported in `errors` as `unsafe`, `oversized`, `invalid` or `unreadable`; the rest of the answer is still returned. As root on the host, `komizo-box operations` and `komizo-box operation show OPERATION_ID` print the same documents.

When a protected task such as a backup program or preview preparation exits unsuccessfully, the host keeps its exit status and the last 16 KiB of its standard error in a root-only journal file, `<task>-diagnostic.json`. The runner waits at most 250 ms for the end of the stream, hands the tail to the controller, and then the task's processes are killed; redaction and the file write happen afterwards. The controller redacts the text against every secret value Komizo knows to be relevant to the task: every installed secret of the application, in any instance, and for preview preparation the preview secret grants it was given. It also redacts any part of a secret of 4 bytes or more that was cut off at either end of the capture. The record says `redacted` only if every one of those secret files was read completely, verified and turned into values. Otherwise it says `unavailable`, the text is not stored, and `unavailable_reason` gives one code: `secret_source_missing`, `secret_source_unsafe` (a link, not a regular file, not owned by root, writable by group or others, or with extra hard links), `secret_source_oversized` (over 128 KiB), `secret_source_unreadable`, `secret_source_changed` (an installed secret no longer matches its recorded digest), `secret_source_not_text`, `grant_inventory_invalid`, `instance_record_unreadable`, `release_record_unreadable` or `too_many_values`. One redaction applies at most 1,024 distinct secret values whose escaped pattern is at most 128 KiB; past either limit the text is `too_many_values`. Only the task's own application counts: its instance records are found by their file name, `<application>--<instance>.json`. Another application's records are never read, and a file whose name attributes it to no application is ignored. A record named for the application that cannot be read or validated makes the text `unavailable`, since it may hold the application's secrets. Redaction is best effort and has known limits. It cannot catch a value that is encoded, transformed or derived from a secret, or a secret the program itself generated or fetched, which Komizo never sees. A grant file the program had only partly written when it failed is redacted only up to what was on disk. Up to 3 trailing bytes of a secret cut off at the end of the capture can remain.

By default `operation show` returns only the diagnostic's metadata: exit code, signal, byte counts, whether the capture was truncated or ended, the redaction state and any `unavailable_reason`, and the stored text's length and SHA-256. `--stderr` adds the text, and only when it was redacted. No command returns text in any other state, and `operations` never returns text. Root can read the journal file on the host. The operation's failure carries the reason `task_failed` with the task and the same exit code or signal, and the submitter receives it as a diagnostic line on stderr; neither carries the text.

## Prepare the host

The supported host baseline is Alpine Linux 3.24, Podman 5.8.10, OpenRC, a unified cgroup v2 hierarchy and enabled AppArmor. Komizo uses Podman's cgroupfs manager and crun, and installs its reviewed enforcing profiles. The executor requires enforced memory, CPU and PID controllers. Capacity policy accounts for measured RAM, CPU, storage, operating-system reserve, application pools, shared helpers and ingress.

Install the verified `komizo-box` and native Caddy artifacts at their protected paths, including the matching Caddy build receipt. Prepare root-owned capacity, proxy and application policies under `/etc/komizo`. Then the owner installs the restricted submission boundary:

```sh
komizo-box install --authorized-keys /absolute/path/submission-public-keys
```

Bootstrap verifies the Caddy executable and provenance receipt, manages fixed OpenRC infrastructure services and creates the restricted `komizo-submit` account and independent unprivileged `komizo-proxy` account. Individual applications do not receive host SSH accounts. GitHub application/action authorization is checked independently inside the protected controller; possession of a submission key grants no application authority.

Komizo does not edit the host firewall. If an application uses a public UDP port, [allow it in the forward path](#allow-the-traffic-through-the-owners-firewall).

To enable SSH host key discovery for CI, add `"ssh_host_keys": {"hostname": "server.example", "port": 22}` to `/etc/komizo/proxy.json`. Assign that hostname to the host's public ingress and reserve it for the platform. Caddy manages TLS and serves the public key document at `https://server.example/.well-known/komizo-ssh-host-keys`. Bootstrap publishes the document from the system `sshd` configuration. When enabling discovery on an installed host or after reloading `sshd` with rotated keys, run `komizo-box publish-ssh-host-keys` as root and verify a fresh HTTPS fetch and strict SSH connection before relying on discovery.

Policy types and finite constraints are defined in [the deployment model](src/deployment/model.rs) and [validation](src/deployment/validation.rs). Protected policy, state and secret files remain private. Installed public assets use a separate readable, immutable serving cache.

### Replace Core on a running host

Use [`scripts/replace-core.sh`](scripts/replace-core.sh) on the host as root. Keep it in a private directory with the replacement `komizo-box` binary. Verify the binary's release checksum and attestation before you run the script.

- `sh replace-core.sh check FILE` checks the host and the replacement. It records the running containers and the operations that wait for an owner. It saves the installed binary as `komizo-box-before` if that file does not exist.
- `sh replace-core.sh swap FILE` replaces the binary and restarts `komizo-dns`, `komizo-expiry`, and `komizo-controller` in that order. The swap continues if the SSH session ends. Read `swap.log` for the result.
- `sh replace-core.sh after` checks the services, running executables, containers, operations, and health checks after the swap.

To roll back, run `sh replace-core.sh swap ./komizo-box-before` from the script directory, then run `sh replace-core.sh after`.

If you replace the binary manually, use the same restart order. Submit nothing until the services have restarted. While containers run, a newer controller refuses the DNS service of the older version. An older `submit` cannot read the diagnostic line that a newer controller sends before a refused or failed result, so it loses the receipt. A newer `submit` works with an older controller.

## Author and deliver an application

`deploy/application.toml` contains the versioned `komizo.application` definition and its complete workload. Services and jobs reference immutable image artifacts. Static assets reference bounded immutable archives. Dependencies explicitly select started, healthy or completed conditions. Environment files and mounted secrets select named operator grants; application source contains no secret values or host paths.

A canonical `komizo.release` descriptor binds the source repository and revision, immutable artifact inventory, workload and optional stateful compatibility contract. Its SHA256 is the release identity. Source revision, release digest, application instance and operation ID are separate facts.

```sh
komizo application validate deploy/application.toml
komizo release validate release.json
komizo release render release.json --assets-root /var/lib/komizo-assets
komizo-box policy validate policy.json release.json --instance production
```

Rendering prints the native Caddy configuration. Use `--http` for a local HTTP fixture, and `--upstreams FILE` to supply the service upstream map when rendering proxy routes.

Policy validation reads only the explicitly supplied local documents. It checks the workload against host grants and limits without reading secret files or changing the host. `komizo-box policy check POLICY...` checks a host's policy files together; see [public UDP ports](#grant-the-port-on-the-host).

### Plan, build, and verify a packet

Use any build system. Run from a clean GitHub checkout with Git. GitHub Actions supplies the source repository ID. Outside Actions, the GitHub CLI looks it up from the checkout’s `origin`. For a preview, append `--preview-instance pr-123` to the build command.

Set `version = 1` and `application` to the committed native Komizo declaration. Remove the `[renderer]` table from existing manifests when upgrading to integrated release validation. The build takes this committed manifest and a fresh output directory after the application outputs are ready.

In `files`, map `static/<name>.tar.gz` to an exported directory and `images/<name>.oci.tar` to an OCI archive. Map each name to its registry path in `repositories`. Give each static member a `static_limits` entry with `max_bytes`, `max_file_bytes`, and `max_files`. The packet carries the native release descriptor and an inventory covering every payload and the validation receipt.

For stateful delivery, set `stateful_contract_source` to a committed TOML declaration. Each migration includes its repository-relative `source_path` and SHA-256. Komizo checks the declaration and migration bytes against the exact commit and adds that commit to the packet contract. When the packet also names an existing generated `stateful_contract` JSON file, both representations must produce the same contract.

Serving metadata may point to a committed file. If the build emits the serving JSON, Komizo requires a tracked CSP template containing `__APP_SCRIPT_HASHES__`. It expands that placeholder from the packaged HTML and compares the entire generated serving policy with the result.

#### Minimal static application

In a clean checkout of a GitHub repository you own, create `deploy/packet.toml`. Replace `example/fixture` with the lowercase owner and repository from `origin`.

```toml
version = 1
application = "deploy/application.toml"

[files]
"static/web.tar.gz" = "site"

[repositories]
web = "ghcr.io/example/fixture"

[static_limits."static/web.tar.gz"]
max_bytes = 4096
max_file_bytes = 4096
max_files = 4
```

Create `deploy/application.toml` with one static asset and one route. The example hostname can stay as written for local packet verification. Use your own hostname for deployment.

```toml
kind = "komizo.application"
version = 1
application = "fixture"

[workload.assets.web]
artifact = "web"
serving = {}

[[workload.routes]]
host = "fixture.example"
path = "/"
target = { kind = "asset", name = "web" }
```

Commit the declarations, create the site output, and verify the packet against that commit.

```sh
git add deploy/packet.toml deploy/application.toml
git commit -m "Declare static application"
mkdir -p site
printf '<!doctype html><title>Komizo</title><h1>Hello from Komizo</h1>\n' > site/index.html
komizo packet plan deploy/packet.toml .artifacts/delivery
komizo packet build deploy/packet.toml .artifacts/delivery --format json
komizo packet verify .artifacts/delivery "$(git rev-parse HEAD)" --format json
```

The read-only plan emits versioned JSON with the checkout revision, manifest digest, source identity, delivery intent, declared artifacts and destination. It reports `inputs_present` or `missing_inputs`. When the inputs are present, `next_argv` contains the build arguments. Check `prerequisites.repository_id_lookup` before running them. An unresolved ID requires `gh` and access to the GitHub API at build time. A resolved ID yields `null`. The `prerequisites.deferred_validation` array identifies checks left to the build, including payload contents, the release descriptor, submodule worktrees and serving policy when supplied separately. Build and verify accept `--format json` to report the packet directory, source revision, release digest and inventory digest.

The client uses the host release validator to build and verify packets locally. The packet records the Komizo client version and canonical release digest in `metadata/validation.json`. Use the pinned tools from the original build when verifying a retained packet from an earlier format. The deployment workflow verifies the inventory's attestation before publication.

The [delivery workflows and actions](#delivery-workflows-and-actions) in this repository submit bounded requests and fresh audience-bound GitHub proofs. The host independently checks the approved repository, workflow, source, action and artifact family before accepting effects. Owner-authorized applications use the separately authenticated local owner authority.

The release packet contains its exact descriptor and inventory, explicitly inventoried metadata, image archives where required and static archives where required. There is no configuration image. Podman imports the accepted image configuration IDs without retagging unrelated images or pulling a mutable execution target.

## Delivery workflows and actions

This repository publishes the reusable GitHub workflows and composite actions that carry an application's tested release packet to a Komizo host. Reference each one from the application's own workflow with a full commit SHA, and pass the same SHA as `komizo-ref`. The host independently checks the approved repository, protected environment, source and action before accepting effects.

| Reference | Purpose |
| --- | --- |
| `nicodes/komizo/.github/workflows/attest-packet-private.yml@SHA` | Sign a private repository's packet inventory with a GitHub OIDC proof. Public repositories attest with GitHub build provenance instead. |
| `nicodes/komizo/.github/workflows/publish-packet.yml@SHA` | Admit the tested packet and upload its verified OCI payloads. Inputs: the packet artifact ID, `komizo-ref` and the application name. |
| `nicodes/komizo/.github/workflows/deploy-packet.yml@SHA` | Check the current protected source, take an optional encrypted backup, submit the release and check the declared health URLs. Needs the protected environment and the `KOMIZO_DEPLOY_KEY` secret. |
| `nicodes/komizo/.github/workflows/operations-packet.yml@SHA` | Run an authorized backup from the application's `ops.yml`. Optional object storage uses explicitly named credentials. |
| `nicodes/komizo/.github/workflows/accept-packet-preview.yml@SHA` | Accept an owner's `/preview` or `/preview down` comment for a queued caller: set or remove the `preview` label and queue the request as a dispatch. |
| `nicodes/komizo/.github/workflows/dispatch-packet-preview.yml@SHA` | Dispatch a recorded Preview request from its signal to the application's protected `preview.yml`. |
| `nicodes/komizo/.github/workflows/publish-preview-packet.yml@SHA` | Admit and publish a Preview packet for the exact selected pull request source. |
| `nicodes/komizo/.github/workflows/preview-packet-effects.yml@SHA` | Submit the Preview host operation, check its HTTPS routes and report the live URLs. |
| `nicodes/komizo/.github/workflows/notify.yml@SHA` | Send the Discord delivery notification. |
| `nicodes/komizo/actions/connect@SHA` | Prepare a verified SSH connection to the host. |
| `nicodes/komizo/actions/deploy@SHA` | Submit one authorized release and wait for its readiness receipt. |
| `nicodes/komizo/actions/run-task@SHA` | Submit one scoped operation such as start, stop or restart. |
| `nicodes/komizo/actions/health-check@SHA` | Run caller-owned HTTPS health assertions. |
| `nicodes/komizo/actions/notify-discord@SHA` | Send a Discord notification whatever the deployment outcome. |

The packet publication, deployment, backup, preview acceptance, preview dispatch, preview publication and preview effects workflows accept an optional `runner` string. The default is `ubuntu-24.04`. Set the label as a literal in the reviewed caller workflow, under `with`. Choose a runner trusted with the job's credentials, package permissions and protected environment access. The private packet attestation workflow always uses a GitHub-hosted runner.

```yaml
jobs:
  deploy:
    uses: nicodes/komizo/.github/workflows/deploy-packet.yml@0123456789abcdef0123456789abcdef01234567
    with:
      komizo-ref: 0123456789abcdef0123456789abcdef01234567
      environment: Production
      application: mailroom
      publication-artifact-id: ${{ needs.publish.outputs.publication-artifact-id }}
    secrets:
      KOMIZO_DEPLOY_KEY: ${{ secrets.KOMIZO_DEPLOY_KEY }}
```

Clone the repository and run `mise run setup` and `mise run test` to exercise the workflows' scripts and actions under `actions/`. Their unit tests run with the rest of the `test:unit` task.

### Queued pull request previews

An owner, member or collaborator comments `/preview` on a ready pull request from this repository. In a queued caller that comment run builds nothing. It sets the `preview` label and queues an activation of the pull request's head as a manual dispatch of `preview.yml`. Every later push to a labelled pull request is queued the same way by the existing `Preview signal` dispatch. `/preview down` removes the label first and then queues the removal. Closing the pull request queues the removal too.

All building and applying happens in those dispatch runs, and every dispatch of one pull request waits in one concurrency group that never cancels a running run. So runs for one pull request never overlap, they apply in the order they started, and an older packet never replaces a newer preview. A queued run previews the head it pinned when it started. On its first attempt, its later checks accept a newer head as long as that commit is still part of the pull request. A re-run may not rejoin the queue, so it keeps the strict checks and is refused once the head has moved. On a branch that receives commits faster than a build takes, there is one running run and at most one pending run. A newer pending run replaces the older pending one, which shows as cancelled. The preview trails the branch by one or two build times and always shows a commit that is part of the pull request.

A queued run is still refused, and must be requested again, when:

- a commit lands on `main` while it runs, because the controller must still be the current `main`;
- the previewed commit is no longer part of the pull request, after a force-push;
- the pull request becomes a draft or changes its base.

A removal is never refused because the head moved.

When the preview is no longer wanted, because the `preview` label was removed or the pull request was closed, automatic activations change behaviour:

- An automatic activation (a `Preview signal` dispatch) that starts in that state removes the preview instead. This matters because GitHub keeps only one pending run per group: the activation may have replaced the pending removal that `/preview down` or the close queued.
- An automatic activation that was already running when the label went is refused at its next check, and the queued removal follows it.
- If the label comes back before such a run finishes, the run is refused and never activates.
- A person's manual dispatch of `up` does not read the label, so it still activates an open pull request.

The caller's `preview.yml` must open with exactly this concurrency; only comment and blank lines may come before it. The plan step proves it by reading the file at the controller commit, so a caller cannot claim the queue without having it. Every later top-level line must be a simple key whose value is empty, exactly `{}` or `[]`, or plain text starting with a letter or digit.

The check refuses these ordinary top-level forms. Write each one this way instead:

| Refused | Write instead |
|---|---|
| any top-level key before `concurrency` | put the concurrency block first, after only comments and blank lines |
| a quoted value, such as `name: "Preview"` | the plain value, `name: Preview` |
| a flow list or map, such as `on: [workflow_dispatch]` | the block form, with each entry on its own indented line |
| a value that starts with `${{`, such as `run-name: ${{ inputs.pr }}` | text first, such as `run-name: Preview ${{ inputs.pr }}` |
| a `#` inside a value, such as `name: Preview#2` | a value without `#`; a comment after a space is fine |
| a tag, anchor, alias or block scalar (`!`, `&`, `*`, `\|`, `>`) | a plain value, or the nested block form |

The file must be valid UTF-8 without a byte-order mark, carriage returns, tabs, or any other control character or line separator. Ordinary non-ASCII letters and symbols are fine. Each refusal names the line, and the character as `U+XXXX` where one is at fault, and says what to write instead.

```yaml
concurrency:
  group: ${{ github.event_name == 'workflow_dispatch' && format('komizo-preview-pr-{0}', inputs.pr) || format('komizo-preview-run-{0}', github.run_id) }}
  cancel-in-progress: false
```

The caller adds an `accept` job and runs its `plan` job only for manual dispatches, with `--queued`. The build, attest, publish and apply jobs are unchanged.

```yaml
concurrency:
  group: ${{ github.event_name == 'workflow_dispatch' && format('komizo-preview-pr-{0}', inputs.pr) || format('komizo-preview-run-{0}', github.run_id) }}
  cancel-in-progress: false

name: Preview
'on':
  issue_comment:
    types: [created]
  workflow_run:
    workflows: [Preview signal]
    types: [completed]
  workflow_dispatch:
    inputs:
      action:
        type: choice
        options: [up, down]
        default: up
      pr:
        type: string
        default: ''
      expected-head:
        type: string
        default: ''

permissions: {}

jobs:
  accept:
    if: github.event_name == 'issue_comment' && github.event.issue.pull_request && startsWith(github.event.comment.body, '/preview')
    permissions:
      actions: write
      contents: read
      issues: write
      pull-requests: read
    uses: nicodes/komizo/.github/workflows/accept-packet-preview.yml@0123456789abcdef0123456789abcdef01234567
    with:
      komizo-ref: 0123456789abcdef0123456789abcdef01234567
      application: mailroom

  dispatch:
    if: github.event_name == 'workflow_run' && github.event.workflow_run.conclusion == 'success'
    permissions:
      actions: write
      contents: read
      pull-requests: read
    uses: nicodes/komizo/.github/workflows/dispatch-packet-preview.yml@0123456789abcdef0123456789abcdef01234567
    with:
      komizo-ref: 0123456789abcdef0123456789abcdef01234567

  plan:
    if: github.ref == 'refs/heads/main' && github.event_name == 'workflow_dispatch' && inputs.pr != ''
    runs-on: ubuntu-24.04
    permissions:
      actions: read
      contents: read
      pull-requests: read
    outputs:
      action: ${{ steps.select.outputs.action }}
      enabled: ${{ steps.select.outputs.enabled }}
      head: ${{ steps.select.outputs.head }}
      plan: ${{ steps.select.outputs.plan }}
      pr: ${{ steps.select.outputs.pr }}
    steps:
      - uses: actions/checkout@v7
        with:
          repository: nicodes/komizo
          ref: 0123456789abcdef0123456789abcdef01234567
          persist-credentials: false
          path: _packet_actions
      - id: select
        env:
          GH_TOKEN: ${{ github.token }}
        run: python3 -I -B _packet_actions/actions/scripts/packet_preview.py mailroom --queued

  # The build, attest, publish and apply jobs follow unchanged.
```

The comment must begin with `/preview`, with nothing before it, not even a space. The `startsWith` condition means an ordinary comment from any signed-in user starts no runner. The accept script still requires the exact text and a trusted author. The comment body appears only in that expression, never in a shell. The accept job's token can dispatch this workflow and edit issue labels. A label change made with a run's own token starts no workflow, so setting the label does not also start a `Preview signal` run for the same head; only the dispatch starts a run. It runs only Komizo's pinned script, after the comment is admitted.

The queue has limits. Concurrency group names are shared by the whole repository, so any workflow that can run in the repository can join a pull request's group. It can replace a pending run or hold the queue while it runs. The conversion above recovers a lost removal only when a later automatic activation of the same pull request starts. If a removal is replaced by another workflow's run or by a person's manual `up`, nothing removes the preview until its own expiry, which bounds every such case.

To migrate an existing caller, move every preview workflow to the same release, open the file with the concurrency block, add the `accept` job, and restrict `plan` to manual dispatches with `--queued`. Every later job must read the action from the plan job's outputs (`needs.plan.outputs.action`), never from `inputs.action`. An automatic `up` whose preview is no longer wanted becomes a removal in its plan, and the plan step's log says so. Until a caller does all of this, it keeps its earlier behaviour: a comment run builds the head it selected and is refused if that head moves. It never sets the label.

Once migrated, check three things in the caller. The first `/preview` gives a green comment run that adds the `preview` label and queues one `Preview` dispatch for the pull request's head, and that dispatch applies the preview. The first push after it starts a `Preview signal` run and one queued dispatch for the new head. If a run is already building, the new one waits as pending and starts after it, without either being refused. `/preview down` removes the label, queues one dispatch whose plan action is `down`, removes the instance, and later pushes queue nothing.

## Public UDP ports

HTTP reaches an application only through Caddy. A service that needs datagrams from the internet can also declare one public UDP port. The application names the port its process binds. Root-owned host policy decides which public port, on which public address, the instance gets. Applications without a UDP entry are unchanged, including their release digests.

### Declare a UDP port

```toml
[workload.networks.app]

[workload.networks.private]
internal = true

[workload.services.api]
artifact = "api"
networks = ["app", "private"]

[workload.services.api.udp.realtime]
container_port = 7000
```

This excerpt shows only the fields that matter here; the service keeps its other settings.

- An application declares at most one UDP entry, on one service. Jobs cannot declare one.
- The entry name matches `[a-z][a-z0-9-]{0,30}`.
- `container_port` is a single port from 1024 to 65535. The process binds it on the container's network interface, not only on loopback.
- The service is attached to exactly one network that is not internal. It can also use any number of internal networks.
- The application cannot choose the public port. It is not part of the release.
- In an application with a UDP entry, no container may set an environment variable whose name starts with `KOMIZO_UDP_`.

### Grant the port on the host

The owner adds the grant to the application's root-owned policy file. Production and previews have separate grants:

```json
{
  "udp": {
    "public_addresses": ["203.0.113.10"],
    "ports": [24100]
  },
  "previews": {
    "udp": {
      "public_addresses": ["203.0.113.10"],
      "port_range": [24200, 24299],
      "max_ports_per_preview": 1
    }
  }
}
```

These are the members to add; the rest of the policy stays as it is.

| Field | Rule |
| --- | --- |
| `public_addresses` | One to four distinct IPv4 addresses, each assigned on the host itself. IPv6 addresses are refused in this version. |
| `ports` | One to sixteen distinct ports from 1024 to 65535. |
| `port_range` | Lowest and highest port of the preview pool, from 1024 to 65535 and at most 4096 ports wide. |
| `max_ports_per_preview` | One to sixteen. One is enough, because an application declares one entry. |

Two rules apply across all policies on a host. A production port belongs to one application, and no production port lies inside any preview range. Preview ranges of different applications may overlap or be identical; they form one shared pool.

Check the complete set of policy files before installing a change:

```sh
komizo-box policy check mailroom.json website.json
```

The command reads only the files you name. It validates each policy, then the rules across them, and prints one JSON line:

```json
{"kind":"komizo.policy-set-validation","version":1,"ok":true,"policies":[{"application":"mailroom","policy_digest":"sha256:..."},{"application":"website","policy_digest":"sha256:..."}]}
```

A problem exits nonzero with the reason. The host repeats these checks before it deploys, starts or restarts an application that has a UDP grant, and refuses if any policy file on the host cannot be read or is invalid. A mistake in an application's own UDP grant refuses these actions, even for a release without a UDP entry. It never blocks stop, removal, preview expiry, recovery, status, inspect or `secret-set`.

Choose ports outside the host's ephemeral range, which is 32768 to 60999 by default on Linux, or list them in `net.ipv4.ip_local_reserved_ports`. Otherwise an unrelated process can already be using the port.

### What the service receives

Komizo sets three variables in the declaring service only. The entry name is in upper case with `-` replaced by `_`:

| Variable | Example |
| --- | --- |
| `KOMIZO_UDP_REALTIME_CONTAINER_PORT` | `7000` |
| `KOMIZO_UDP_REALTIME_PUBLIC_PORT` | `24100` |
| `KOMIZO_UDP_REALTIME_PUBLIC_ADDRESSES` | `203.0.113.10` (comma-separated if there are several) |

The service sees each sender's real source address and port. Its replies leave from the public address and public port that the sender used. Komizo does not rate-limit or probe the port: readiness stays on HTTP, and the application handles unwanted senders.

### Allow the traffic through the owner's firewall

Komizo never edits the owner's firewall. The packet's destination is translated before filtering, so the host forwards it to the container's network. Allow it in the forward path; an input rule has no effect. With nftables, put this rule in the owner's forward chain, before its drop:

```text
ct state established,related accept
iifname "eth0" meta l4proto udp ct status dnat ct original ip daddr 203.0.113.10 ct original proto-dst 24100 accept
```

Replace `eth0` with the host's public interface. The rule matches the public address and port, so it does not depend on the container's address or port. The `established,related` rule lets replies out. For the preview pool, use the range:

```text
iifname "eth0" meta l4proto udp ct status dnat ct original ip daddr 203.0.113.10 ct original proto-dst 24200-24299 accept
```

Host acceptance tests this nftables form. No equivalent for another firewall tool has been tested.

### Lifecycle

- **Allocation.** Production gets the lowest port in its grant. A preview gets the lowest free port in its pool. Each public port belongs to at most one instance on the host.
- **Redeploy.** The new container gets the same port while the grant still includes it. A changed grant takes effect at the next deploy.
- **Stop.** The mapping goes away and the reservation stays. Datagrams to the port reach no container.
- **Start and restart.** The mapping returns with the same port. Both keep the same container, unless Start activates a prepared release. A redeploy replaces the container.
- **Reboot.** Mappings return only for instances that were running. A deliberately stopped instance stays stopped.
- **Removal and expiry.** The mapping goes away and the port is free for another instance.

Datagrams sent while the service is down are lost. Komizo clears the kernel's tracked connections for the port when a mapping goes away and again when it returns. A client that keeps sending is therefore answered by the new container without changing its source port. A start fails if Komizo cannot clear those connections.

`komizo inspect` and `komizo status` show the port an instance holds. In `inspect` it is part of `installed`:

```json
{"udp": {"realtime": {"service": "api", "container_port": 7000, "public_port": 24100, "public_addresses": ["203.0.113.10"]}}}
```

A stopped instance still shows the port it holds. The entry does not prove that the port can be reached from the internet; test that from outside the host.

### Add or drop a port

Before you declare a port, upgrade the host and move the application's workflows to the delivery actions from the release that introduced UDP ports, or a later one. Older actions reject the new `udp` member in the inspect response.

To drop a port, first deploy the release without the UDP entry, then remove the grant. If the grant goes first, the host refuses to start or restart the installed release, also after a crash or a reboot. Restore the grant until the release without the entry is running.

### Refusals

| Message | What to do |
| --- | --- |
| `only one UDP entry is supported per application` | Keep one entry. |
| `UDP entry names must match [a-z][a-z0-9-]{0,30}` | Rename the entry. |
| `jobs cannot declare UDP ports` | Move the entry to a service. |
| `UDP service requires a network that is not internal` | Attach the service to one network that is not internal. |
| `UDP service must join only one network that is not internal` | Mark the service's other networks `internal = true`, or detach it from them. |
| `UDP container port must be between 1024 and 65535` | Use an unprivileged port. |
| `environment names starting with KOMIZO_UDP_ are reserved` | Rename the variable. |
| `release declares a UDP port that host policy does not grant` | Add the `udp` grant to the policy. |
| `release declares a UDP port that preview policy does not grant` | Add the `udp` grant under `previews`. |
| `UDP grants support only IPv4 public addresses` | Remove the IPv6 address. |
| `UDP grants require one to four distinct canonical public addresses` | List real public IPv4 addresses, each once and without a port or prefix. |
| `production UDP port lies inside this policy's preview range` | Move the port or the range. |
| `production UDP port 24100 is granted to both mailroom and website` | Give each application its own port. |
| `production UDP port 24250 of mailroom lies inside the preview range of website` | Move the port or the range. |
| `UDP grants require every host policy to be readable and valid` | Run `policy check` on each file to find the invalid one. |
| `recorded UDP port or address is no longer granted by policy` | Restore the previous grant, or redeploy the instance to use the new one. A stopped production instance with volumes needs the previous grant until its next start completes. |
| `current policy no longer admits the installed release, whose data services must start for the backup before it is replaced` | Restore the previous grant until this start completes, then change it. The cause follows the message. |
| `granted UDP port is held by another instance` | Remove the instance that still holds it, or redeploy that instance under its new grant. |
| `host preview UDP port pool is exhausted; remove a preview first` | Remove a preview or widen the range. |
| `UDP ports require the host kernel's connection tracking interface` | Enable connection tracking with netlink support in the host kernel. |

This version has no TCP publishing, port ranges for a service, or IPv6. A host whose public address exists only at its provider's NAT is not supported.

## State, secrets and recovery

The controller manages Podman services directly from protected canonical configurations and journals effects before executing them. It survives submitter disconnects. One-shot job receipts bind code, secrets, retained objects, native lifetime and exit evidence. Execution reserves native startup and independent watchdog time inside the remaining admitted deadline; a short or exhausted budget refuses Start. Failed or uncertain migrations never replay automatically. Native boot uses only installed artifacts and retains deliberate stop intent.

Staging keeps the capacity file's `disk_reserve_bytes` free. Before it writes an artifact that is not already installed, it measures free space on the filesystem that holds Komizo's state and requires room for what that artifact will write next, sized from the artifact itself. An image is measured twice. Before any blob is fetched, it needs twice the compressed size its verified manifest lists, for the layer downloads and the OCI archive built from them. Before import, with the archive already on disk, it needs twice the compressed size plus the expanded size plus the counted unpacked size of its layers. This covers the engine's untarred copy of the archive, its pending blob copies, an uncompressed re-export of any layer it already stores on another parent, and the unpacked layers. Both image figures add 4 MiB plus 32 KiB per layer for the engine's metadata. A static archive needs its admitted size plus 1 MiB before download. Before extraction, it needs the counted footprint of its tar entries for each asset served from it; this second measurement can refuse a host whose free space fell during the download. The footprint counts each entry's content and extended attributes rounded up to 4 KiB, plus 4 KiB per entry and per implied directory, plus 512 bytes per tar header for directory entries and the engine's tar-split metadata. Entries are read as the engine reads them. No figure exceeds the policy-sized allowance (`2 × max_image_bytes + 1 MiB` for an image; `size_bytes + max_asset_bytes` for an archive). A layer or archive that the engine and Komizo would not read identically falls back to that allowance. Staging refuses an image layer that contains a sparse tar member (an old GNU sparse entry or `GNU.sparse.*` PAX records) with `OCI image layer contains a sparse tar member`, because the engine writes its full logical size; ordinary image builders do not produce such members. The measurement does not cover the engine's temporary directory or image storage when they are on another filesystem, and it does not check inodes.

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

Core keeps the newest three complete backups of each instance, the current backup, and every backup without a valid confirmation. Core never removes backups made before v0.11.0 under this retention policy.

In the deployment and operations workflows, **Confirm the stored backup to Core** runs after a successful GitHub artifact upload or a verified object store upload. The step selects the verified copy with the latest known future expiry. It sends a `backup-confirm` request with the backup operation, release, copy location, expiry, and the sizes and SHA-256 hashes of the snapshot and receipt. If confirmation fails, the workflow can continue and Core keeps the unconfirmed backup.

After accepting a confirmation, Core checks the backups of the same instance. Core can remove an older encrypted snapshot only if three newer complete backups exist and the older snapshot has a matching, unexpired external copy confirmation. Core also requires an installed instance with no unresolved operations and checks that the older snapshot is intact and is not the current backup. Core removes only `snapshot.cms`. It keeps the receipt and operation history.

In `komizo-box status`, `backups` lists totals by application across its instances. `count` is the number of completed backups that still have a local snapshot. `size_bytes` includes those snapshots and their readable receipts. `unconfirmed` counts those local backups with no valid confirmation. If Core cannot read the operation inventory, `backups` is `null`.

Four time limits apply to a requested backup. Each one must leave time for the limits above it:

| Limit | Set in | Value | It covers |
| --- | --- | --- | --- |
| Program | `backup.timeout_seconds` in the application's host policy | 1 to 1500 seconds | The backup program only |
| Core | `timeout_seconds` in the request, and `operation_timeout_seconds` in the policy | At most 1500 seconds each; the smaller one counts | The program and the checks after it |
| Client | `packet_backup.py capture` in the workflows | 1500 seconds, not configurable | The inspection, the operation in Core and the download |
| Job | `timeout-minutes` of the caller workflow | `operations-packet.yml`: 40 minutes by default, at most 45. `deploy-packet.yml`: 35 minutes by default, at most 180 | Everything, with an upload of at most 10 minutes and, in a deployment, the deployment itself |

The client sends Core the time that it has left, and never more than the job has left. So a program limit near 1500 seconds leaves no time for the download: 1200 seconds is a good maximum. For a deployment with a long backup, set `timeout-minutes` to the time of the backup, the upload and the deployment together. A longer time in the client or the job does not make the program limit longer.

A requested backup ends as `failed` if its program fails, if the program reaches its time limit, or if Core refuses the export. First, Core proves that the backup left nothing behind:

- No backup record was saved, and the backup record and the installed record of the instance did not change.
- The resource group of the program is empty and removed, and its watchdog ended.
- The bundle's own cleanup task removed all capture helpers and the plaintext staging.
- No job of the instance runs.
- The unfinished export is deleted. It holds only files that a backup writes.

Then Core admits the next backup or deployment without an owner. If a proof does not hold, the operation waits for an owner `recover` and blocks the other requests of the instance.

Core stops the program itself, so that time remains for these proofs. The program ends at `backup.timeout_seconds`, or 120 seconds before the time limit of the operation, whichever comes first. If the operation has less than 480 seconds, the program gets three quarters of them. The program finds this time in `KOMIZO_DEADLINE_UNIX`. If the program still runs at its end, for example in its own cleanup, the backup fails and Core removes its export, also a complete one. The proofs can continue for at most 120 seconds after the time limit of the operation. Core also keeps 8 MiB of disk free for them while the program runs.

Core ends the program by a kill of its resource group. PostgreSQL does not see at once that a killed client is gone, and its session can keep locks. So a program that dumps a PostgreSQL database must set `client_connection_check_interval`, for example with `PGOPTIONS='-c client_connection_check_interval=100ms'`. The backup bundle of Komizo sets it.

If Core or the host stops during a backup, the operation gets the phase `needs_reconciliation`. After its next start, Core stops the program and makes the same proofs one time, in an internal `recover` operation. If they hold, the instance is free again, and the interrupted operation keeps its record. This repair never removes a finished export: if the program ended successfully, or if the receipt fits the snapshot, the owner decides. A backup that an older version of Core left behind also waits for its owner.

The failure record keeps the phase, the code and the reason:

| Reason | Meaning |
| --- | --- |
| `task_failed` | The program failed. The record has its exit code or signal |
| `deadline_exceeded` | The program still ran at its time limit. The `context` has the number of seconds |
| `unclassified` | Core refused the export |

The `context` of the owner's record starts with `failed backup left nothing behind:` or with `failed backup awaits owner reconciliation:` and the proof that did not hold, such as `captures not proven`. If the proof itself had an error, its message follows in brackets. A backup inside another action, such as a Start before a migration, always waits for its owner when it fails.

Secret values live in private immutable versions. Owner `secret-set` requests contain a finite `secret_updates` batch with expected generations. Komizo validates the complete batch and changes policy references in one atomic commit. Installed secret snapshots remain immutable until a later activation.

Owner `recover` requests select an exact uncertain operation. Recovery verifies protected creation/removal intents, actual native IDs, complete retained mount bindings, unit hashes and task quiescence. It repairs only proven metadata and finishes only accepted cleanup; it never starts an application or replays a migration. Capture helper cleanup uses the exact original protected bundle and removes only its recorded helper containers and owned plaintext staging.

Previews use the same full workload graph, private database, volumes, resource admission and lifecycle as production. They receive isolated secret grants and a bounded lifetime. Expiry or explicit removal deletes only their owned resources, including retained one-shot job containers. The removal receipt preserves job outcomes and uncertainty. Start cannot restore a removed preview; a newly admitted deployment creates a fresh graph. Deliberately stopped instances retain their data and remain stopped when a release is staged. The initial preview policy supports disposable data; a host may refuse a complete preview allocation when capacity is insufficient. Public preview routes also require a root-owned `/etc/komizo/preview-tls.json` allocation for their registered domain. Its `komizo.preview-tls` version-1 document contains `domains` entries with `registered_domain` and `max_new_names_per_seven_days` (1–40). All applications share this host allowance. Actual route names are reserved before preparation; failed attempts remain charged and expiry does not refund them. This bounds hostname growth and preserves distinct browser origins. The owner must allocate this host share from global issuer headroom, including other hosts and production; admission does not guarantee certificate issuance. Preserve Caddy certificate storage across upgrades and recovery.

### Change a policy between deployments

The policy file can change at any time, also through `secret-set`. A change applies fully with the next deployment. Until then, the installed release keeps its limits and its copies of the secrets.

Komizo continues to check the health of the services and starts a stopped service again, but only while the changed policy still admits the installed release. This is the same check as before a `start`. If the policy does not admit the release, running services continue to run, and a service that stops stays down. For example, if you remove the grant of a secret that the release uses, no service of the application starts again.

`komizo status` shows this for each instance in `maintenance`:

| Field | Meaning |
| --- | --- |
| `active` | `true`: Komizo checks the services of the instance and starts a stopped one again. `false`: it does neither, so a service that stops stays down. |
| `summary` | The same in words. |
| `policy_changed` | The policy is not the one of the last deployment, `start` or `restart`. `null` means that Komizo cannot compare them. |
| `blocked` | Everything that prevents the maintenance, each with a `code` and a `reason`. |

| `code` | What to do |
| --- | --- |
| `policy_refuses` | Repair the policy, or deploy a release that it admits. |
| `needs_reconciliation` | Recover the operation in `operation_id`. Until then, a service that stops stays down. |
| `operation_running` | Wait for the end of the operation in `operation_id`. |
| `stopped` | Nothing. The instance is stopped or removed. |
| `not_ready` | Look at the operations of the instance. A preview can also be at its end time. |

An unfinished backup does not stop the maintenance. A backup changes nothing in the installed release, so Komizo continues to check the services when the operation waits for its owner. It needs two proofs: the installed record is the one from before the backup, and no process of the backup program runs any more. The instance still refuses new requests until an owner recovers the backup. `unresolved_operations` in `status` names it. Each other operation with the end `needs_reconciliation` stops the maintenance.

### When a deployment fails

A deployment stops the old release before it starts the new one. If the deployment then fails, the operation has one of three ends:

- **Nothing changed.** The failure came before the stop. The operation ends as `failed`, and the old release still runs.
- **The old release runs again.** Komizo stopped the new release, proved that the old release can use the data, and started the old release. The operation ends as `failed`. You can deploy again at once, without `recover`.
- **The instance is held.** One fact was not proven. All containers of the instance are stopped, and all data is kept. The operation ends as `needs_reconciliation`, and it needs an owner.

#### A held instance and the way out

Ask the host first. It prints the reason and the exact commands for the state that it finds now:

```sh
komizo operation show OPERATION_ID --host server.example
```

| Reason | What the application does now | Commands that end it |
| --- | --- | --- |
| `job_failed`: a job ended with an exit code that is not zero | It is stopped. The data can be changed. | `recover` with evidence. Then deploy a release with a corrected job, and `start`. |
| `job_uncertain`: a job started, and Komizo did not see it end, for example after its time limit or a reset of the host | It is stopped. The data can be changed. | `recover` with evidence. Then deploy a release with a corrected job, and `start`. |
| `data_may_have_changed`, `data_service_started`, `backup_missing`, `policy_refuses`, `files_missing`, `deadline_exceeded`, `previous_not_running` | It is stopped. The new release is still installed. | `recover`. If all jobs passed and the cause is gone, `start` runs the installed release. If not, deploy a corrected release, and `start`. |
| `return_failed`: all facts were proven, but the old release did not start | It is stopped. In most cases the old release is installed again. | Repair the cause. Then `recover` and `start`. If the old release cannot run any more, `recover`, deploy a corrected release, and `start`. |
| `new_release_not_stopped`, `installed_changed` | One container can still run. | `stop`. Then ask again. |

A deployment to a held instance is refused until `recover` is done. After that, the instance is still stopped, so a deployment only prepares its release. `start` then runs it.

**Evidence for a job.** Only an owner can end a job that did not succeed, because only a person can say what is in the data:

```sh
komizo recover --host server.example --application mailroom --operation OPERATION_ID --write-evidence evidence.json
komizo recover --host server.example --application mailroom --operation OPERATION_ID --evidence evidence.json
```

The first command changes nothing on the host. It writes the job, its identity, its container and its end into the file, but no setting, command or secret. Look at the data, and write in the field `found` what is there. The second command sends the file. The host compares each fact again, and proves that the container of the job is stopped or gone. If one fact is different, it refuses. The file is valid for one day.

The job then counts as failed. If nobody knows its exit code, `operation show` says so: `"exit_code": null` and `"ended_by_owner_evidence": true`. **Komizo never runs the same job again.** A release that contains it is refused with the reason `job_must_change`, before the running release stops. Change the image, the command, the settings or the secret of the job, and deploy again.

Komizo starts the old release only if it can prove all of these facts:

1. Each container of the new release has stopped. Komizo selects a container only by its recorded identity.
2. No job failed, and no job has an unknown end. A job that never started does not count.
3. No service that holds the data started with a new image, new settings or new secrets. These are the services in `services` of the `backup` policy. Without a backup policy, they are all services that can write to a volume.
4. The old release accepts the data. This is true if no job ran and no changed service started that can reach the data. If one did, both releases must have a `stateful_contract`, and these fields must be equal: `migrations`, `schema`, `data_revision` and `credential_revision`.
5. For production with volumes, the backup from before the stop is still the current one, and its export is complete.
6. The policy still admits the old release, and its images, public files and secret copies are present.

If a fact cannot be observed, it is not proven. A return never deletes a volume, never starts a job, and never restores a database.

**Your contract is a promise.** Komizo compares the contracts, but it cannot check what they say about your data. These points are only a promise of the application:

- `migrations` names every change to the data, also a change that a service makes when it starts.
- `schema` and `data_revision` change when an older release can no longer use the data.
- `credential_revision` changes when a deployment changes a login that the data services keep, for example a database password.

If you replace a database password in a job and do not change `credential_revision`, the old release starts with its old password and cannot sign in. Then its health check fails, and the instance is held. If the service has no health check that signs in, Komizo does not see the problem.

Komizo keeps a part of the deployment time for the return: a third of the time that is left at the stop, and at most 3 minutes. A return can continue for at most 5 minutes after the deadline of the request, so a client can wait that much longer for its answer. The deploy action waits only until the deadline. If the answer comes later, its job fails with an unknown outcome and names the operation. Inspect this operation before you deploy again. A new release that passed its readiness checks is never returned.

Some instances start from a different state:

- **A first release without a predecessor** that fails is stopped. The operation ends as `failed` if nothing ran that could write data. Its volumes stay.
- **An instance that the owner stopped** stays stopped. If the `start` of a prepared release fails and the data is proven usable, the instance is again stopped with the same prepared release.
- **A preview** follows the same rules and keeps its old end time. It needs no backup.

`journal/<operation>/return.json` on the host records the decision, and which fact was not proven.

**After a stop of the controller or of the host.** The interrupted operation ends as `needs_reconciliation`, and this record does not change. After its next start, the controller finishes the work in an operation of its own, with the action `recover`. If this operation ends as `ready`, the instance is not held, and you can deploy again:

- If the controller stopped before the stop of the old release, nothing changed.
- If it stopped after all services had started and all jobs had passed, Komizo starts the new release one more time and does its readiness checks. If they pass, the new release stays.
- In all other cases, Komizo makes the same decision as after a normal failure. A job that ran when the host stopped has an unknown end, so the instance is held.

A return that failed is tried one more time after the next start of the controller. An owner command `stop`, `recover` or `remove` ends this. After it, Komizo starts nothing on that instance without a command.

If you retry a failed packet deployment in GitHub, choose **Re-run all jobs**. The deployment needs a packet from the current attempt. If the packet jobs passed, **Re-run failed jobs** skips them. The deployment then ends with `Packet deployment refused` and tells you to run all jobs again.

## Contributor verification

Contributor tools are pinned in `mise.toml`. The repository owns the native build, acceptance tests, and release workflows. Akros checks the repository contract and verifies release inputs.

If you change `README.md`, update its SHA-256 in `.github/readme-source.toml` in the same commit.

```sh
mise run help
mise run setup
mise run build
mise run test
```

Setup prepares declared SDKs, fixtures and the pinned Python tools for the delivery actions. Build produces owner clients, separate host executors and audited Caddy companions. Test verifies current-source outputs; it does not install tools or build missing shipping artifacts. Verification evidence stays in `.artifacts/verification`.

The matrix covers Linux and macOS owner clients on both architectures. Disposable Alpine hosts verify actual boot, Podman lifecycle, data capture/restore, deliberately stopped state, network isolation and kernel limits. Release acceptance separately measures the reviewed one-CPU/one-GiB host profile and cold owner operations. Source, package, installed and application acceptance remain separate evidence.
