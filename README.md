# PveMigrate

Move Proxmox VE virtual machines and LXC containers between different Proxmox installations:

- cluster to cluster
- cluster to single node
- single node to cluster
- single node to single node

PveMigrate uses Proxmox's native remote migration API. The source node copies the guest to the target node directly. It does not create `vzdump` backups, does not need backup or staging storage, and does not use SSH.

The tool is a small local Python web app. Start it on your computer, connect to both Proxmox hosts in the browser, choose a guest, review the checks, and start the move.

## Requirements

- Python 3.10 or newer. No third-party Python packages are needed.
- A modern browser.
- Proxmox VE 7.3 or newer on both hosts (native remote migration was added in 7.3).
- Network access from the **source Proxmox node** to the **target node API port** (TCP 8006 by default). PveMigrate itself only needs HTTPS access to both Proxmox API addresses from the computer that runs it.
- A target API token. Password sign-in cannot be used for the target.
- Source API access with password or API token.

### Version notes

- Live remote migration through the API had a bug in old qemu-server packages. Proxmox fixed it in qemu-server 8.2.5, which is included in Proxmox VE 8.3 and newer. PveMigrate shows a warning for a live VM move when the source or target reports a version below 8.2.5 (for example 8.2.4). If the live move fails, turn off **Start the guest on the target** for a cold move, or upgrade Proxmox.
- Proxmox VE 9.3 and newer sources refuse remote migration to targets older than 9.3 because of guest identity checks. PveMigrate checks this before the move and shows an error if the target is too old.

## Start

```sh
python3 -m pvemigrate
```

Open <http://127.0.0.1:8765>. PveMigrate binds to loopback by default.

Options:

```sh
python3 -m pvemigrate --host 127.0.0.1 --port 8765 --no-browser
```

- `--host` binds to another address. Binding to a non-loopback address exposes the local UI to your network. Use it only on a trusted network. The local server still checks that browser requests come from the same page.
- `--port` changes the port (default 8765).
- `--no-browser` stops PveMigrate from opening the browser.

## Prepare Proxmox

### Target API token

Create an API token on the target host, for example under **Datacenter → Permissions → API Tokens**:

- Token ID example: `root@pam!pve-migrate`
- Use the secret shown at creation. It is not shown again.
- Give the token enough permission to create guests, allocate storage space, and use the incoming migration tunnel. The simplest choice is a token for `root@pam` with privilege separation turned off, or a dedicated user/token with Administrator rights on `/` (`VM.Allocate`, `VM.Config.*`, `Datastore.AllocateSpace`, `Datastore.Allocate`, `Sys.Incoming`, `Sys.Audit`, and related permissions).

The source node builds a target endpoint with this token, the target node address, port, and TLS certificate fingerprint. The token is used only in memory and is not logged or returned by the local API.

### Source account

The source sign-in account (password or API token) needs permission to read the guest and start a remote migration. For example: `VM.Audit`, `VM.Migrate`, `VM.Config.Disk`, `VM.PowerMgmt` (for cold shutdown or target start), and `Sys.Audit` to read node network and certificate information. Administrator on `/` also works.

### Target node address

The source node needs a route to the **target node's** address on the target API port. By default PveMigrate uses the IP address that the target cluster reports for the selected node. If a single-node target reports no IP address, PveMigrate uses the host name from the target address. If that address is not reachable from the source nodes (for example, the nodes use a separate migration network or NAT), open **Connection options** on the target panel and enter **Node address for remote migration**. PveMigrate uses the same port as the target Proxmox address.

## What a move does

PveMigrate creates a new guest on the target. It cannot replace an existing guest. The target VM ID must be free.

The job checks both hosts first, then:

1. **Shut down source** (only when needed).
2. **Migrate to target** with Proxmox `remote_migrate`.
3. **Start on target** (if requested and not already handled by the migration mode).
4. **Check the result** on both sides.

Behaviour by guest state and the **Start the guest on the target** option:

| Source guest | Start on target | What Proxmox does |
| --- | --- | --- |
| Running QEMU VM | On | Live migration (`online=1`). The VM keeps running with little or no downtime. |
| Running QEMU VM | Off | PveMigrate shuts the VM down gracefully, migrates it offline, and leaves it stopped on the target. |
| Running LXC container | On | Restart migration (`restart=1`). Proxmox stops, migrates, and starts the container on the target. |
| Running LXC container | Off | PveMigrate shuts the container down gracefully, migrates it offline, and leaves it stopped on the target. |
| Stopped guest | On | Offline migration, then PveMigrate starts the guest on the target. |
| Stopped guest | Off | Offline migration. The guest stays stopped on the target. |

All guest disks go to the one **Disk storage on target** you choose. All guest network cards are mapped to the one **Network bridge on target** you choose. If the source guest uses other bridges, PveMigrate warns you so you can check the guest network after the move.

### Source guest after the move

By default, Proxmox keeps the source guest on the source node in a stopped state after a successful move. Turn on **Delete the source guest after success** to pass `delete=1`; Proxmox then removes the source guest and its disks as part of the migration. The confirmation dialog shows this clearly.

If the move fails, PveMigrate checks the source guest. If the guest was running and is now stopped, PveMigrate tries to start it again. If the target has a migrated copy, the error view tells you. PveMigrate never force-stops the source guest. If PveMigrate removed restricted settings for the move, it tries to restore them on the source before it starts the guest again.

### Settings that need root@pam

Proxmox only lets a `root@pam` password session set some guest settings. An API token cannot set them, even with Administrator rights on `/`. These settings are:

- Container feature flags other than `nesting`, or any feature flag on a privileged container.
- Bind mounts, device mounts, container device passthrough (`devN`), and container `unusedN` host paths.
- VM settings `args` and `arch`, raw `hostpciN` or `usbN` host devices, and real `serialN` devices.
- Hookscripts on a VM or container.

By default, PveMigrate blocks the move and lists the settings it found. You can turn on **Temporarily remove settings that need root@pam**. PveMigrate then:

1. shuts the guest down (if it is running);
2. removes the listed settings on the source;
3. migrates the guest offline;
4. restores the settings on the target, before it starts the guest;
5. starts the guest on the target (when **Start the guest on the target** is on);
6. restores the settings on the source copy, when the source copy is kept.

This option makes the move offline, even for a running VM. It needs:

- a source connection with the user name `root@pam` and its password (not an API token, and not another user with Administrator rights);
- the target user name (`root@pam`) and password, entered in the fields under the option. The fields show only when the option is on. The migration itself still uses the target API token.

The job view shows **Remove restricted settings** and **Restore guest settings** steps. If `root@pam` uses two-factor sign-in on either host, the password sign-in through the API fails; remove the settings by hand instead. For hookscripts, copy the script file to the target first. The saved values are written to the job log, so you can add them by hand if a restore fails.

## What is not supported

- Moving a guest **inside the same cluster** (use Proxmox's built-in Migrate button). PveMigrate blocks the same installation and two API addresses that report the same cluster.
- Templates.
- HA-managed guests (remove them from HA first).
- Locked guests (wait for the running task first).
- Guests with replication jobs on the source (remove replication first).
- Replacing an existing target guest. Choose a free VM ID instead.
- Choosing individual disk mappings or keeping different source bridges separate. Native remote migration is used with one target storage and one target bridge for the whole guest.
- Guests with local-only resources that Proxmox cannot migrate (for example physical PCI/USB passthrough, local ISOs, or other non-migratable devices). Proxmox reports the exact problem in the task log; PveMigrate shows the message and a hint.
- Guest settings that Proxmox only lets a `root@pam` password session set on the target, unless you turn on **Temporarily remove settings that need root@pam** (see above).
- Proxmox host versions older than 7.3. A 9.3 source cannot migrate to a target older than 9.3.

PveMigrate turns common Proxmox errors into hints: HA, replication, target version, missing storage or bridge, storage space, permission denied, root-only guest settings, certificate or fingerprint problems, an unreachable target address, existing VMID, target token rejection, and local-only resources.

## Security notes

- Credentials live only in browser memory and in the local Python process. They are not written to disk. The local job log and API responses omit passwords and API token secrets, including the target endpoint string passed to Proxmox.
- PveMigrate does not save state. Closing the tab clears the form; stopping the server clears all jobs.
- On the loopback address, the local server checks the `Host` header. It checks the `Origin` header for API requests. It serves static files from `pvemigrate/web` only and sets strict security headers.
- TLS certificates are verified by default. Turn on **Allow self-signed certificate** for a host only when you trust that network path.
- The target migration endpoint pins the target node's TLS certificate fingerprint, read from the target API (`/nodes/{node}/certificates/info`, preferring `pveproxy-ssl.pem` and falling back to `pve-ssl.pem`).

## Tests and demo

The project includes a fake Proxmox HTTPS server that simulates the API endpoints PveMigrate uses, including native `remote_migrate` between fake installations.

```sh
python3 -m compileall -q pvemigrate tests
node --check pvemigrate/web/app.js
python3 -m unittest tests.test_migration tests.test_server -v
```

Run the demo UI against two fake Proxmox hosts:

```sh
python3 tests/demo_server.py --host 127.0.0.1 --port 3000
```

Demo details are written to `/tmp/pvemigrate-demo-info.json`:

- Source fake: cluster with two nodes, password sign-in (`root@pam` / `demo-source-pass`).
- Target fake: single node, API token `root@pam!pve-migrate` / `11111111-2222-3333-4444-555555555555`. The target `root@pam` password is `demo-target-root-pass` (used only for the remove-and-restore option).
- Guests: `web-01` (VM 100, running), `postgres` (CT 101, running on `vmbr1`), `docker-host` (CT 102, running, has `features: keyctl=1,nesting=1` and a bind mount `mp0`), `legacy-app` (VM 105, conflict with target `old-legacy`, use VM ID 106).
- Use `--fail-next-migrate "unable to create image: No space left on device"` to test the failure view. The first simulated migration task then fails once.

## Verification limits

Backend and HTTP tests run against the fake Proxmox API, not against real Proxmox hosts. The fake follows the documented `remote_migrate` parameters and Proxmox source behaviour (target endpoint format, token requirement, certificate fingerprint, `online` / `restart` / `delete`, target storage and bridge checks, and the `root@pam`-only config checks), but it cannot prove behaviour on your Proxmox versions, storage drivers, or network. The remove-and-restore option has not been tested on a real Proxmox host.

Before you use PveMigrate on important guests, test it with a disposable VM or container on your hosts. If Proxmox rejects a request or the task fails, read the live log in the job view and the Proxmox task log; the hint explains what to try next.
