# Ward agent: deployment files

The files that start the Ward agent on a Linux host with Docker, together with the two agents it
reads from, the Wazuh agent and the Coroot node agent, and with Suricata, whose alerts the Wazuh
agent sends to its manager. Every image is named by digest, or nothing is pulled or started. The
Ward agent's image carries its release's signature, which `sh scripts/start-image.sh --verify-only`
verifies.

Only the deployment files are here. They are copies of the files in the agent's own repository, and
their comments point at its README and `docs/`, which are not in this repository. What a host needs
from those is on this page.

## What the host needs

- Docker Engine with the Compose plugin. The script uses `docker compose config --environment` and
  `docker compose up --wait`.
- `git`.
- On a host with AppArmor, `apparmor_parser`. The script loads a profile for the agent, with `sudo`
  unless it runs as root.
- A way out to Ward and its Keycloak, to the Wazuh manager and to Coroot, to Docker Hub and
  ghcr.io for the images, and to `rules.emergingthreats.net` for Suricata's rules.

## Start

Keep the directory's name: it is the Compose project's name, and the volumes carry it.

```sh
git clone https://github.com/Wardscan/agent-configuration.git ward-agent-go
cd ward-agent-go
```

Ward's agent download gives one file for the host. It is this deployment's `.env` as it is, readable
by its owner alone:

```sh
install -m 600 -- ~/ward-agent.env ./.env
```

Add the lines the next section asks for, then check and start:

```sh
sh scripts/start-image.sh --preflight
sh scripts/start-image.sh
```

`--preflight` pulls the images, loads the AppArmor profile and runs every check. It
leaves nothing running and stops nothing. Without an argument the script does the same, starts the
Wazuh agent, the Coroot node agent and Suricata, waits until the Wazuh agent holds a key, and starts
the agent.

Run the script as a user who may use Docker. It takes no Compose arguments, so nothing is added after
its checks.

## Lines to add to .env

The script says what is missing and stops before it starts anything.

| Line | When |
| --- | --- |
| `WAZUH_ALLOW_INSECURE_TLS=1`, or `WAZUH_API_CA_FILE=/host-etc/…` | With every file Ward gives: it holds the Wazuh API password. The password is sent to a manager whose certificate verifies against that CA, a file under `/etc` of the host, or on this word to one that is not verified. Keep the second to a private network |
| `WARD_ALLOW_INSECURE_HTTP=1` | `WARD_BASE_URL`, `WARD_UPLOAD_BASE` or `KEYCLOAK_TOKEN_URL` is plain `http://` to another host |
| `COROOT_ALLOW_INSECURE_HTTP=1` | `COROOT_BASE_URL` is plain `http://` to another host |
| `COROOT_PASSWORD=…`, or `WARD_COLLECTORS=host,services,containers` | `COROOT_PASSWORD` is empty in the file: give the password, or leave the Coroot collector out |
| `WARD_WAZUH_AGENT_IMAGE=docker.io/wazuh/wazuh-agent:<version>@sha256:…` | `WAZUH_VERSION` in the file is not 4.14.5. A manager refuses an agent newer than itself |
| `WARD_PROVIDERS=0` | The host already runs a Wazuh agent and a Coroot node agent of its own, and keeps them. Suricata is left out with them: its alerts leave the host through the Wazuh agent of these files |
| `WARD_SURICATA=0` | The host is to have the two providers and no Suricata |

A host that ran the earlier ward-agent stack has containers named `wazuh-agent`, `coroot-node-agent`
and `suricata`, and Docker gives a name to one container. Keep them with `WARD_PROVIDERS=0`, or
remove the three before starting, and `suricata-logrotate` with them. With the API password the
manager gives the host's agent, by name, the same ID again.

Ward's file says `WAZUH_AGENT_GROUP=default`, which asks the manager for nothing. Another value
names the group the manager is to hold this host's agent in, or several with commas between them.
A new agent is in the groups named and in no other, so name `default` with them to keep it there:
`default,web`. Each must be a group the manager has. Where one is not, the Wazuh agent gets no key
and `docker logs wazuh-agent` names the group: make the group on the manager, then
`docker restart wazuh-agent`. An agent that holds a key is not asked about again: change its groups
on the manager.

Every line of `.env` reaches the agent's container, where `docker inspect` shows it. Keep the file
out of anyone else's reach.

## Afterwards

| Command | What it does |
| --- | --- |
| `docker compose -f compose.image.yaml ps` | Shows the services and their health |
| `docker logs wazuh-agent` | Says why the Wazuh agent did not enrol |
| `docker logs suricata` | Shows the interface Suricata listens on and whether its rules were fetched |
| `sh scripts/start-image.sh --stop` | Stops the agent and leaves the two providers and Suricata running |
| `sh scripts/start-image.sh --verify-only` | Verifies the release signature of the agent's image and prints that image |
| `sh scripts/start-image.sh --report DIRECTORY` | Writes an inventory report in that directory and uploads nothing. Make the directory first, for the agent's user: `sudo install -d -o 61000 -g 61000 -m 700 reports` |
| `git pull`, then `sh scripts/start-image.sh` | Moves to the files and the agent image of a later release |

## What runs

| Service | What it is given |
| --- | --- |
| `ward-sync` | The agent. Not root: user 61000, on the host's network and in its PID namespace, with the host's file system read-only at `/host`. Two capabilities for reading `/proc`, under the seccomp and AppArmor profiles in `deploy/`, which refuse tracing. It reaches Docker through the proxy alone |
| `docker-proxy` | The agent's only way to Docker. It passes on the reads the agent makes and refuses every other request. No network |
| `sbom-worker` | Syft, apart from the agent: no network, no capability, no mount of the host |
| `socket-check`, `state-owner` | Run once before the agent starts, and exit |
| `wazuh-agent` | Wazuh's own image. Root in its container, on the host's network, with `/var/log`, `/etc` and Suricata's logs read-only and the Docker daemon's socket, with `SYS_PTRACE` and without an AppArmor profile. Active responses are on: the manager can run them in this container |
| `coroot-node-agent` | Coroot's own image, with what its eBPF programs ask for: privileged, in the host's PID and network namespaces, with the kernel's tracing, debug and cgroup file systems and the daemon's socket. It listens on `127.0.0.1:10300` only |
| `suricata` | Its project's image, `jasonish/suricata`. The agent reads nothing of it. On the host's network, with `NET_ADMIN`, `NET_RAW` and `SYS_NICE` to capture on an interface: the one `SURICATA_INTERFACE` names, or the one of the host's default route where the host has no such interface. Its entry point is root and starts Suricata as the image's `suricata` user, with no socket of the daemon and, of the host, two files of this checkout alone. It fetches the Emerging Threats Open rules before its first start and once a day, and keeps its logs to a size |

Every image is pinned by digest, and a start asks for no signature. `--verify-only` verifies one for
the agent's image alone, against the agent's release workflow: run it first when `.env` names
another image for the agent with `WARD_AGENT_IMAGE`. It uses the host's `cosign`, 3 or later, and on
a host without one it runs cosign's own image once. It needs a way out to Sigstore, and to ghcr.io
for that image.

## Licences

The seccomp profile and the AppArmor profile derive from Moby's default profiles and are under the
Apache License 2.0. Its text is beside each, in `deploy/seccomp/LICENSE` and
`deploy/apparmor/LICENSE`.
