#!/bin/sh
set -eu
usage() {
  echo 'Usage: sh scripts/start-image.sh [--verify-only | --preflight | --stop | --report DIRECTORY]' >&2
  exit 2
}
# Without an argument: checks, then the Wazuh agent, the Coroot node agent and Suricata, then the
# agent (README, "Providers"; in .env, WARD_PROVIDERS=0 leaves the three to another installation
# and WARD_SURICATA=0 leaves Suricata out). The agent is left to its first cycle: the script says
# where that cycle shows and does not wait for it.
# --verify-only checks the images, verifies the signature of the agent's and prints that image: no
# other step asks for the signature. --preflight runs every check before anything is started or
# stopped. --stop stops the agent, not the providers, and --report has it write an inventory report
# in DIRECTORY without uploading it, as the pilot does (docs/vm-pilot.md).
# Both check the images, and the storage file when there is one, and give Compose the files every
# other step is given: no argument of the caller's reaches Compose, so no file or setting is added
# after the checks.
mode=start
case "${1-}" in
  --verify-only | --preflight | --stop)
    [ "$#" -eq 1 ] || usage
    mode=${1#--} ;;
  --report)
    [ "$#" -eq 2 ] && [ -n "$2" ] || usage
    mode=report
    # The directory as the host names it, read before the script moves to the checkout.
    if ! reports=$(CDPATH= cd -- "$2" 2>/dev/null && pwd); then
      echo "$2 is not a directory: make it first, as docs/vm-pilot.md does." >&2
      exit 1
    fi
    case "$reports" in
      *:*)
        echo "$reports holds a colon, where Compose would end the path." >&2
        exit 1 ;;
    esac ;;
  *) [ "$#" -eq 0 ] || usage ;;
esac
CDPATH= cd "$(dirname "$0")/.."

# The release's Compose file, and beside it the operator's compose.image.storage.yaml when there is
# one, which gives the SBOM worker's spool and scratch directory a file system of their own (README,
# "SBOM worker"). Every Compose step below is given both, those of --stop and --report included.
storage=
if [ -e compose.image.storage.yaml ]; then
  storage=compose.image.storage.yaml
fi
compose() {
  if [ -n "$storage" ]; then
    docker compose -f compose.image.yaml -f "$storage" "$@"
  else
    docker compose -f compose.image.yaml "$@"
  fi
}

# What Compose makes of the files, read from its rendering of them on standard input: a line
# "image SERVICE REFERENCE" for each service, - for none, and "mount SERVICE TARGET TYPE SOURCE" for
# each of its volumes. Compose renders a service's image as its "image:" key, and each volume as
# type, source and target, in that order. (config --images SERVICE would list the images of the
# service's dependencies too.)
services() {
  awk '
    function emit() { if (service != "") print "image", service, (image == "" ? "-" : image); service = image = "" }
    /^[^ ]/ { if (services) emit(); services = $0 == "services:"; volumes = 0 }
    services && /^  [^ ]/ { emit(); service = substr($1, 1, length($1) - 1); volumes = 0 }
    services && /^    [^ ]/ { volumes = $0 == "    volumes:" }
    services && /^    image: / { image = substr($0, 12) }
    volumes && /^      - type: / { type = substr($0, 15); source = "" }
    volumes && /^        source: / { source = substr($0, 17) }
    volumes && /^        target: / { print "mount", service, substr($0, 17), type, source }
    END { if (services) emit() }'
}

# Nothing is installed, pulled or started unless every image is the reviewed one. Each must be named
# by digest, because a tag can be moved to another image. The release's five are read by service from
# compose.image.yaml alone, as Compose resolves them when it pulls: all five are written there, and
# .env may name another for the agent, ward-sync's, with WARD_AGENT_IMAGE, or for a provider or
# Suricata, as for a manager that needs another Wazuh version. Each of those is held to the same.
rendered=$(docker compose -f compose.image.yaml config)
release=$(printf '%s\n' "$rendered" | services)
proxy= agent= wazuh= coroot= suricata=
while read -r kind service reference; do
  case "$kind $service" in
    'image docker-proxy') proxy=$reference ;;
    'image ward-sync') agent=$reference ;;
    'image wazuh-agent') wazuh=$reference ;;
    'image coroot-node-agent') coroot=$reference ;;
    'image suricata') suricata=$reference ;;
  esac
done <<EOF
$release
EOF
for image in "$proxy" "$agent" "$wazuh" "$coroot" "$suricata"; do
  digest=${image##*@sha256:}
  case "$image" in *@sha256:*) ;; *) digest= ;; esac
  case "$digest" in *[!0-9a-f]*) digest= ;; esac
  if [ "${#digest}" -ne 64 ]; then
    echo "$image is not named by digest (name@sha256:...)." >&2
    echo 'WARD_AGENT_IMAGE, where .env sets it, must name the image as the release notes give it, and WARD_WAZUH_AGENT_IMAGE, WARD_COROOT_NODE_AGENT_IMAGE or WARD_SURICATA_IMAGE the image of a provider or of Suricata by digest.' >&2
    exit 1
  fi
done
if [ "$agent" = "$proxy" ]; then
  echo 'WARD_AGENT_IMAGE names the proxy image, not the agent image.' >&2
  exit 1
fi

# The storage file binds directories, and changes nothing else that is checked here: every service
# runs the image compose.image.yaml gives it, the proxy's, a provider's, Suricata's or the agent's,
# and the agent and the worker bind one spool from the host, the worker its scratch directory as
# well.
if [ -n "$storage" ]; then
  rendered=$(compose config)
  merged=$(printf '%s\n' "$rendered" | services)
  agent_spool= worker_spool= scratch=
  while read -r kind service target type source; do
    if [ "$kind" = image ]; then
      case "$service" in
        docker-proxy) want=$proxy ;;
        wazuh-agent) want=$wazuh ;;
        coroot-node-agent) want=$coroot ;;
        suricata) want=$suricata ;;
        *) want=$agent ;;
      esac
      if [ "$target" != "$want" ]; then
        echo "$storage gives $service an image other than the one compose.image.yaml gives it." >&2
        exit 1
      fi
    fi
    case "$kind $service $target $type" in
      'mount ward-sync /var/spool/ward-agent-go bind') agent_spool=$source ;;
      'mount sbom-worker /var/spool/ward-agent-go bind') worker_spool=$source ;;
      'mount sbom-worker /var/cache/ward-agent-go-sbom bind') scratch=$source ;;
    esac
  done <<EOF
$merged
EOF
  if [ -z "$worker_spool" ] || [ "$worker_spool" != "$agent_spool" ] || [ -z "$scratch" ]; then
    echo "$storage must bind one directory of the host to /var/spool/ward-agent-go for both ward-sync and sbom-worker, and another to /var/cache/ward-agent-go-sbom for sbom-worker." >&2
    exit 1
  fi
fi

# The agent's image carries the signature of this repository's release workflow, and --verify-only
# asks for it. No other step does: the digest fixes what runs, and a start trusts the image as it
# trusts what names that digest, compose.image.yaml beside this script or .env.
# The host's cosign verifies where there is one. Where there is none, cosign's own image does: the
# release the workflow signs with, named by digest as every image here is. It runs once, without a
# capability, a mount of the host or a registry login.
cosign_image=ghcr.io/sigstore/cosign/cosign:v3.1.4@sha256:0f06154836d2de34f887a5c273506d52ca43edaa1d9e53e6510fa78a48f69c2d
verify() {
  if command -v cosign >/dev/null 2>&1; then
    cosign verify "$@" >/dev/null && return
    echo "The host's cosign did not verify the signature of $agent." >&2
    echo 'A release is signed with cosign 3, and its signature is kept where an older cosign does not look: if this host'"'"'s is older, update it, or remove it and cosign'"'"'s own image verifies.' >&2
  else
    echo "cosign is not installed on this host: its own image verifies the agent image's signature." >&2
    docker run --rm --cap-drop ALL --security-opt no-new-privileges "$cosign_image" verify "$@" >/dev/null && return
    echo "cosign's image did not verify the signature of $agent." >&2
    echo 'It asks the registry and Sigstore from a container, without a login: for an image in a registry that wants one, install cosign on this host.' >&2
  fi
  return 1
}

# Stops the agent: the recurring container, and beside it any container `docker compose run` made
# of the service, which Compose's stop passes over and its ps lists only with -a. Such a one is a
# cycle run by hand, or the first cycle of a start by an earlier release of this script, left
# running when its terminal closed. It holds the lock on the agent's state: an agent started beside
# it ends at once with "another agent is using this state directory", and Docker starts it again to
# the same end.
stop_agent() {
  compose stop ward-sync
  left=$(compose ps -a -q --status running ward-sync)
  if [ -n "$left" ]; then
    echo 'A ward-sync container that `docker compose run` made is still running: stopping it as well.' >&2
    # One ID to a word.
    docker stop $left >/dev/null
  fi
}

case "$mode" in
  # The pilot can use the verified reference directly, including for native binary extraction.
  verify-only)
    # An image built elsewhere, such as by an organisation's own pipeline, names its signer here.
    verify \
      --certificate-identity-regexp "${WARD_AGENT_IMAGE_IDENTITY:-^https://github\.com/Wardscan/ward-agent-go/\.github/workflows/release\.yml@refs/tags/v[0-9][0-9A-Za-z.+-]*\$}" \
      --certificate-oidc-issuer "${WARD_AGENT_IMAGE_ISSUER:-https://token.actions.githubusercontent.com}" \
      "$agent"
    printf '%s\n' "$agent"
    exit 0 ;;
  stop)
    stop_agent
    exit ;;
  report)
    compose run --rm -e WARD_DRY_RUN=1 -v "$reports:/reports" ward-sync -inventory-report /reports/inventory.json
    exit ;;
esac

# The proxy stands in front of one daemon: the socket WARD_DOCKER_SOCKET names on this host, or
# /var/run/docker.sock. Compose lists that setting as it will use it, from .env and from this
# shell, and the path is looked at here, before anything is pulled. Two more questions wait for
# the image, further down: whether this is the daemon the installation read before, and whether
# its mounted path is a socket that refuses the agent's user (the socket-check service).
settings=$(compose config --environment)
socket= providers= sensor= manager= version= api= tls= group=
while IFS= read -r setting; do
  case "$setting" in
    WARD_DOCKER_SOCKET=*) socket=${setting#WARD_DOCKER_SOCKET=} ;;
    WARD_PROVIDERS=*) providers=${setting#WARD_PROVIDERS=} ;;
    WARD_SURICATA=*) sensor=${setting#WARD_SURICATA=} ;;
    WAZUH_MANAGER_IP=*) manager=${setting#WAZUH_MANAGER_IP=} ;;
    WAZUH_AGENT_GROUP=*) group=${setting#WAZUH_AGENT_GROUP=} ;;
    WAZUH_VERSION=*) version=${setting#WAZUH_VERSION=} ;;
    # Whether there is an API password, not what it is, and whether .env says how to send it.
    WAZUH_API_PASSWORD=?* | WAZUH_API_PASSWORD_FILE=?*) api=1 ;;
    WAZUH_API_CA_FILE=?* | WAZUH_ALLOW_INSECURE_TLS=1) tls=1 ;;
  esac
done <<EOF
$settings
EOF
# The Wazuh agent and the Coroot node agent start with the agent unless .env says WARD_PROVIDERS=0,
# for a host that already runs them, from the earlier ward-agent stack or as packages.
case "$providers" in
  '' | 1) providers=1 ;;
  0) ;;
  *)
    echo "WARD_PROVIDERS is $providers: set it to 0 to leave the Wazuh agent and the Coroot node agent to another installation, or leave it out." >&2
    exit 1 ;;
esac
# Suricata starts with the two unless .env says WARD_SURICATA=0, for a host that is to have none.
# Its alerts leave the host through the Wazuh agent started here, so a host that keeps its own
# providers keeps its own Suricata as well: WARD_PROVIDERS=0 leaves all three.
case "$sensor" in
  '' | 1) sensor=$providers ;;
  0) ;;
  *)
    echo "WARD_SURICATA is $sensor: set it to 0 to leave Suricata out, or leave it out." >&2
    exit 1 ;;
esac
# The services that start beside the agent, a space between two.
beside=
if [ "$providers" = 1 ]; then
  beside='wazuh-agent coroot-node-agent'
fi
if [ "$sensor" = 1 ]; then
  beside="$beside suricata"
fi
# Suricata is given two files of this checkout, which a copy of the Compose file alone lacks.
if [ "$sensor" = 1 ]; then
  for file in deploy/suricata/suricata.yaml deploy/suricata/start.sh; do
    if [ ! -f "$file" ]; then
      echo "$file is missing: Suricata's configuration and the script that starts it come with the checkout. WARD_SURICATA=0 in .env leaves Suricata out." >&2
      exit 1
    fi
  done
fi
# The Wazuh agent is given two as well.
if [ "$providers" = 1 ]; then
  for file in deploy/wazuh-agent/ossec.conf deploy/wazuh-agent/enroll.sh; do
    if [ ! -f "$file" ]; then
      echo "$file is missing: the Wazuh agent's configuration and its enrolment script come with the checkout." >&2
      exit 1
    fi
  done
  # What the Wazuh agent would fail on after it started, said now. Ward's agent download names the
  # manager and its API password (README, "The .env Ward generates"); the file it gives for the Go
  # agent alone names neither.
  if [ -z "$manager" ]; then
    echo 'WAZUH_MANAGER_IP is not set in .env: the Wazuh agent has no manager to report to. Set it, or WARD_PROVIDERS=0 on a host that runs its own Wazuh agent and Coroot node agent.' >&2
    exit 1
  fi
  # The enrolment sends that password only to a manager it verifies, unless .env says otherwise
  # (deploy/wazuh-agent/enroll.sh). Ward's download says neither, so one line is added to it.
  if [ -n "$api" ] && [ -z "$tls" ]; then
    echo '.env holds the Wazuh API password and does not say how it may be sent. Add one line to it:' >&2
    echo '  WAZUH_API_CA_FILE=/host-etc/...  the CA of the manager'"'"'s API certificate, a file under /etc of this host, or' >&2
    echo '  WAZUH_ALLOW_INSECURE_TLS=1       to send it to a manager whose certificate is not verified, as the earlier stack did.' >&2
    exit 1
  fi
  # The enrolment asks the manager for the groups .env names, and enrols no agent where the value
  # is not names. Whether the manager has such a group only the manager says.
  case ",$group," in
    ,,) ;;
    *[!A-Za-z0-9._,-]* | *,,* | *,.,* | *,..,*)
      echo "WAZUH_AGENT_GROUP is $group in .env: it names a group of the manager, or several with commas between them, in letters, digits, '.', '_' and '-'." >&2
      exit 1 ;;
  esac
  # That download also names the Wazuh version of its manager, which refuses an agent newer than
  # itself. The image is named by digest, so the version does not choose it: where the two differ,
  # .env names the image of that version. An image named without a tag is the operator's choice.
  tagged=${wazuh%@sha256:*}
  tagged=${tagged##*/}
  case "$tagged" in
    *:*) ;;
    *) version= ;;
  esac
  if [ -n "$version" ] && [ "${tagged#*:}" != "$version" ]; then
    echo "WAZUH_VERSION is $version in .env, and the Wazuh agent's image is ${tagged#*:}: a manager refuses an agent newer than itself." >&2
    echo "Set WARD_WAZUH_AGENT_IMAGE to the image of that version by digest (docker.io/wazuh/wazuh-agent:$version@sha256:...), or take WAZUH_VERSION out." >&2
    exit 1
  fi
fi
if [ -z "$socket" ]; then
  socket=/var/run/docker.sock
fi
case "$socket" in
  /*) ;;
  *) socket= ;;
esac
if [ ! -S "$socket" ]; then
  echo "The Docker daemon's socket for the proxy is not a socket on this host: ${socket:-WARD_DOCKER_SOCKET is not an absolute path}." >&2
  echo 'Set WARD_DOCKER_SOCKET in .env to the socket of the daemon the agent is to read.' >&2
  exit 1
fi

# compose.image.yaml names the AppArmor profile, so on a host with AppArmor the profile is loaded
# first or nothing starts. Docker ignores the name on a host without AppArmor; the seccomp profile
# applies on both.
security=$(docker info --format '{{json .SecurityOptions}}')
case "$security" in
  *apparmor*)
    if ! command -v apparmor_parser >/dev/null 2>&1; then
      echo 'AppArmor is enabled. Install the host apparmor package before starting the agent.' >&2
      exit 1
    fi
    if [ "$(id -u)" -eq 0 ]; then
      install -m 644 deploy/apparmor/ward-agent-go /etc/apparmor.d/ward-agent-go
      apparmor_parser -r /etc/apparmor.d/ward-agent-go
    else
      sudo install -m 644 deploy/apparmor/ward-agent-go /etc/apparmor.d/ward-agent-go
      sudo apparmor_parser -r /etc/apparmor.d/ward-agent-go
    fi
    ;;
esac

if [ "$sensor" = 1 ]; then
  compose pull
else
  # Without Suricata, or without the providers, their images are not needed, nor the registries
  # they come from. One service to a word.
  compose pull docker-proxy socket-check state-owner sbom-worker ward-sync $beside
fi
# Until the old writer has stopped, nothing of the new deployment writes beside it. These checks
# run, each without its dependencies: with them state-owner would run now and hand the state
# volume to the agent's user, while a writer of an earlier release, root without
# CAP_DAC_OVERRIDE, still writes there. The providers start after the checks, and write nothing
# of the agent's.
compose run --rm --no-deps ward-sync --check-config
# DOCKER_HOST no longer chooses the daemon: compose.image.yaml points the agent at the proxy
# whatever .env says. An installation that named another daemon there would have the default one
# read under this host's identity. The service requires a mounted Unix socket that refuses the
# agent's user write access.
compose run --rm --no-deps socket-check
# The worker's spool and scratch directory, as the storage file binds them or as volumes, are as
# the two users need them: the spool the agent's, which hands each archive to the worker's group,
# and the scratch directory the worker's alone. Each service mounts them itself, one perhaps
# read-only where the other's is not, so each writes through its own mount as it will: the agent
# leaves a file in the spool as it leaves an archive, and the worker reads and removes that file and
# writes in its scratch directory. Otherwise the upgrade stops here, with the old writer still
# running. Compose gives each check the operator's terminal, where rm asks before it removes a file
# its user may not write, as the agent's file is for the worker: every rm here is told not to ask.
if ! compose run --rm --no-deps --entrypoint /bin/sh ward-sync -c 's=/var/spool/ward-agent-go && test "$(stat -c %u:%g:%a $s)" = 61000:61001:2770 && rm -f $s/.ward-start-check && (umask 027 && : >$s/.ward-start-check)'; then
  echo 'The agent cannot write in the SBOM spool: bind it writable, owned by 61000:61001 with mode 2770 (README, "SBOM worker").' >&2
  exit 1
fi
if ! compose run --rm --no-deps --entrypoint /bin/sh sbom-worker -c 's=/var/spool/ward-agent-go c=/var/cache/ward-agent-go-sbom && test "$(stat -c %u:%g:%a $s)" = 61000:61001:2770 && test "$(stat -c %u:%g:%a $c)" = 61001:61001:700 && test "$(stat -c %u:%g:%a $s/.ward-start-check)" = 61000:61001:640 && cat $s/.ward-start-check && rm -f $s/.ward-start-check && : >$c/.ward-start-check && rm -f $c/.ward-start-check'; then
  echo 'The SBOM spool must be owned by 61000:61001 with mode 2770, and the scratch directory by 61001:61001 with mode 0700, both bound writable for the worker (README, "SBOM worker").' >&2
  exit 1
fi
if [ "$mode" = preflight ]; then
  exit 0
fi
# The providers first, and the old writer is still running: the agent's first cycle needs the Wazuh
# agent's ID, so Compose waits until that agent holds a key (its health check). A provider that does
# not start, or a Wazuh agent the manager does not enrol, leaves the old writer as it was. Suricata
# starts with them and is waited for only until it runs: the agent reads nothing of it, and its
# rules take minutes to fetch and load.
if [ "$providers" = 1 ]; then
  # One service to a word.
  if ! compose up -d --wait $beside; then
    echo "One of these did not start, or the manager did not enrol the Wazuh agent: $beside. \`docker logs\` with its name says why." >&2
    echo 'A container of the same name from the earlier ward-agent stack is removed first, its suricata-logrotate along with its suricata; or set WARD_PROVIDERS=0 in .env to keep that stack'"'"'s providers and its Suricata.' >&2
    exit 1
  fi
fi
stop_agent
# The agent with its dependencies: the proxy, socket-check once more, and state-owner now that
# nothing else writes the state. Docker reads the seccomp profile when it creates a container, and
# Compose does not see that the file changed: without --force-recreate the stopped container would
# start again under the rules it was made with. The state volume is named, so it stays.
compose up -d --force-recreate ward-sync
# The first cycle is the agent's, and the script does not wait for it: it makes an SBOM of every
# image, which takes minutes on a host with many, and the agent repeats a cycle that fails, where a
# cycle run here would end the start over what the next one mends. The operator is told where that
# cycle shows, with the files Compose was given here.
files='-f compose.image.yaml'
if [ -n "$storage" ]; then
  files="$files -f $storage"
fi
echo 'The agent is started. Its first cycle is under way, and takes minutes on a host with many images:'
echo "  docker compose $files logs -f ward-sync"
echo '    follows it;'
echo "  docker compose $files exec ward-sync /usr/local/bin/ward-agent-go --status"
echo '    says how the last cycle went, once one has ended.'
