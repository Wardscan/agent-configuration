#!/bin/bash
# Enrols the Wazuh agent through the manager's API before the agent starts, as the earlier
# ward-agent stack did. The image runs every /entrypoint-scripts/*.sh first, and starts the agent
# whatever a script returns.
#
# The manager hands back the key of an agent that already has this name, so a host that is
# installed again keeps its agent ID, which Ward's assets carry.
#
# Without an API password the manager is asked nothing here, and the agent enrols itself with its
# enrolment service on port 1515, which is Wazuh's own way. With one, that way is closed: an API
# that fails leaves the agent without a key, and the container unhealthy, rather than enrolled anew.
#
# WAZUH_AGENT_GROUP names the groups the manager is to hold the agent in, which the earlier stack was
# given and never read. Through the API the agent is made a member of each; on port 1515 the agent
# names them when it enrols. A group that the manager lacks leaves the agent without a key on either
# way, rather than enrolled outside the group that was meant.
#
# The password and the token reach curl on standard input, never as arguments: every user of the
# host can read the arguments of a running process. Nothing the manager answers is printed, because
# the answer holds the agent's key.
set -u

keys=/var/ossec/etc/client.keys
conf=/var/ossec/etc/ossec.conf
say() { echo "wazuh enrolment: $*"; }

# The agent's own enrolment with the manager on port 1515, as its configuration has it. The image
# wrote the configuration afresh for this start, so what is changed here is changed on every start.
own_enrolment() { sed -n '/<enrollment>/,/<\/enrollment>/p' "$conf" 2>/dev/null; }
own_enrolment_off() {
  sed -i '/<enrollment>/,/<\/enrollment>/ s|<enabled>yes</enabled>|<enabled>no</enabled>|' "$conf" 2>/dev/null
  own_enrolment | grep -q '<enabled>no</enabled>'
}

manager=${WAZUH_MANAGER_SERVER:-}
if [[ -z "$manager" ]]; then
  say 'WAZUH_MANAGER_IP is not set: the agent has no manager to report to'
  exit 1
fi
if [[ -s "$keys" ]]; then
  say 'already enrolled'
  exit 0
fi

# The groups: one name, or several with commas between them, of the characters the manager accepts
# in a group's name. "default" alone asks for nothing: an agent that is asked into no group the
# manager puts there itself, and Ward's agent download names it for every host. A new agent
# that is asked into other groups is in those alone, unless default is named with them.
groups=${WAZUH_AGENT_GROUP:-}
if [[ "$groups" == default ]]; then
  groups=
fi
case ",$groups," in
  ,,) ;;
  *[!A-Za-z0-9._,-]* | *,,* | *,.,* | *,..,*)
    own_enrolment_off
    say "WAZUH_AGENT_GROUP is not the name of a group of the manager, or several with commas between them (letters, digits, '.', '_' and '-')"
    exit 1 ;;
esac

# An API password, in the environment or in a file, asks for enrolment through the API.
if [[ -z "${WAZUH_API_PASSWORD:-}" && -z "${WAZUH_API_PASSWORD_FILE:-}" ]]; then
  if [[ -z "$groups" ]]; then
    say 'no API password: the agent enrols itself with the manager on port 1515'
    exit 0
  fi
  # The agent names its groups to the manager from its configuration.
  sed -i '/<enrollment>/,/<\/enrollment>/ s|<enabled>yes</enabled>|&<groups>'"$groups"'</groups>|' "$conf" 2>/dev/null
  if ! own_enrolment | grep -qF "<groups>$groups</groups>"; then
    own_enrolment_off
    say "WAZUH_AGENT_GROUP could not be written in $conf: keep its <enrollment> block as deploy/wazuh-agent/ossec.conf has it"
    exit 1
  fi
  say "no API password: the agent enrols itself with the manager on port 1515, in $groups"
  exit 0
fi
# From here the key comes from the API or not at all. Where the API fails, the agent's own enrolment
# on port 1515 would give a host that was enrolled before another agent ID, and Ward's assets carry
# the ID.
if ! own_enrolment_off; then
  say "the agent's own enrolment could not be turned off in $conf: keep its <enrollment> block as deploy/wazuh-agent/ossec.conf has it"
  exit 1
fi
password=${WAZUH_API_PASSWORD:-}
if [[ -z "$password" ]]; then
  if ! password=$(cat -- "$WAZUH_API_PASSWORD_FILE" 2>/dev/null) || [[ -z "$password" ]]; then
    say 'WAZUH_API_PASSWORD_FILE cannot be read, or is empty'
    exit 1
  fi
fi
case "$password" in
  *$'\n'* | *$'\r'*)
    say 'the API password holds a line break'
    exit 1 ;;
esac

port=${WAZUH_API_PORT:-55000}
user=${WAZUH_API_USER:-wazuh-wui}
case "$manager" in
  *[!A-Za-z0-9.:-]*)
    say 'WAZUH_MANAGER_IP is not a host name or an address'
    exit 1 ;;
esac
case "$port" in
  '' | *[!0-9]*)
    say 'WAZUH_API_PORT is not a port'
    exit 1 ;;
esac
case "$user" in
  '' | *[$'\n\r:']*)
    say 'WAZUH_API_USER is not a user name'
    exit 1 ;;
esac
# An IPv6 address stands in brackets in a URL.
host=$manager
case "$manager" in
  *:*) host="[$manager]" ;;
esac

# The agent's name is the host's, as the earlier stack named it: /etc of the host is mounted at
# /host-etc. With the host's network the container's own name is the same one, which is also the
# name the agent gives itself when it enrols on port 1515.
name=
if [[ -r /host-etc/hostname ]]; then
  name=$(tr -d '\r\n' < /host-etc/hostname)
fi
if [[ -z "$name" ]]; then
  name=${HOSTNAME:-}
fi
# The characters the manager accepts in a name, which also need no escaping in JSON or in a URL.
case "$name" in
  '' | *[!A-Za-z0-9._-]*)
    say "the host's name is not one the manager accepts as an agent's (letters, digits, '.', '_' and '-')"
    exit 1 ;;
esac

# The manager's certificate is verified against the CA named, or the operator says in so many words
# that it is not verified. An API that answers under a certificate of its own making, by address, is
# what a Wazuh installation gives by default.
if [[ -n "${WAZUH_API_CA_FILE:-}" ]]; then
  tls=(--cacert "$WAZUH_API_CA_FILE")
elif [[ "${WAZUH_ALLOW_INSECURE_TLS:-0}" == 1 ]]; then
  say 'WAZUH_ALLOW_INSECURE_TLS=1: the API password is sent to a manager whose certificate is not verified; keep this to a private network, or set WAZUH_API_CA_FILE'
  tls=(--insecure)
else
  say 'not enrolled through the API: set WAZUH_API_CA_FILE to the CA of the manager'"'"'s API certificate, or WAZUH_ALLOW_INSECURE_TLS=1 to send the password without verifying it'
  exit 1
fi

# A value between the double quotes of a line of curl's configuration.
quoted() {
  local value=$1
  value=${value//\\/\\\\}
  value=${value//\"/\\\"}
  printf '%s' "$value"
}

# api METHOD PATH SECRET [curl arguments]: one request, its answer on standard output. SECRET is the
# line of curl's configuration that authenticates it, and the only configuration curl reads.
api() {
  local method=$1 path=$2 secret=$3
  shift 3
  printf '%s\n' "$secret" |
    curl --disable --silent --show-error --fail --max-time 30 --proto '=https' "${tls[@]}" --config - \
      --request "$method" "$@" "https://$host:$port$path"
}

# The manager answers in JSON on one line. An agent's ID is digits and its key is base64, so each
# is read without a JSON parser, which the image does not promise.
agent_id() { sed -n 's/.*"id"[[:space:]]*:[[:space:]]*"\([0-9]\{1,\}\)".*/\1/p' | head -n 1; }
agent_key() { sed -n 's/.*"key"[[:space:]]*:[[:space:]]*"\([A-Za-z0-9+/=]\{1,\}\)".*/\1/p' | head -n 1; }

say "asking the manager's API at $host:$port for agent $name"
token=$(api POST '/security/user/authenticate?raw=true' "user = \"$(quoted "$user:$password")\"") || token=
case "$token" in
  '' | *[!A-Za-z0-9._-]*)
    say 'the API did not accept WAZUH_API_USER and its password'
    exit 1 ;;
esac
bearer="header = \"Authorization: Bearer $token\""

key=$(api POST /agents "$bearer" --header 'Content-Type: application/json' --data "{\"name\":\"$name\"}" 2>/dev/null | agent_key)
if [[ -z "$key" ]]; then
  # The name is taken: this host was enrolled before, and keeps that agent.
  id=$(api GET "/agents?name=$name&select=id" "$bearer" | agent_id)
  if [[ -n "$id" ]]; then
    key=$(api GET "/agents/$id/key" "$bearer" | agent_key)
  fi
fi
if [[ -z "$key" ]]; then
  say "the manager gave no key for agent $name"
  exit 1
fi

# The key is one line of client.keys in base64: the agent's ID, its name, the addresses it may come
# from and its secret.
line=$(printf '%s' "$key" | base64 -d 2>/dev/null) || line=
if ! [[ $line =~ ^[0-9]+\ [^[:space:]]+\ [^[:space:]]+\ [^[:space:]]+$ ]]; then
  say 'the manager'"'"'s key is not a line of client.keys'
  exit 1
fi
id=${line%% *}

# The agent is made a member of each group named, whether the manager enrolled it just now or held
# it before, and keeps the groups the manager already has it in. That it is in a group already the
# manager lists as a failed item, with the code 1751, in an answer that succeeds, and nothing is
# left to do then. A group it lacks, and a user who may not assign one, it refuses with a status
# that fails curl, which then says of the manager's certificate what misleads: the refusal is read
# here instead, for its code. Where a group is not given, the key is not written: the next start
# finds the agent by its name and asks again.
if [[ -n "$groups" ]]; then
  none_failed='"total_failed_items"[[:space:]]*:[[:space:]]*0[^0-9]'
  held='"code"[[:space:]]*:[[:space:]]*1751[^0-9]'
  lacking='"error"[[:space:]]*:[[:space:]]*1710[^0-9]'
  denied='"error"[[:space:]]*:[[:space:]]*4000[^0-9]'
  IFS=, read -r -a names <<< "$groups"
  for group in "${names[@]}"; do
    # A manager that made the agent a moment ago may not have it yet where it keeps the groups, and
    # answers with an error of its database, the code 2003. Asked again shortly after, it gives the
    # group: an answer that names none of the outcomes above is asked for again, four times at most.
    for try in 1 2 3 4 5; do
      answer=$(api PUT "/agents/$id/group/$group" "$bearer" --no-fail) || answer=
      if [[ -z $answer || $answer =~ $none_failed || $answer =~ $held || $answer =~ $lacking || $answer =~ $denied ]]; then
        break
      fi
      if ((try < 5)); then
        sleep 2
      fi
    done
    if [[ $answer =~ $none_failed || $answer =~ $held ]]; then
      continue
    fi
    if [[ $answer =~ $lacking ]]; then
      say "the manager has no group $group: make the group there, or take it out of WAZUH_AGENT_GROUP"
    elif [[ $answer =~ $denied ]]; then
      say "WAZUH_API_USER is not allowed to put agent $name in the group $group"
    else
      say "the manager did not put agent $name in the group $group"
    fi
    exit 1
  done
fi
umask 027
if ! printf '%s\n' "$line" > "$keys"; then
  say "cannot write $keys"
  exit 1
fi
chown root:wazuh "$keys" 2>/dev/null
chmod 640 "$keys" 2>/dev/null
say "enrolled as $name with agent ID $id${groups:+, in $groups}"
