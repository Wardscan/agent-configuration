#!/bin/bash
# Starts Suricata in the Compose files, and does what the earlier ward-agent stack did elsewhere.
# That stack built an image on each host with the rules of the day of the build in it, never
# fetched them again, and ran a second container to rotate the logs. Here the image is the
# published one that stack built on, named by digest and without rules, so this script fetches
# them, fetches them again each day and keeps the logs to a size. Then the image's entry point
# takes over: it hands the volumes to the suricata user and starts Suricata as that user.
#
# It also names the interface. Ward's agent download says eth0 for every host, and many hosts call
# their interface something else: where the one named is not there, Suricata listens on the
# interface of the host's default route, and the log says so.
set -u

say() { echo "suricata start: $*"; }

configuration=/etc/ward-suricata/suricata.yaml
rules=/var/lib/suricata/rules/suricata.rules
logs=/var/log/suricata
rotation=/etc/ward-suricata-logrotate.conf
rotated=/var/lib/suricata/ward-logrotate.status

# A name reaches Suricata as one argument, and the image's entry point splits its arguments at
# spaces: a name is the characters an interface's has, and no option.
name_of_interface='^[A-Za-z0-9._:@][A-Za-z0-9._:@-]*$'
interface=${SURICATA_INTERFACE:-}
if [[ -n "$interface" && ! "$interface" =~ $name_of_interface ]]; then
  say 'SURICATA_INTERFACE is not the name of an interface'
  exit 1
fi
if [[ -z "$interface" || ! -e /sys/class/net/$interface ]]; then
  named=$interface
  interface=
  lowest=
  # The kernel's IPv4 routes, one a line: interface, destination, gateway, flags, two counters,
  # metric, mask. The default route has neither destination nor mask, and where a host has several
  # the one with the lowest metric is its way out.
  if [[ -r /proc/net/route ]]; then
    while read -r name destination _ _ _ _ metric mask _; do
      [[ "$destination" == 00000000 && "$mask" == 00000000 && "$metric" =~ ^[0-9]+$ && "$name" =~ $name_of_interface ]] || continue
      if [[ -z "$interface" ]] || ((metric < lowest)); then
        interface=$name
        lowest=$metric
      fi
    done < /proc/net/route
  fi
  if [[ -z "$interface" ]]; then
    say "this host has no interface ${named:-named in SURICATA_INTERFACE} and no IPv4 default route to take one from: set SURICATA_INTERFACE in .env"
    exit 1
  fi
  if [[ -n "$named" ]]; then
    say "SURICATA_INTERFACE is $named, which this host does not have: listening on $interface, the interface of its default route"
  else
    say "SURICATA_INTERFACE is not set: listening on $interface, the interface of the host's default route"
  fi
fi
arguments=(-c "$configuration" -i "$interface")

# The networks the rules take for the host's own, where .env names them: one network, or a list in
# brackets, as Suricata writes an address group.
home=${HOME_NET:-}
if [[ -n "$home" ]]; then
  networks='^[][0-9A-Fa-f.:/,!]+$'
  if [[ ! "$home" =~ $networks ]]; then
    say 'HOME_NET is not a network or a list of networks, such as 192.168.0.0/16 or [10.0.0.0/8,192.168.0.0/16]'
    exit 1
  fi
  arguments+=(--set "vars.address-groups.HOME_NET=$home")
fi

# The two files the Wazuh agent reads are there from the first start, before the rules are fetched
# and loaded: that agent starts beside this container and looks for them then.
for file in eve.json fast.log; do
  : >> "$logs/$file"
done

# How the logs are kept, in the earlier stack's settings and with its values where .env has none.
# A value that is no number is not taken, and the log says which one stands in.
keep=${LOGROTATE_KEEP_DAYS:-14}
size=${LOGROTATE_MAX_SIZE:-500M}
every=${LOGROTATE_INTERVAL:-3600}
if [[ ! "$keep" =~ ^[0-9]{1,4}$ ]]; then
  say 'LOGROTATE_KEEP_DAYS is not a number: 14 logs are kept'
  keep=14
fi
if [[ ! "$size" =~ ^[0-9]{1,9}[kMG]?$ ]]; then
  say 'LOGROTATE_MAX_SIZE is not a size such as 500M: a log is rotated at 500M'
  size=500M
fi
if [[ ! "$every" =~ ^[1-9][0-9]{1,5}$ ]] || ((every < 60)); then
  say 'LOGROTATE_INTERVAL is not a number of seconds from 60 up: the logs are looked at every hour'
  every=3600
fi
# A log is rotated once a day, or sooner at that size, by copying it and emptying it where it is,
# as in the earlier stack: Suricata and the Wazuh agent keep the file they have open. logrotate
# works as the suricata user, who owns the logs, and reads a file of root's alone, so that file is
# outside the volumes, which the image's entry point hands to that user.
cat > "$rotation" <<EOF
$logs/*.log $logs/*.json {
    su suricata suricata
    daily
    maxsize $size
    rotate $keep
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
}
EOF
chmod 600 "$rotation"

# The rules, ET Open unless the volume names other sources, as suricata-update fetches them. It is
# not asked to test them with a second Suricata, which would take the memory of the first again.
# It is asked to fail where a download fails. Left to itself on a host that cannot reach the rules,
# it writes the few rules that came with the image as if they were all of them and says it
# succeeded, and nothing would ask again before the next day.
update() {
  suricata-update --suricata-conf "$configuration" --no-test --fail "$@"
}
if [[ ! -s "$rules" ]]; then
  say 'no rules yet: fetching them'
  if ! update --no-reload; then
    say 'the rules could not be fetched: Suricata starts without them, and they are asked for again at each look at the logs'
  fi
fi

# Beside Suricata from here on: the logs at each interval, and the rules once a day, or at each
# interval for as long as there are none or the day's update failed. Where the rules changed,
# suricata-update has the running Suricata load them.
maintain() {
  local waited=0
  while sleep "$every"; do
    logrotate --state "$rotated" "$rotation" || say 'logrotate failed'
    waited=$((waited + every))
    if [[ ! -s "$rules" ]] || ((waited >= 86400)); then
      if update --reload-command 'suricatasc -c reload-rules'; then
        waited=0
      else
        say 'the rules could not be fetched: asking again at the next look at the logs'
      fi
    fi
  done
}
maintain &

exec /docker-entrypoint.sh "${arguments[@]}"
