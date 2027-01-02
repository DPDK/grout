# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2024 Robin Jarry

set -e -o pipefail
trap '' PIPE
ulimit -c unlimited

here=$(dirname $0)

if [ "${_SMOKE_UNSHARED:-}" != 1 ]; then
	# pass the host netns as fd 3 so we can reference it after unshare
	export _SMOKE_UNSHARED=1
	exec unshare --mount --net -- "$0" "$@" 3</proc/1/ns/net
fi

if [ "${_SMOKE_MOUNTS_DONE:-}" != 1 ]; then
	# prevent any mount events from leaking to the host
	mount --make-rprivate /
	# start with a clean /run/netns, free of any stale host entries
	mkdir -p /run/netns
	mount -t tmpfs tmpfs /run/netns
	# register the host netns so hardware port tests can move devices in/out
	touch /run/netns/host
	mount --bind /proc/self/fd/3 /run/netns/host
	export _SMOKE_MOUNTS_DONE=1
fi

if [ "${GDB:-false}" = true ]; then
	export INTERACTIVE=true
fi

if [ "${INTERACTIVE:-false}" = true ] && [ -z "${SMOKE_TMUX_SOCK:-}" ]; then
	export SMOKE_TMUX_SOCK="grout-smoke-$$"
	exec tmux -L "$SMOKE_TMUX_SOCK" new-session -n test "$0" "$@"
fi

ip link set lo up
sysctl -qw net.ipv4.conf.all.rp_filter=1
sysctl -qw net.ipv4.conf.default.rp_filter=1

: "${test_frr:=false}"

: "${run_frr:=true}"

if [ -S "$GROUT_SOCK_PATH" ]; then
	run_grout=false
else
	run_grout=true
fi

: "${use_hardware_ports:=false}"
# Usage example
# export NET_INTERFACES="eno12399v1 eno12409v1"
# export VFIO_PCI_PORTS="0000:8a:01.0 0000:8a:11.0"
if [ -n "$NET_INTERFACES" ] && [ -n "$VFIO_PCI_PORTS" ]; then
	net_interfaces=($NET_INTERFACES)
        vfio_pci_ports=($VFIO_PCI_PORTS)
        if [ "${#net_interfaces[@]}" -ne "${#vfio_pci_ports[@]}" ]; then
		echo "error: NET_INTERFACES and VFIO_PCI_PORTS must have equal length" >&2
                exit 1
	fi
	use_hardware_ports=true
fi

pause_for_debug() {
	if [ "${INTERACTIVE:-false}" = true ]; then
		if [ "$status" -ne 0 ]; then
			echo "Test FAILED (status=$status)." >/dev/tty
		else
			echo "Test PASSED." >/dev/tty
		fi
		echo "Debug windows are available. Press Enter to cleanup..." >/dev/tty
		read -r </dev/tty
		return
	fi
	if [ "${status:-0}" -eq 0 ]; then
		return
	fi
	if ! [ "${PAUSE_ON_FAILURE:-false}" = true ]; then
		return
	fi

	echo >/dev/tty
	[ -n "${SMOKE_LOG:-}" ] && [ -f "$SMOKE_LOG" ] && cat "$SMOKE_LOG" >/dev/tty
	echo >/dev/tty
	echo "Test failed. To debug, run:" >/dev/tty
	echo "  grcli -s $GROUT_SOCK_PATH" >/dev/tty
	echo >/dev/tty
	echo "Press Enter to continue cleanup or Ctrl-C to abort..." >/dev/tty
	read -r </dev/tty
}

kill_wait() {
	local spec="$1"
	local seconds="$2"
	local gc pid cmd ret

	case "$spec" in
	%*)
		pid=$(jobs -p "$spec")
		;;
	*)
		pid="$spec"
		;;
	esac

	cmd=$(ps -o comm= "$pid")

	echo "Terminating '$cmd' (PID $pid) ..."
	kill -TERM "$pid"

	{
		sleep $seconds &&
		echo "'$cmd' didn't terminate after $seconds seconds, force killing it" &&
		kill -KILL "$pid"
	} &
	gc=$!

	wait "$pid"
	ret=$?

	kill -KILL "$gc" 2>/dev/null && wait "$gc" 2>/dev/null || true

	return $ret
}

stop_grout() {
	for name in "${tmux_windows[@]}"; do
		tmux kill-window -t "$name"
	done

	set +x

	kill_wait %?grcli 10

	if [ "$run_grout" = false ]; then
		return
	fi

	kill_wait "$grout_pid" 30
	local ret="$?"

	if [ "${GDB:-false}" = true ]; then
		tmux kill-window -t gdb
	fi

	kill -9 "$grout_log_pid" "$grout_err_pid" \
		"$grcli_events_pid" "$grcli_events_log_pid" 2>/dev/null || true

	if [ "$ret" -ne 0 ]; then
		status="$ret"
		if [ "$ret" -gt 128 ]; then
			local sig=$((ret - 128))
			echo "fail: grout terminated by signal SIG$(kill -l $sig)"
		else
			echo "fail: grout exited with an error status $ret"
		fi >&2
		coredumpctl debug --no-pager -q "$grout_pid" \
			--debugger-arguments="-batch -ex 'thread apply all bt'"
	fi
	set -x
}

cleanup() {
	status="$?"
	set +e

	pause_for_debug

	sh -x $tmp/cleanup

	if [ -n "${frr_logdir:-}" ] &&
		grep -hs 'Received signal [0-9]* at' "$frr_logdir"/*.log >&2; then
		echo "fail: a daemon of frr crashed" >&2
		[ "$status" -ne 0 ] || status=1
	fi

	if socat FILE:/dev/null UNIX-CONNECT:$GROUT_SOCK_PATH 2>/dev/null; then
		# delete interfaces in reverse dependency order
		for type in vlan port bond vxlan ipip ipsec bridge vrf; do
			echo interface show type $type
		done | grcli -j | jq '.[].name' | sed 's/^/interface del /' |
		grcli -x
	fi
	[ -s $tmp/restore_interfaces ] && sh -x $tmp/restore_interfaces

	stop_grout

	rm -rf -- "$tmp"
	exit $status
}

fail() {
	echo "fail: $*" >&2
	return 1
}

require_tools() {
	local tool missing=()
	for tool in "$@"; do
		command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
	done
	if [ "${#missing[@]}" -gt 0 ]; then
		fail "missing required tools: ${missing[*]}"
	fi
}

tmp=$(mktemp -d)
trap cleanup EXIT
# The build directory is optional. When not given on the command line, use a
# local ./build if it exists, otherwise assume the binaries are in $PATH.
builddir=${1-}
if [ -z "$builddir" ] && [ -x "$here/../build/grout" ]; then
	builddir=$(cd "$here/../build" && pwd)
fi
tmux_windows=()

smoke_setenv() {
	export "$1=$2"
	if [ "${INTERACTIVE:-false}" = true ]; then
		tmux set-environment "$1" "$2"
	fi
}

tmux_new_window() {
	local name="$1"
	shift
	tmux new-window -d -n "$name" "$@"
	tmux_windows+=("$name")
}

netns_add() {
	local ns="$1"
	ip netns add "$ns"
	# Skip IPv6 DAD and ignore kernel RA processing in test netns: grout
	# does not perform DAD on its own addresses, and RA-learned default
	# routes would race with the explicit routes set up by each test.
	ip netns exec "$ns" sysctl -wq net.ipv6.conf.all.accept_dad=0
	ip netns exec "$ns" sysctl -wq net.ipv6.conf.default.accept_dad=0
	ip netns exec "$ns" sysctl -wq net.ipv6.conf.all.accept_ra=0
	ip netns exec "$ns" sysctl -wq net.ipv6.conf.default.accept_ra=0
	# Disable reverse-path filtering in test netns: the Linux peers are
	# not under test and some tests (e.g. ECMP) rely on asymmetric paths
	# that strict RPF would drop. New netns inherit the host's default
	# rp_filter, which is strict (1) on some distros.
	ip netns exec "$ns" sysctl -wq net.ipv4.conf.all.rp_filter=0
	ip netns exec "$ns" sysctl -wq net.ipv4.conf.default.rp_filter=0
	cat >> $tmp/cleanup <<EOF
ip netns pids "$ns" | xargs -r kill -TERM 2>/dev/null || true
sleep 0.5
ip netns pids "$ns" | xargs -r kill -KILL 2>/dev/null || true
ip netns del "$ns"
EOF
	ip -n "$ns" link set lo up
	if [ "${INTERACTIVE:-false}" = true ]; then
		tmux_new_window "$ns" ip netns exec "$ns" bash
	fi
}

move_to_netns() {
	local iface="$1"
	local netns="$2"

	ip link set "$iface" netns "$netns"
	ip -n "$netns" link set "$iface" up

	SECONDS=0 # will be automatically incremented by bash
	while ! ip -n "$netns" link show "$iface" | grep -qw LOWER_UP; do
		if [ "$SECONDS" -gt 5 ]; then
			fail "$iface link was not LOWER_UP after 5 seconds"
		fi
		sleep 0.2
	done

	# The datapath tap follows the "x-<grout_port>" naming convention;
	# strip the prefix to derive the control-plane netdev name. Grout
	# brings the CP tap UP asynchronously on GR_EVENT_IFACE_STATUS_UP
	# (ctlplane.c), so we must wait before tests inject traffic that
	# would need CP delivery, otherwise writes to the tap fail with EIO.
	local grout_iface="${iface#x-}"
	if [ "$grout_iface" != "$iface" ]; then
		SECONDS=0
		while ! ip -o link show "$grout_iface" 2>/dev/null \
				| grep -qw 'state UP'; do
			if [ "$SECONDS" -gt 5 ]; then
				fail "grout CP tap $grout_iface was not UP after 5 seconds"
			fi
			sleep 0.2
		done
	fi
}

stable_mac() {
	# Ensure the Linux net device has a different mac address from
	# grout's. This is required to avoid Linux from wrongfully
	# assuming the packets sent by grout originated locally.
	echo "$1" | md5sum | sed -E 's/(..)(..)(..)(..)(..).*/02:\1:\2:\3:\4:\5/'
}

tap_counter=0
port_add() {
	local name="$1"
	shift
        if [ "$use_hardware_ports" = true ]; then
                if [ $tap_counter -ge ${#net_interfaces[@]} ]; then
			fail "Can not create port. No more hardware ports available."
		fi
		ip -n host link set "${net_interfaces[$tap_counter]}" netns $$
		ip link set "${net_interfaces[$tap_counter]}" name "x-$name"
                # When test fails prematurely due to insufficient number of ports
                # we need to return them back to default namespace and wait a little
                # before proceeding to ensure reliable execution
		echo "ip link set x-$name netns host || :" >> $tmp/restore_interfaces
		echo "sleep 1" >> $tmp/restore_interfaces
		# When a namespace is deleted while a renamed kernel interface
		# is inside it an 'altname' property with the interface original
		# name is created. This causes an error on attempt to restore
		# the original name. So we need to clear this 'altname' first.
		echo "ip -n host link property del dev x-$name altname ${net_interfaces[$tap_counter]} || :" >> $tmp/restore_interfaces
		echo "ip -n host link set x-$name name ${net_interfaces[$tap_counter]} || :" >> $tmp/restore_interfaces
		grcli interface add port "$name" devargs "${vfio_pci_ports[$tap_counter]}" "$@"
	else
		grcli interface add port "$name" devargs "net_tap$tap_counter,iface=x-$name" "$@"
		local mac=$(stable_mac "$name")
		ip link set "x-$name" address "$mac"
	fi
	tap_counter=$((tap_counter + 1))
}

llocal_addr() {
	grcli -j address show iface "$1" | jq -r '.[].address' |
		sed -En 's#(fe80:.*)/.*#\1#p'
}

# Wait until a given IP(v6) address is assigned on a kernel interface.
wait_kernel_addr() {
	set +x
	trap 'set -x' RETURN

	local addr="$1"
	local dev="$2"

	SECONDS=0
	while ! ip addr show dev "$dev" to "$addr" | grep .; do
		if [ "$SECONDS" -gt 10 ]; then
			grcli address show iface "$dev"
			ip addr show dev "$dev"
			fail "address $addr not available on $dev after 10 seconds"
		fi
		sleep 0.1
	done
}

# Wait until TCP and/or UDP listeners are ready on the given ports.
# Usage: wait_listeners [--netns NS] PORT [PORT...]
wait_listeners() {
	set +x
	trap 'set -x' RETURN

	local ns_cmd=""
	if [ "$1" = "--netns" ]; then
		ns_cmd="ip netns exec $2"
		shift 2
	fi
	local port

	SECONDS=0
	for port in "$@"; do
		while ! $ns_cmd ss -tulnH sport = :"$port" | grep .; do
			if [ "$SECONDS" -gt 10 ]; then
				$ns_cmd ss -tuln
				fail "listener on port $port not ready after 10 seconds"
			fi
			sleep 0.1
		done
	done
}

# Matching packets by their dissected fields instead of tcpdump's text output.
pktcheck="$(cd "$here" && pwd)/pktcheck.py"

declare -A __sniff_pids

# Start a background pktcheck.py sniffer in a network namespace and return
# only once the capture is active, so that no packet can be missed by a test
# that starts emitting traffic right after.
# Usage: start_sniff NAME NETNS IFACE [PKTCHECK OPTIONS...]
start_sniff() {
	local name="$1" netns="$2" iface="$3"
	shift 3

	rm -f "$tmp/$name.ready"
	ip netns exec "$netns" "$pktcheck" sniff "$iface" \
		--ready "$tmp/$name.ready" "$@" > "$tmp/$name.log" 2>&1 &
	__sniff_pids[$name]=$!

	SECONDS=0
	while ! [ -e "$tmp/$name.ready" ]; do
		if [ "$SECONDS" -gt 10 ]; then
			cat "$tmp/$name.log"
			fail "sniffer '$name' did not start after 10 seconds"
		fi
		sleep 0.1
	done
}

# Wait for a sniffer started by start_sniff, print what it captured and return
# its exit status: zero when the expected packets were seen.
wait_sniff() {
	local name="$1" ret=0

	wait "${__sniff_pids[$name]}" || ret=$?
	unset "__sniff_pids[$name]"
	cat "$tmp/$name.log"

	return $ret
}

if [ "$run_grout" = true ]; then
	smoke_setenv GROUT_SOCK_PATH "$tmp/grout.sock"
	smoke_setenv GROUT_OVERRIDE_DEFAULT_ROUTE true
	smoke_setenv GROUT_OVERRIDE_RP_FILTER true
fi
if [ -n "${builddir}" ]; then
	smoke_setenv PATH "$builddir:$PATH"
fi
smoke_setenv PATH "$here/../cli:$PATH"

require_tools grout grcli jq socat taskset ss md5sum tcpdump arping ndisc6 python3
python3 -c "import scapy" || fail "missing required python module: scapy"

grout_extra_options=""
if [ "$test_frr" = true ] && [ "$run_frr" = true ]; then
	grout_extra_options+="-m 0666"
fi
if [ "${adaptive_irq:-false}" = true ]; then
	grout_extra_options+=" -a"
fi

cat >> $tmp/cleanup <<EOF
echo ================== CLEANUP ==================
grcli stats show software
grcli trace show count 50
EOF

if [ -t 1 ]; then
	# print bash xtrace in cyan
	exec 9> >(awk '{print "\033[36m" $0 "\033[0m"}')
	export BASH_XTRACEFD=9
	export PS4='+ '
fi

echo "INTERACTIVE=${INTERACTIVE:-false} GDB=${GDB:-false} PAUSE_ON_FAILURE=${PAUSE_ON_FAILURE:-false}"

grout_pid=
grout_log_pid=
grout_err_pid=
grcli_events_pid=
grcli_events_log_pid=

set -x

_start_grout() {
	$local_grout_cmd >$tmp/grout.log 2>$tmp/grout.err &
	grout_pid=$!

	if [ -t 1 ]; then
		# print grout logs in blue (stderr in bold red)
		tail -f $tmp/grout.log > >(awk '{print "\033[34m" $0 "\033[0m"}') &
		grout_log_pid=$!
		tail -f  $tmp/grout.err > >(awk '{print "\033[1;31m" $0 "\033[0m"}') >&2 &
		grout_err_pid=$!
	else
		tail -f $tmp/grout.log &
		grout_log_pid=$!
		tail -f $tmp/grout.err >&2 &
		grout_err_pid=$!
	fi
}

_wait_grout_started() {
	SECONDS=0
	while ! socat FILE:/dev/null UNIX-CONNECT:$GROUT_SOCK_PATH 2>/dev/null; do
		if [ "$SECONDS" -gt 30 ]; then
			gdb -p "$grout_pid" -batch -ex 'thread apply all bt' grout
			fail "grout took more than 30s to start"
		fi
		kill -0 "$grout_pid"
		sleep 1
	done
}

if [ "$run_grout" = true ]; then
	smoke_setenv ASAN_OPTIONS disable_coredump=0
	smoke_setenv LSAN_OPTIONS suppressions=$(realpath $here/lsan.supp)
	if [ "$use_hardware_ports" = false ]; then
		grout_extra_options+=" -t"
		smoke_setenv GROUT_MAX_IFACES 64
		smoke_setenv GROUT_MEMPOOL_CHUNK_SIZE 2047
		smoke_setenv GROUT_MAX_NEXTHOPS ${grout_max_nexthops:-128}
		smoke_setenv GROUT_MAX_ROUTES ${grout_max_routes:-128}
		smoke_setenv GROUT_MAX_FDB_ENTRIES 128
		smoke_setenv GROUT_MAX_CONNTRACKS 32
		smoke_setenv GROUT_PORT_QUEUE_SIZE ${grout_port_queue_size:-32}
		smoke_setenv GROUT_CP_MEMPOOL_SIZE 32
	fi

	: "${grout_max_mtu:-""}"
	if [[ -n "$grout_max_mtu" ]] ; then
		grout_extra_options+=" -u $grout_max_mtu"
	fi

	: "${grout_memory:-""}"
	if [[ -n "$grout_memory" ]] ; then
		grout_extra_options+=" -- -m $grout_memory"
	fi

	# try to spread load on all CPUs
	cpu="$(($RANDOM % ($(nproc) - 1)))"
	affinity="$cpu,$((cpu+1))"
	local_grout_cmd="taskset -c $affinity grout $grout_extra_options"
	if [ "${GDB:-false}" = true ]; then
		tmux new-window -d -n gdb gdb \
			-ex 'handle SIGTERM nostop print pass' \
			--args $local_grout_cmd
	else
		_start_grout
	fi
fi
if [ "${GDB:-false}" = true ]; then
	echo "Waiting for gdb start. Switch to the grout window and configure breakpoints."
	socat FILE:/dev/null UNIX-CONNECT:$GROUT_SOCK_PATH,forever
	gdb_pid=$(tmux list-windows -F '#{window_name} #{pane_pid}' | awk '/gdb/{print $2}')
	grout_pid=$(pgrep -P $gdb_pid | head -n1)
else
	_wait_grout_started
fi

smoke_setenv GROUT_PAGER ""

case "$grout_verbose_level" in
0)
	;;
1)
	grcli log level set grout*:info
	;;
*)
	grcli log level set grout*:debug
	;;
esac

if [ "${trace_enable:-true}" = true ]; then
	grcli log packets enable
	grcli trace enable all
fi

# Truncates events.log and resets __event_mark so wait_event reads
# from the new line 1 onwards.
_start_events_stream() {
	__event_mark=0

	if [ "${follow_events:-true}" = false ]; then
		touch $tmp/events.log
		return
	fi

	local end level wait_subscribe=false

	# Only the daemon we spawned ourselves writes to $tmp/grout.log. When
	# connecting to an already running daemon (run_grout=false) or running
	# under gdb, the file does not exist and subscription readiness cannot be
	# detected from it.
	if [ -f "$tmp/grout.log" ]; then
		wait_subscribe=true
		end=$(wc -l < $tmp/grout.log)
		level=$(grcli -j log level show | jq -re '.[] | select(.name == "grout.api") .level')

		# Enable api debug logs so we can detect when grcli has subscribed.
		# The stream is started in the background and racing with interface
		# creation: if we returned before the subscription is active, the
		# first iface add events would be missed and never resolved.
		grcli log level set grout.api:debug
	fi

	grcli events > $tmp/events.log &
	grcli_events_pid=$!

	if [ "${follow_events:-true}" = true ]; then
		if [ -t 1 ]; then
			# print events in yellow
			tail -f $tmp/events.log > >(awk '{print "\033[33m" $0 "\033[0m"}') &
			grcli_events_log_pid=$!
		else
			tail -f $tmp/events.log &
			grcli_events_log_pid=$!
		fi
	fi

	if [ "$wait_subscribe" = false ]; then
		return
	fi

	# Wait until the daemon logs our own subscription before returning so
	# that no interface event is missed.
	{ tail -f -n +$((end + 1)) $tmp/grout.log || : ; } |
		timeout 10 grep -qE "pid=$grcli_events_pid\>.*GR_EVENT_SUBSCRIBE.*Success" ||
		fail "timeout after 10s waiting for grcli events"

	grcli log level set grout.api:$level
}

_start_events_stream

# SIGKILL the running grout, respawn it with the same command, wait for
# its socket, and respawn the grcli events stream (the previous one died
# with grout). The events log is truncated and the mark is reset by
# _start_events_stream, so the caller can directly use wait_event after.
restart_grout() {
	kill -9 "$grout_pid" \
		"$grout_log_pid" "$grout_err_pid" \
		"$grcli_events_pid" "$grcli_events_log_pid" || true
	SECONDS=0
	while kill -0 "$grout_pid" 2>/dev/null; do
		[ "$SECONDS" -gt 5 ] && fail "grout still alive after SIGKILL"
		sleep 0.1
	done

	_start_grout

	_wait_grout_started

	_start_events_stream
}

__event_mark=0
mark_events() {
	__event_mark=$(wc -l < $tmp/events.log)
}

wait_event() {
	local count=1
	local timeout=5
	local OPTIND=1
	while getopts "c:t:" opt; do
		case $opt in
		c) count="$OPTARG" ;;
		t) timeout="$OPTARG" ;;
		*) echo "error: invalid arguments" >&2; return 1 ;;
		esac
	done
	shift $((OPTIND - 1))
	local pattern="$1"
	{ tail -f -n +$((__event_mark + 1)) $tmp/events.log || : ; } | \
		timeout $timeout grep -m "$count" -E "$pattern" >/dev/null || \
		fail "timeout after ${timeout}s waiting for event: '$pattern'"
}

if [ "${INTERACTIVE:-false}" = true ]; then
	tmux_new_window grcli grcli
fi
