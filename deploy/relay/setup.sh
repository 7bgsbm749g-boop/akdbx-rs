#!/usr/bin/env bash
# Install or update the akdbx relay on a systemd host. Safe to run again.
#
#   sudo deploy/relay/setup.sh                  install or update; do not start
#   sudo deploy/relay/setup.sh --start          also enable and (re)start the service
#   sudo deploy/relay/setup.sh --program FILE   install this program
#                                               (default target/release/akdbx-relay)
#
# It does not change Caddy, DNS or the firewall. See deploy/relay/DEPLOY.md.
# The control API is served by the relay itself on port 443 for
# relay.akdbx.link (DNS only); Caddy serves only the landing page.
set -euo pipefail

DEPLOY=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PROGRAM=$DEPLOY/../../target/release/akdbx-relay
START=0
while [[ $# -gt 0 ]]; do
	case "$1" in
	--start) START=1 ;;
	--program)
		[[ $# -ge 2 ]] || {
			echo "--program needs a file" >&2
			exit 2
		}
		PROGRAM=$2
		shift
		;;
	-h | --help)
		sed -n '2,11p' "$0"
		exit 0
		;;
	*)
		echo "unknown argument: $1" >&2
		exit 2
		;;
	esac
	shift
done

if [[ $(id -u) -ne 0 ]]; then
	echo "run as root (sudo)" >&2
	exit 1
fi
if [[ ! -f $PROGRAM ]]; then
	echo "$PROGRAM is missing; build it first: cargo build --release --locked -p akdbx-relay" >&2
	exit 1
fi

BIN=/opt/akdbx-relay/bin
ETC=/etc/akdbx-relay
WWW=/var/www/akdbx.link
UNIT=/etc/systemd/system/akdbx-relay.service

# 1. Service account (no login shell, no home files).
if ! id akdbx-relay >/dev/null 2>&1; then
	useradd --system --user-group --home-dir /var/lib/akdbx-relay --no-create-home \
		--shell /usr/sbin/nologin akdbx-relay
	echo "created system user akdbx-relay"
fi

# 2. Settings: create from the example once; never overwrite.
install -d -m 0700 -o root -g root "$ETC"
if [[ ! -e $ETC/relay.env ]]; then
	install -m 0600 -o root -g root "$DEPLOY/relay.env.example" "$ETC/relay.env"
	echo "created $ETC/relay.env: set the Cloudflare token and zone id"
else
	chmod 0600 "$ETC/relay.env"
	chown root:root "$ETC/relay.env"
fi
# The relay refuses the settings of an API behind Caddy and Cloudflare. Say
# what to do instead.
for old in AKDBX_RELAY_CONTROL_HOST AKDBX_RELAY_CONTROL_PORT AKDBX_RELAY_TRUSTED_PROXY_IPS; do
	if grep -qE "^[[:space:]]*${old}=" "$ETC/relay.env"; then
		echo "$ETC/relay.env sets $old, which this version no longer supports." >&2
		echo "Remove it (see deploy/relay/relay.env.example: AKDBX_RELAY_HEALTH_HOST/PORT, CONTROL_HOSTNAME)." >&2
		exit 1
	fi
done

# 3. Program, owned by root. The new one must run here and accept the
#    settings before it replaces the installed one, which stays beside it.
install -d -m 0755 "$BIN"
install -m 0755 -o root -g root "$PROGRAM" "$BIN/akdbx-relay.new"
"$BIN/akdbx-relay.new" --version
"$BIN/akdbx-relay.new" --env-file "$ETC/relay.env" --check-config
if [[ -e $BIN/akdbx-relay ]] && ! cmp -s "$BIN/akdbx-relay" "$BIN/akdbx-relay.new"; then
	cp -p "$BIN/akdbx-relay" "$BIN/akdbx-relay.previous"
fi
mv -f "$BIN/akdbx-relay.new" "$BIN/akdbx-relay"

# 4. State directory (systemd also creates it through StateDirectory=). It
#    holds the SQLite state, the ACME account key and the relay's own control
#    TLS key and certificate, all 0600.
install -d -m 0700 -o akdbx-relay -g akdbx-relay /var/lib/akdbx-relay

# 5. Landing page for Caddy (the only thing Caddy serves for akdbx.link).
install -d -m 0755 "$WWW"
install -m 0644 "$DEPLOY/www/index.html" "$WWW/index.html"

# 6. systemd unit.
if ! cmp -s "$DEPLOY/akdbx-relay.service" "$UNIT"; then
	install -m 0644 "$DEPLOY/akdbx-relay.service" "$UNIT"
	systemctl daemon-reload
	echo "installed $UNIT"
fi

if [[ $START -eq 1 ]]; then
	systemctl enable akdbx-relay.service
	systemctl restart akdbx-relay.service
	systemctl --no-pager --lines=5 status akdbx-relay.service || true
else
	echo "not started; run with --start, or: systemctl enable --now akdbx-relay"
fi
