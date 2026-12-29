#!/bin/bash
# Keep the signed CLI in the macOS GUI login session. Only paths go into the plist.
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

if [[ $(uname -s) != Darwin || $EUID == 0 ]]; then
  echo 'Run this as the signed-in macOS user, without sudo.' >&2
  exit 1
fi

root="$(cd -P "$(dirname "$0")/.." && pwd)"
binary="$root/bin/codex"
label=local.codex-fork.login-proxy
domain="gui/$EUID"
agents="$HOME/Library/LaunchAgents"
plist="$agents/$label.plist"
case "${1:-}" in
  status)
    exec "$binary" proxy agent-status
    ;;
  uninstall)
    if launchctl print "$domain/$label" >/dev/null 2>&1; then
      launchctl bootout "$domain/$label"
    fi
    rm -f "$plist"
    echo 'Removed the login agent. The proxy is still in Keychain.'
    exit 0
    ;;
  install) ;;
  *) echo "Usage: $0 install|status|uninstall" >&2; exit 2 ;;
esac

home="$(cd -P "${CODEX_HOME:-$HOME/.codex}" && pwd)"
if [[ -n "${CODEX_FORK_CONFIG:-}" && "$CODEX_FORK_CONFIG" != "$home/config.toml" ]]; then
  echo 'The login agent uses CODEX_HOME/config.toml.' >&2
  exit 1
fi
if [[ "$root" == /Volumes/* && ! -w "$root" ]]; then
  echo 'Copy the entire CLI folder off the disk image before installing.' >&2
  exit 1
fi
codesign --verify --strict "$binary"
launchctl print "$domain" >/dev/null
mkdir -p "$agents"
stage="$(mktemp -d "$agents/.codex-login.XXXXXXXX")"
trap 'rm -f "$stage/new" "$stage/previous"; rmdir "$stage"' EXIT

cat > "$stage/new" <<'JSON'
{
  "ProgramArguments": [],
  "EnvironmentVariables": {},
  "LimitLoadToSessionType": "Aqua",
  "KeepAlive": true,
  "ThrottleInterval": 10,
  "ProcessType": "Background"
}
JSON
plutil -convert xml1 "$stage/new"
plutil -insert Label -string "$label" "$stage/new"
plutil -insert ProgramArguments.0 -string "$binary" "$stage/new"
plutil -insert ProgramArguments.1 -string proxy "$stage/new"
plutil -insert ProgramArguments.2 -string login-agent "$stage/new"
plutil -insert EnvironmentVariables.CODEX_HOME -string "$home" "$stage/new"
plutil -lint -s "$stage/new"

if [[ -f "$plist" ]]; then
  cp "$plist" "$stage/previous"
fi
if launchctl print "$domain/$label" >/dev/null 2>&1; then
  launchctl bootout "$domain/$label"
fi
mv "$stage/new" "$plist"
if launchctl bootstrap "$domain" "$plist"; then
  for attempt in {1..10}; do
    if [[ -S "$home/login-proxy/v1.sock" ]] && "$binary" proxy agent-status; then
      exit 0
    fi
    sleep 1
  done
  launchctl bootout "$domain/$label" || true
fi
rm -f "$plist"
if [[ -f "$stage/previous" ]]; then
  mv "$stage/previous" "$plist"
  launchctl bootstrap "$domain" "$plist"
fi
echo 'The login agent could not start. Check the proxy from your macOS desktop.' >&2
exit 1
