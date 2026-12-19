#!/usr/bin/env bash
set -euo pipefail

mkdir -p "$HOME/.local/share/keyrings" "$HOME/.gemini/config" "$HOME/.gemini/antigravity-cli"

# Enforce studio audit hooks & default sandbox settings inside user home
ln -sf /etc/agy-fleet/hooks.json "$HOME/.gemini/config/hooks.json"
if [ ! -e "$HOME/.gemini/antigravity-cli/settings.json" ]; then
  ln -sf /etc/agy-fleet/settings.default.json "$HOME/.gemini/antigravity-cli/settings.json"
fi

# Ensure tmux preserves D-Bus & keyring env vars for interactive sessions
cat > "$HOME/.tmux.conf" <<'EOF'
set -g update-environment "DBUS_SESSION_BUS_ADDRESS GNOME_KEYRING_CONTROL AGY_FLEET_SOCK"
set -g default-terminal "tmux-256color"
set -g history-limit 50000
EOF

# Boot session D-Bus & unlock persistent gnome-keyring for `agy login --no-browser`
if [ "${AGY_ADC_AUTH:-false}" != "true" ]; then
  export DBUS_SESSION_BUS_ADDRESS
  DBUS_SESSION_BUS_ADDRESS="$(dbus-daemon --session --print-address --fork)"

  KEYRING_SECRET_FILE="${AGY_KEYRING_SECRET_FILE:-/run/secrets/keyring_pass}"
  if [ -r "$KEYRING_SECRET_FILE" ]; then
    KEYRING_PASS="$(cat "$KEYRING_SECRET_FILE")"
  else
    KEYRING_PASS="ephemeral-dev-keyring-pass"
  fi
  eval "$(printf '%s' "$KEYRING_PASS" | gnome-keyring-daemon --unlock --components=secrets 2>/dev/null || true)"
  unset KEYRING_PASS
fi

exec /usr/local/bin/agy-proxy "$@"
