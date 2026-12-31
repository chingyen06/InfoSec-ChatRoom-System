#!/bin/bash
set -Eeuo pipefail

mode="${1:-ui}"
case "$mode" in ui|demo|test) ;; *) echo 'Expected ui, demo, or test' >&2; exit 2 ;; esac

pids=()
cleanup() {
    trap - EXIT TERM INT
    if ((${#pids[@]})); then
        kill "${pids[@]}" 2>/dev/null || true
        wait "${pids[@]}" 2>/dev/null || true
    fi
}
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT

if [[ "$mode" == ui && "${CHAT_CLIENT_DESKTOP_TLS:-0}" == 1 ]]; then
    python -m client.container.desktop_preflight
fi

Xvfb "$DISPLAY" -screen 0 1280x900x24 -nolisten tcp -noreset &
pids+=("$!")
for attempt in {1..100}; do
    if xdpyinfo -display "$DISPLAY" >/dev/null 2>&1; then break; fi
    if ! kill -0 "${pids[0]}" 2>/dev/null; then echo 'Virtual display failed' >&2; exit 1; fi
    sleep .1
done
xdpyinfo -display "$DISPLAY" >/dev/null

# This Xvfb desktop has no display manager: initialize selections immediately.
X11VNC_AVOID_WINDOWS=never x11vnc -display "$DISPLAY" -rfbport 5900 -localhost -forever -shared -nopw -quiet -noprimary -nosetprimary &
pids+=("$!")
websockify --web=/usr/share/novnc/ --auth-plugin=websockify.auth_plugins.ExpectOrigin \
    --auth-source="$M2_DESKTOP_ORIGINS" 0.0.0.0:6080 127.0.0.1:5900 &
pids+=("$!")
if [[ "$mode" == test ]]; then
    python -m client.container.verify &
    test_pid=$!
    pids+=("$test_pid")
    wait "$test_pid"
    exit $?
fi

if [[ "$mode" == demo ]]; then
    python -m client.ui --demo &
else
    python -m client.ui &
fi
pids+=("$!")

# Exit when any essential process stops; the trap terminates its siblings.
status=0
wait -n "${pids[@]}" || status=$?
exit "$status"
