#!/bin/bash

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TRACER_PY="$SCRIPT_DIR/tracer.py"

if [ "$EUID" -ne 0 ]; then
    echo "Requiring root privileges, restarting with sudo..."
    exec sudo "$0" "$@"
fi

echo "Starting Linux System Audit Tool Agent..."
echo "Monitoring openat and execve syscalls..."
echo "Data will be sent to Redis Stream: audit_events"
echo "Press Ctrl+C to stop"
echo "================================================"

python3 "$TRACER_PY"
