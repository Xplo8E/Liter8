#!/bin/sh
set -eu

if [ ! -x /usr/local/bin/l8reboot ]; then
    echo "l8reboot: /usr/local/bin/l8reboot not found (run fw provision first)" >&2
    exit 127
fi

exec /usr/local/bin/l8reboot "$@"
