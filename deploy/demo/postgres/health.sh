#!/bin/sh
# PostgreSQL readiness is independent of optional cgroup v2 telemetry.
dir=/run/demo-pressure
pg_isready -U demo_owner -d demo || {
    status=$?
    rm -f "$dir/sample"
    exit "$status"
}

pressure() {
    read -r kind avg rest < "/sys/fs/cgroup/$1.pressure" || return 1
    [ "$kind" = some ] || return 1
    case "$avg" in
        avg10=?*) printf '%s' "${avg#avg10=}" ;;
        *) return 1 ;;
    esac
}

publish() {
    [ "$(cat /proc/self/cgroup)" = "0::/" ] || return 1
    timestamp=$(date +%s) || return 1
    cpu=$(pressure cpu) || return 1
    disk=$(pressure io) || return 1
    tmp=$(mktemp "$dir/.sample.XXXXXX") || return 1
    trap 'rm -f "$tmp"' EXIT
    printf '%s %s %s\n' "$timestamp" "$cpu" "$disk" > "$tmp" &&
        chmod 0644 "$tmp" &&
        mv -f "$tmp" "$dir/sample"
}

publish 2>/dev/null || rm -f "$dir/sample" 2>/dev/null
exit 0
