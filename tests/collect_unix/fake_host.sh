# Test harness for collect_unix.sh on any computer with a POSIX shell.
#
#   sh fake_host.sh /path/to/collect_unix.sh [script arguments...]
#
# Loads the real collector's functions, replaces the commands it runs (uname, id, date, journalctl, log,
# ps, readlink) with stand-ins that serve fixed answers from the folder named by $CINDERTRACE_FAKE_HOST,
# then runs the collector's own main function unchanged. A shell function wins over a program of the
# same name, so the collector's code paths are the ones that run on a real computer.
#
# The folder holds: uname, hostname, uid, groups, now, offset (one value each); users ("UID NAME" lines);
# journal.jsonl, unified.ndjson, ps, names, images (the commands' outputs); have-<program> (an empty file
# for each program that exists); optional journal.exit / log.exit (an exit status) and journal.sleep.
# journalctl.args and log.args are written with the arguments each was given.
# $CINDERTRACE_AWK, when set, is the awk to use instead of the system's.

FAKE=$CINDERTRACE_FAKE_HOST
CINDERTRACE_COLLECT_LIBRARY=1
collector=$1
shift
. "$collector"

if [ -n "${CINDERTRACE_AWK:-}" ]; then
    awk() { "$CINDERTRACE_AWK" "$@"; }
fi

uname() {
    case $1 in
        -s) cat "$FAKE/uname" ;;
        -n) cat "$FAKE/hostname" ;;
        -r) printf '6.1.0-test\n' ;;
    esac
}

id() {
    case $1 in
        -u) cat "$FAKE/uid" ;;
        -Gn) cat "$FAKE/groups" ;;
        -nu) while IFS=' ' read -r _u _n; do [ "$_u" = "$2" ] && { printf '%s\n' "$_n"; return 0; }; done < "$FAKE/users"
             return 1 ;;
    esac
}

date() {
    case $1 in
        -u) cat "$FAKE/now" ;;
        +%z) cat "$FAKE/offset" ;;
    esac
}

have() {
    [ -e "$FAKE/have-$1" ]
}

journalctl() {
    printf '%s\n' "$@" > "$FAKE/journalctl.args"
    _lines=
    for _arg in "$@"; do
        case $_arg in --lines) _lines=next ;; *) [ "$_lines" = next ] && _lines=$_arg ;; esac
    done
    [ -e "$FAKE/journal.sleep" ] && sleep 30
    [ -e "$FAKE/journal.jsonl" ] && tail -n "$_lines" "$FAKE/journal.jsonl"
    return "$(cat "$FAKE/journal.exit" 2>/dev/null || echo 0)"
}

log() {
    printf '%s\n' "$@" > "$FAKE/log.args"
    [ -e "$FAKE/unified.ndjson" ] && cat "$FAKE/unified.ndjson"
    return "$(cat "$FAKE/log.exit" 2>/dev/null || echo 0)"
}

ps() {
    for _last in "$@"; do :; done
    case $_last in
        args=) cat "$FAKE/ps" ;;
        comm=) cat "$FAKE/names" ;;
        uid=) while IFS=' ' read -r _p _pp _u _rest; do printf '  %s\n' "$_u"; done < "$FAKE/ps" ;;
        pid=) while IFS=' ' read -r _p _rest; do printf '%5s\n' "$_p"; done < "$FAKE/ps" ;;
    esac
}

readlink() {
    _pid=${1#/proc/}
    _pid=${_pid%/exe}
    while IFS=' ' read -r _p _image; do
        [ "$_p" = "$_pid" ] && { printf '%s\n' "$_image"; return 0; }
    done < "$FAKE/images"
    return 1
}

main "$@"
