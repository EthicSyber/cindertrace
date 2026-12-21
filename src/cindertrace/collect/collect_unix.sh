#!/bin/sh
# collect_unix.sh: reads logs and running processes on this Linux or macOS computer and writes them
# as JSON lines.
#
# `cindertrace collect linux` and `cindertrace collect macos` run this script; you can also run it by
# hand to see what it does. It only reads. It writes no file, changes no setting, installs nothing and
# runs nothing except the reading commands named below, each with a fixed list of arguments:
#
#   journal        journalctl --output=json --no-pager --quiet --since ... --lines ...   (Linux)
#   file:PATH      tail -n ... PATH   (Linux syslog text files, such as /var/log/auth.log)
#   unified_log    log show --style ndjson --start ...   (macOS)
#   processes      ps, with id to name the accounts and readlink /proc/PID/exe for the image (Linux)
#
# Every argument is checked here, again, after cindertrace checked it. The output is one JSON object
# per line, and every line of a reading command's output is wrapped as an escaped string, so nothing a
# log message or a command line holds can look like one of these records:
#
#   {"kind":"start","protocol":1,"os":"linux","hostname":"web-01",...,"sections":["journal","processes",...]}
#   {"kind":"section_start","section":"journal"}
#   {"kind":"line","section":"journal","n":1,"text":"{\"MESSAGE\":\"...\",...}"}
#   {"kind":"section_lines","section":"journal","lines":1,"seen":1}
#   {"kind":"section_end","section":"journal","status":"ok","exit":0,"message":""}
#   ...                                                     then the next section
#   {"kind":"end","sections":2}                             the last line: the run finished
#
# "n" counts the lines of a section from 1, so a lost line shows. A section keeps the newest
# --max-entries lines; "seen" is how many the command printed (more than "lines" means older ones
# were left out). A section's status is ok, limited (journal: this account sees only its own
# entries), not_found, access_denied or failed; the other sections are still read. A bad argument
# prints one {"kind":"error","code":"bad_request",...} line and exits with 2; a different operating
# system gives "code":"unsupported" and exit code 1.
#
# Options:
#   --os linux|macos          the system this run expects (required)
#   --source NAME             logs, journal, syslog_files, unified_log or processes; repeat for more
#                             (logs means the journal on Linux, or the text files when there is no
#                             journalctl, and the unified log on macOS)
#   --start-utc TIME          read log entries from this UTC time, yyyy-mm-ddTHH:MM:SSZ (required)
#   --max-entries N           the most entries kept per log source, newest first (1 to 100000, default 5000)
#   --unit NAME               journal: only this systemd unit (repeat for more, up to 16)
#   --identifier NAME         journal: only this syslog identifier, such as sshd (up to 16)
#   --priority 0-7            journal: this priority and more severe (3 is err, 4 warning)
#   --file PATH               syslog_files: an absolute path to read (up to 16; default: whichever of
#                             /var/log/syslog, /var/log/messages, /var/log/auth.log, /var/log/secure exist)
#   --subsystem NAME          unified_log: only this subsystem, such as com.apple.xpc.launchd (up to 16)
#   --process NAME            unified_log: only this process name (up to 16)
#   --info, --debug           unified_log: include Info and Debug entries (left out by default)
#
# Example:
#   sh collect_unix.sh --os linux --source logs --source processes --start-utc 2026-12-20T00:00:00Z > host.jsonl
#   cindertrace collect linux --from-file host.jsonl

# No inherited setting changes what runs or how text is read: a fixed PATH, byte-wise C locale, no
# filename expansion, and words split only at newlines (every list below holds one value per line).
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
LC_ALL=C
export LC_ALL
unset CDPATH ENV BASH_ENV
NL='
'
IFS=$NL
set -f
set -u

PROTOCOL=1
MAX_ENTRIES_LIMIT=100000
MAX_PROCESSES=100000
MAX_LIST=16
DEFAULT_FILES="/var/log/syslog${NL}/var/log/messages${NL}/var/log/auth.log${NL}/var/log/secure"

# Wraps each input line as an escaped JSON string, numbers the lines from 1, keeps the newest `max`,
# then reports how many it kept and how many it saw. Backslash, quote and control characters are
# escaped; other bytes pass through as they are (the reader decodes UTF-8).
WRAP_LINES='
function rep(s, from, to,    out, i) {
    out = ""
    while ((i = index(s, from)) > 0) { out = out substr(s, 1, i - 1) to; s = substr(s, i + length(from)) }
    return out s
}
function esc(s,    i) {
    s = rep(s, "\\", "\\\\")
    s = rep(s, "\"", "\\\"")
    if (s ~ /[\001-\037\177]/) {
        for (i = 1; i < 32; i++) if (index(s, ctl[i]) > 0) s = rep(s, ctl[i], sprintf("\\u%04x", i))
        s = rep(s, ctl[127], "\\u007f")
    }
    return s
}
BEGIN { for (i = 1; i < 32; i++) ctl[i] = sprintf("%c", i); ctl[127] = sprintf("%c", 127) }
{ buf[NR % max] = $0 }
END {
    first = NR - max + 1
    if (first < 1) first = 1
    kept = 0
    for (i = first; i <= NR; i++) {
        kept++
        printf "{\"kind\":\"line\",\"section\":\"%s\",\"n\":%d,\"text\":\"%s\"}\n", section, kept, esc(buf[i % max])
    }
    printf "{\"kind\":\"section_lines\",\"section\":\"%s\",\"lines\":%d,\"seen\":%d}\n", section, kept, NR
}
'

# The same escaping for one value, without the wrapping.
ESCAPE_TEXT='
function rep(s, from, to,    out, i) {
    out = ""
    while ((i = index(s, from)) > 0) { out = out substr(s, 1, i - 1) to; s = substr(s, i + length(from)) }
    return out s
}
BEGIN { for (i = 1; i < 32; i++) ctl[i] = sprintf("%c", i) }
{
    s = rep($0, "\\", "\\\\")
    s = rep(s, "\"", "\\\"")
    for (i = 1; i < 32; i++) if (index(s, ctl[i]) > 0) s = rep(s, ctl[i], sprintf("\\u%04x", i))
    printf "%s%s", (NR > 1 ? "\\n" : ""), s
}
'

json_text() {  # json_text VALUE: VALUE as the inside of a JSON string
    printf '%s\n' "$1" | awk "$ESCAPE_TEXT"
}

refuse() {  # refuse CODE EXIT MESSAGE: one error line, then stop
    printf '{"kind":"error","code":"%s","message":"%s"}\n' "$1" "$(json_text "$3")"
    exit "$2"
}

have() {  # have PROGRAM: true when the program can be found on the fixed PATH
    command -v "$1" >/dev/null 2>&1
}

add_to() {  # add_to LIST VALUE: LIST with VALUE added on a line of its own, unless it is there already
    case "$NL$1$NL" in
        *"$NL$2$NL"*) printf '%s' "$1" ;;
        *) printf '%s%s' "${1:+$1$NL}" "$2" ;;
    esac
}

count_of() {  # count_of LIST: how many values LIST holds
    _count=0
    for _item in $1; do _count=$((_count + 1)); done
    printf '%s' "$_count"
}

is_name() {  # is_name VALUE EXTRA_CHARS: a letter or digit, then letters, digits and EXTRA_CHARS, up to 128
    case $1 in
        [A-Za-z0-9]*) ;;
        *) return 1 ;;
    esac
    [ "${#1}" -le 128 ] || return 1
    _rest=$(printf '%s' "$1" | tr -d "A-Za-z0-9$2")
    [ -z "$_rest" ]
}

is_count() {  # is_count VALUE LOW HIGH: a whole number from LOW to HIGH
    case $1 in
        '' | *[!0-9]*) return 1 ;;
    esac
    [ "${#1}" -le 6 ] && [ "$1" -ge "$2" ] && [ "$1" -le "$3" ]
}

is_log_path() {  # is_log_path VALUE: an absolute path without . or .. parts, in a plain character set
    case $1 in
        /*) ;;
        *) return 1 ;;
    esac
    case "$1/" in
        */./* | */../* | *//*) return 1 ;;
    esac
    [ "${#1}" -le 255 ] || return 1
    _rest=$(printf '%s' "$1" | tr -d 'A-Za-z0-9._/@+-')
    [ -z "$_rest" ]
}


# ---------------------------------------------------------------------------------------------------------
# The reading commands, one per section. Each prints the raw lines of one command.
# ---------------------------------------------------------------------------------------------------------

read_journal() {
    set -- --output=json --no-pager --quiet --since "$JOURNAL_SINCE" --lines "$((MAX_ENTRIES + 1))"
    for _unit in $UNITS; do set -- "$@" "--unit=$_unit"; done
    for _ident in $IDENTIFIERS; do set -- "$@" "--identifier=$_ident"; done
    if [ -n "$PRIORITY" ]; then set -- "$@" "--priority=$PRIORITY"; fi
    journalctl "$@"
}

read_file() {
    tail -n "$((MAX_ENTRIES + 1))" "$1"
}

read_unified_log() {
    set -- show --style ndjson --start "$MAC_START"
    if [ "$INCLUDE_INFO" = 1 ]; then set -- "$@" --info; fi
    if [ "$INCLUDE_DEBUG" = 1 ]; then set -- "$@" --debug; fi
    if [ -n "$PREDICATE" ]; then set -- "$@" --predicate "$PREDICATE"; fi
    log "$@"
}

read_processes() {  # PID PPID UID START (5 words, UTC) COMMAND LINE
    ps -A -ww -o pid= -o ppid= -o uid= -o lstart= -o args=
}

read_process_names() {  # PID NAME (Linux: the short name; macOS: the executable's path)
    ps -A -o pid= -o comm=
}

read_process_users() {  # UID ACCOUNT, for each account that runs a process
    ps -A -o uid= | sort -un | while IFS=' ' read -r _uid; do
        printf '%s %s\n' "$_uid" "$(id -nu "$_uid" 2>/dev/null)"
    done
}

read_process_images() {  # PID IMAGE PATH, for each process whose image this account may see
    ps -A -o pid= | while IFS=' ' read -r _pid; do
        if _image=$(readlink "/proc/$_pid/exe" 2>/dev/null); then printf '%s %s\n' "$_pid" "$_image"; fi
    done
}


# ---------------------------------------------------------------------------------------------------------
# Sections
# ---------------------------------------------------------------------------------------------------------

section_end() {  # section_end NAME STATUS EXIT MESSAGE
    printf '{"kind":"section_end","section":"%s","status":"%s","exit":%s,"message":"%s"}\n' \
        "$1" "$2" "$3" "$(json_text "$4")"
}

skip_section() {  # skip_section NAME STATUS MESSAGE: a section that wasn't read, with no lines
    printf '{"kind":"section_start","section":"%s"}\n' "$1"
    printf '{"kind":"section_lines","section":"%s","lines":0,"seen":0}\n' "$1"
    section_end "$1" "$2" 0 "$3"
}

run_section() {  # run_section NAME MAX COMMAND [ARGUMENT...]: runs the command and wraps its lines
    _section=$1
    _keep=$2
    shift 2
    printf '{"kind":"section_start","section":"%s"}\n' "$_section"
    # The command's lines go through awk to the output (descriptor 4); its exit status comes back on
    # descriptor 3. Neither program keeps descriptor 3 open, so this waits for both to finish.
    _rc=$( { { "$@" 3>&- 4>&-; printf '%s\n' "$?" >&3; } |
        awk -v section="$_section" -v max="$_keep" "$WRAP_LINES" 3>&- >&4; } 3>&1 )
    case $_rc in
        0) _status=${SECTION_OK_STATUS:-ok}; _message=${SECTION_OK_MESSAGE:-} ;;
        127) _status=not_found; _message="The command was not found." ;;
        '' | *[!0-9]*) _status=failed; _rc=1; _message="The command's exit status was lost." ;;
        *) _status=failed; _message="The command stopped with exit status $_rc." ;;
    esac
    section_end "$_section" "$_status" "$_rc" "$_message"
    SECTION_OK_STATUS=
    SECTION_OK_MESSAGE=
}

journal_access() {  # full when this account can read every entry, else limited
    if [ "$(id -u)" = 0 ]; then printf 'full'; return; fi
    for _group in $(id -Gn | tr ' ' '\n'); do
        case $_group in
            systemd-journal | adm | wheel) printf 'full'; return ;;
        esac
    done
    printf 'limited'
}


# ---------------------------------------------------------------------------------------------------------
# The run
# ---------------------------------------------------------------------------------------------------------

parse_arguments() {
    OS='' SOURCES='' START_UTC='' MAX_ENTRIES=5000 UNITS='' IDENTIFIERS='' PRIORITY='' FILES=''
    SUBSYSTEMS='' PROCESSES='' INCLUDE_INFO=0 INCLUDE_DEBUG=0
    while [ $# -gt 0 ]; do
        case $1 in
            --info) INCLUDE_INFO=1; shift; continue ;;
            --debug) INCLUDE_DEBUG=1; shift; continue ;;
        esac
        [ $# -ge 2 ] || refuse bad_request 2 "$1 needs a value."
        _value=$2
        case $1 in
            --os)
                case $_value in linux | macos) OS=$_value ;; *) refuse bad_request 2 "--os is linux or macos." ;; esac ;;
            --source)
                case $_value in
                    logs | journal | syslog_files | unified_log | processes) SOURCES=$(add_to "$SOURCES" "$_value") ;;
                    *) refuse bad_request 2 "Not a source: '$_value'." ;;
                esac ;;
            --start-utc)
                case $_value in
                    [0-9][0-9][0-9][0-9]-[01][0-9]-[0-3][0-9]T[0-2][0-9]:[0-5][0-9]:[0-5][0-9]Z) START_UTC=$_value ;;
                    *) refuse bad_request 2 "--start-utc is not a time like 2026-12-20T00:00:00Z: '$_value'." ;;
                esac ;;
            --max-entries)
                is_count "$_value" 1 "$MAX_ENTRIES_LIMIT" || refuse bad_request 2 "--max-entries must be from 1 to $MAX_ENTRIES_LIMIT."
                MAX_ENTRIES=$_value ;;
            --unit)
                is_name "$_value" '@._:-' || refuse bad_request 2 "Not a unit name: '$_value'."
                UNITS=$(add_to "$UNITS" "$_value") ;;
            --identifier)
                is_name "$_value" '@._:/-' || refuse bad_request 2 "Not a syslog identifier: '$_value'."
                IDENTIFIERS=$(add_to "$IDENTIFIERS" "$_value") ;;
            --priority)
                is_count "$_value" 0 7 || refuse bad_request 2 "--priority must be from 0 to 7."
                PRIORITY=$_value ;;
            --file)
                is_log_path "$_value" || refuse bad_request 2 "Not a log file path: '$_value'. Give an absolute path."
                FILES=$(add_to "$FILES" "$_value") ;;
            --subsystem)
                is_name "$_value" '._-' || refuse bad_request 2 "Not a subsystem name: '$_value'."
                SUBSYSTEMS=$(add_to "$SUBSYSTEMS" "$_value") ;;
            --process)
                is_name "$_value" ' ._-' || refuse bad_request 2 "Not a process name: '$_value'."
                PROCESSES=$(add_to "$PROCESSES" "$_value") ;;
            *) refuse bad_request 2 "Unknown option: '$1'." ;;
        esac
        shift 2
    done
    [ -n "$OS" ] || refuse bad_request 2 "--os is required."
    [ -n "$SOURCES" ] || refuse bad_request 2 "Name at least one --source."
    [ -n "$START_UTC" ] || refuse bad_request 2 "--start-utc is required."
    for _list in "$UNITS" "$IDENTIFIERS" "$FILES" "$SUBSYSTEMS" "$PROCESSES"; do
        [ "$(count_of "$_list")" -le "$MAX_LIST" ] || refuse bad_request 2 "At most $MAX_LIST values per option."
    done
    _now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    if expr "x$START_UTC" \> "x$_now" >/dev/null; then refuse bad_request 2 "--start-utc is in the future."; fi
    case $OS in
        linux)
            for _source in $SOURCES; do
                case $_source in unified_log) refuse bad_request 2 "unified_log is a macOS source." ;; esac
            done ;;
        macos)
            for _source in $SOURCES; do
                case $_source in journal | syslog_files) refuse bad_request 2 "$_source is a Linux source." ;; esac
            done ;;
    esac
    NOW_UTC=$_now
}

plan_sections() {  # sets SECTIONS: the sections to read, in order
    SECTIONS=''
    for _source in $SOURCES; do
        if [ "$_source" = logs ]; then
            if [ "$OS" = macos ]; then _source=unified_log
            elif have journalctl; then _source=journal
            else _source=syslog_files
            fi
        fi
        case $_source in
            syslog_files)
                _files=$FILES
                if [ -z "$_files" ]; then
                    for _file in $DEFAULT_FILES; do
                        if [ -e "$_file" ]; then _files=$(add_to "$_files" "$_file"); fi
                    done
                fi
                if [ -z "$_files" ]; then SECTIONS=$(add_to "$SECTIONS" syslog_files); fi
                for _file in $_files; do SECTIONS=$(add_to "$SECTIONS" "file:$_file"); done ;;
            processes)
                SECTIONS=$(add_to "$SECTIONS" processes)
                SECTIONS=$(add_to "$SECTIONS" process_names)
                SECTIONS=$(add_to "$SECTIONS" process_users)
                if [ "$OS" = linux ]; then SECTIONS=$(add_to "$SECTIONS" process_images); fi ;;
            *) SECTIONS=$(add_to "$SECTIONS" "$_source") ;;
        esac
    done
}

build_predicate() {  # the unified log predicate from --subsystem and --process (values are checked)
    _subs='' _procs=''
    for _name in $SUBSYSTEMS; do _subs="${_subs:+$_subs OR }subsystem == \"$_name\""; done
    for _name in $PROCESSES; do _procs="${_procs:+$_procs OR }process == \"$_name\""; done
    if [ -n "$_subs" ] && [ -n "$_procs" ]; then printf '(%s) AND (%s)' "$_subs" "$_procs"
    elif [ -n "$_subs" ]; then printf '(%s)' "$_subs"
    elif [ -n "$_procs" ]; then printf '(%s)' "$_procs"
    fi
}

read_section() {  # read_section NAME: one section, start to end
    case $1 in
        journal)
            if ! have journalctl; then skip_section journal not_found "journalctl is not on this computer."; return; fi
            if [ "$JOURNAL_ACCESS" = limited ]; then
                SECTION_OK_STATUS=limited
                SECTION_OK_MESSAGE="Only this account's own entries (not root, systemd-journal, adm or wheel)."
            fi
            run_section journal "$MAX_ENTRIES" read_journal ;;
        syslog_files)
            skip_section syslog_files not_found "None of /var/log/syslog, /var/log/messages, /var/log/auth.log, /var/log/secure exist." ;;
        file:*)
            _path=${1#file:}
            if [ ! -e "$_path" ]; then skip_section "$1" not_found "No such file."
            elif [ ! -f "$_path" ]; then skip_section "$1" failed "Not a regular file."
            elif [ ! -r "$_path" ]; then skip_section "$1" access_denied "This account can't read it."
            else run_section "$1" "$MAX_ENTRIES" read_file "$_path"
            fi ;;
        unified_log)
            if ! have log; then skip_section unified_log not_found "The log command is not on this computer."; return; fi
            run_section unified_log "$MAX_ENTRIES" read_unified_log ;;
        processes) run_section processes "$MAX_PROCESSES" read_processes ;;
        process_names) run_section process_names "$MAX_PROCESSES" read_process_names ;;
        process_users) run_section process_users "$MAX_PROCESSES" read_process_users ;;
        process_images) run_section process_images "$MAX_PROCESSES" read_process_images ;;
    esac
}

main() {
    parse_arguments "$@"
    case $(uname -s) in
        Linux) _system=linux ;;
        Darwin) _system=macos ;;
        *) _system=other ;;
    esac
    if [ "$_system" != "$OS" ]; then
        refuse unsupported 1 "This computer runs $(uname -s), not $OS."
    fi
    UTC_OFFSET=$(date +%z)          # the computer's own offset, for syslog file times (which have none)
    TZ=UTC0                         # from here on, every program shows times in UTC
    export TZ
    _date=${START_UTC%T*}
    _time=${START_UTC#*T}
    _time=${_time%Z}
    JOURNAL_SINCE="$_date $_time"
    MAC_START="$_date $_time+0000"
    PREDICATE=$(build_predicate)
    JOURNAL_ACCESS=$(journal_access)
    plan_sections
    case $UTC_OFFSET in [+-][0-9][0-9][0-9][0-9]) ;; *) UTC_OFFSET=+0000 ;; esac

    _list='' _count=0
    for _section in $SECTIONS; do
        _list="${_list:+$_list,}\"$_section\""
        _count=$((_count + 1))
    done
    exec 4>&1
    printf '{"kind":"start","protocol":%s,"os":"%s","hostname":"%s","kernel":"%s","uid":%s,"pid":%s,' \
        "$PROTOCOL" "$OS" "$(json_text "$(uname -n)")" "$(json_text "$(uname -r)")" "$(id -u)" "$$"
    printf '"journal_access":"%s","utc_offset":"%s","now_utc":"%s","start_utc":"%s","max_entries":%s,"sections":[%s]}\n' \
        "$JOURNAL_ACCESS" "$UTC_OFFSET" "$NOW_UTC" "$START_UTC" "$MAX_ENTRIES" "$_list"
    for _section in $SECTIONS; do
        read_section "$_section"
    done
    printf '{"kind":"end","sections":%s}\n' "$_count"
    return 0
}

# Run, unless a test harness loads the functions on their own first.
if [ "${CINDERTRACE_COLLECT_LIBRARY:-}" != 1 ]; then
    main "$@"
    exit $?
fi
