# shellcheck shell=bash
# Shared by the real-binary journeys (T28). Doc 30 B-1 to B-6 (ADR-184): a login is bound to the session leader that asked for it, and the
# broker honours it only through shells listed in /etc/shells. A Homebrew bash is not listed, and a CI runner is no shell at all, so the
# journey runs again under the system's /bin/bash as the leader of a session of its own. That bash is 3.2 on a Mac: no coproc, no {FD}.
own_session() {
  [ -n "${CREDMGR_JOURNEY_SESSION:-}" ] && return
  CREDMGR_JOURNEY_SESSION=1 exec python3 -c '
import os, sys
pid = os.fork()
if pid == 0:
    os.setsid()
    os.execv("/bin/bash", ["/bin/bash"] + sys.argv[1:])
_, status = os.waitpid(pid, 0)
sys.exit(os.waitstatus_to_exitcode(status) & 255)' "$@"
}

# `credmgr init` with passphrase $PW, typing the recovery code back; leaves the code in RC. $1: the credmgr binary; needs $E.
answer_init() {
  mkfifo "$E/init.in" "$E/init.out"
  "$1" init <"$E/init.in" >"$E/init.out" 2>&1 &
  exec 7>"$E/init.in" 8<"$E/init.out"
  echo "$PW" >&7; RC=""
  while IFS= read -r line <&8; do
    case "$line" in RECOVERY_CODE=*) RC=${line#RECOVERY_CODE=}; echo "$RC" >&7;; esac
  done
  exec 7>&- 8<&-
  rm -f "$E/init.in" "$E/init.out"
}

# Wait until the broker just started answers (`credmgr status`), for up to 30 s: a fixed pause is too short on a busy machine.
# $1: the credmgr binary.
wait_for_broker() {
  local n=0
  until "$1" status >/dev/null 2>&1; do
    n=$((n + 1)); [ "$n" -ge 150 ] && { echo "  the broker did not answer within 30 s" >&2; return 1; }
    sleep 0.2
  done
}
