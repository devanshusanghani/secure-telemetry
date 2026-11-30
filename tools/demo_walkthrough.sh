#!/usr/bin/env bash
# tools/demo_walkthrough.sh - run the terminal demo one step at a time.
#
# Usage:
#   bash tools/demo_walkthrough.sh [--local | --server] [--auto] [--trace] [--list] [--from N]
#
#     --local    source the env file with --local (default): the laptop stack, nothing typed
#     --server   source the env file as-is: passwords and TOTP codes are typed
#     --auto     run every step without waiting for a key
#     --trace    export DEMO_TRACE=1 so each request shows what curl saw (TLS handshake,
#                certificate check, request and status lines only - never a header)
#     --list     print "NN. [section] say" for every step and exit, without sourcing the env
#     --from N   start at step N (the steps before it are skipped, so their logins and
#                shell variables are missing)
#
#   ENV_FILE    ${DEMO_ENV_FILE:-<repo>/tools/demo_env.sh}
#   STEPS_FILE  ${DEMO_STEPS_FILE:-<repo>/tools/demo_steps.txt}
#
# Steps file format (tools/demo_steps.txt): "### <section>" starts a section,
# "@ say <text>" explains the next step, "@ expect <NNN>" is its expected HTTP
# status; blank lines and "# ..." comments are ignored; every other line is one
# command, printed literally (with $OWNER etc., never an expanded token) and run
# in this shell so its variables survive for the later steps. stdout goes to a
# temp file that is printed after the step; stderr stays on the terminal, so
# typed-password prompts and helper messages show live. Steps are meant to fail
# (403, 404, ...): the script never stops on error. It ends with
# "walkthrough: T steps, M as expected, K differed, S skipped" and exits 1 if
# any step differed.

usage() {
  cat <<'EOF'
usage: bash tools/demo_walkthrough.sh [--local | --server] [--auto] [--trace] [--list] [--from N]
  --local    source the env file with --local (default)
  --server   source the env file without --local (passwords typed)
  --auto     run every step without pausing
  --trace    export DEMO_TRACE=1 (filtered curl -v trace under each request)
  --list     list the steps and exit
  --from N   start at step N
EOF
}

_repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE=${DEMO_ENV_FILE:-"$_repo/tools/demo_env.sh"}
STEPS_FILE=${DEMO_STEPS_FILE:-"$_repo/tools/demo_steps.txt"}

mode=--local
auto=0
trace=0
list=0
from=1
while [ $# -gt 0 ]; do
  case $1 in
    --local) mode=--local ;;
    --server) mode=--server ;;
    --auto) auto=1 ;;
    --trace) trace=1 ;;
    --list) list=1 ;;
    --from)
      [ $# -ge 2 ] || { echo "walkthrough: --from needs a step number" >&2; usage >&2; exit 2; }
      from=$2; shift
      ;;
    -h|--help) usage; exit 0 ;;
    *) echo "walkthrough: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done
case $from in ''|*[!0-9]*) echo "walkthrough: --from needs a step number, got: $from" >&2; exit 2 ;; esac

if [ ! -f "$STEPS_FILE" ]; then
  echo "walkthrough: no steps file: $STEPS_FILE" >&2
  exit 1
fi

# ---- read the steps: sections[], says[], expects[], cmds[] ----
sections=(); says=(); expects=(); cmds=()
cur_section=''; cur_say=''; cur_expect=''
while IFS= read -r line || [ -n "$line" ]; do
  line=${line%$'\r'}  # a steps file checked out with Windows line endings
  case $line in
    '### '*) cur_section=${line#'### '} ;;
    '@ say '*) cur_say=${line#'@ say '} ;;
    '@ say') cur_say='' ;;
    '@ expect '*) cur_expect=${line#'@ expect '}; cur_expect=${cur_expect%%[[:space:]]*} ;;
    '@ expect') cur_expect='' ;;
    ''|'#'*) ;;  # blank line or comment
    *)
      sections+=("$cur_section"); says+=("$cur_say")
      expects+=("$cur_expect"); cmds+=("$line")
      cur_say=''; cur_expect=''  # a command consumes the pending say/expect
      ;;
  esac
done <"$STEPS_FILE"

total=${#cmds[@]}
if [ "$from" -gt "$total" ]; then
  echo "walkthrough: --from $from, but there are only $total steps" >&2
  exit 2
fi

if [ "$list" -eq 1 ]; then
  for ((i = 0; i < total; i++)); do
    if [ -n "${says[i]}" ]; then
      printf '%d. [%s] %s\n' $((i + 1)) "${sections[i]}" "${says[i]}"
    else
      printf '%d. [%s]\n' $((i + 1)) "${sections[i]}"
    fi
  done
  exit 0
fi

if [ ! -f "$ENV_FILE" ]; then
  echo "walkthrough: no env file: $ENV_FILE" >&2
  exit 1
fi
if [ "$trace" -eq 1 ]; then export DEMO_TRACE=1; fi
if [ "$mode" = --server ]; then
  # shellcheck source=/dev/null
  if ! source "$ENV_FILE"; then
    echo "walkthrough: could not source $ENV_FILE" >&2
    exit 1
  fi
else
  # shellcheck source=/dev/null
  if ! source "$ENV_FILE" --local; then
    echo "walkthrough: could not source $ENV_FILE --local" >&2
    exit 1
  fi
fi

# colors only when stdout is a terminal
if [ -t 1 ]; then
  C_SEC=$'\e[1;36m'; C_STEP=$'\e[1m'; C_CMD=$'\e[0;32m'
  C_EXP=$'\e[0;33m'; C_OK=$'\e[0;32m'; C_BAD=$'\e[0;31m'; C_OFF=$'\e[0m'
else
  C_SEC=''; C_STEP=''; C_CMD=''; C_EXP=''; C_OK=''; C_BAD=''; C_OFF=''
fi

executed=0; matched=0; differed=0
tmp=$(mktemp) || exit 1
trap 'rm -f "$tmp"' EXIT

finish() {
  local skipped=$((total - executed))
  printf 'walkthrough: %d steps, %d as expected, %d differed, %d skipped\n' \
    "$total" "$matched" "$differed" "$skipped"
  [ "$differed" -gt 0 ] && exit 1
  exit 0
}

if [ "$from" -gt 1 ]; then
  echo "walkthrough: starting at step $from; the steps before it were skipped," \
    "so their logins and variables are missing" >&2
fi

cur_section=''
for ((i = 0; i < total; i++)); do
  n=$((i + 1))
  [ "$n" -lt "$from" ] && continue

  if [ "${sections[i]}" != "$cur_section" ]; then
    cur_section=${sections[i]}
    printf '\n%s\n' "${C_SEC}== $cur_section${C_OFF}"
  fi
  if [ -n "${says[i]}" ]; then
    printf '%s\n' "${C_STEP}Step $n/$total: ${says[i]}${C_OFF}"
  else
    printf '%s\n' "${C_STEP}Step $n/$total:${C_OFF}"
  fi
  printf '%s\n' "${C_CMD}\$ ${cmds[i]}${C_OFF}"
  if [ -n "${expects[i]}" ]; then
    printf '%s\n' "${C_EXP}expect: HTTP ${expects[i]}${C_OFF}"
  fi

  if [ "$auto" -eq 0 ]; then
    skip_step=0
    while :; do
      key=''
      if { : </dev/tty; } 2>/dev/null; then  # a usable terminal, even when stdin is a pipe
        read -r -p "[Enter] run  [s] skip  [a] run all  [q] quit > " key </dev/tty || key=q
      else
        read -r -p "[Enter] run  [s] skip  [a] run all  [q] quit > " key || key=q
      fi
      case $key in
        s) skip_step=1; break ;;
        a) auto=1; break ;;
        q) echo "walkthrough: quit at step $n" >&2; finish ;;
        '') break ;;
        *) ;;  # anything else: ask again
      esac
    done
    if [ "$skip_step" = 1 ]; then
      echo "(skipped)"
      continue
    fi
  fi


  executed=$((executed + 1))
  eval "${cmds[i]}" >"$tmp"   # stdout to the file, stderr stays on the terminal
  cat "$tmp"

  if [ -n "${expects[i]}" ]; then
    got=$(grep -oE '\[HTTP [0-9]{3}\]' "$tmp" | tail -n 1)
    got=${got#'[HTTP '}
    got=${got%]}
    if [ -n "$got" ] && [ "$got" = "${expects[i]}" ]; then
      matched=$((matched + 1))
      printf '%s\n' "${C_OK}✔ as expected (HTTP $got)${C_OFF}"
    else
      differed=$((differed + 1))
      if [ -n "$got" ]; then
        printf '%s\n' "${C_BAD}✘ expected HTTP ${expects[i]}, got $got${C_OFF}"
      else
        printf '%s\n' "${C_BAD}✘ expected HTTP ${expects[i]}, got none${C_OFF}"
      fi
    fi
  fi
done

finish
