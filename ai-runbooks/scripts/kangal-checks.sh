# Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
# This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

# Kangal fix/review helpers. Source it (do not execute):
#   . "$(git rev-parse --show-toplevel)/ai-runbooks/scripts/kangal-checks.sh"
# Works when sourced by /bin/bash 3.2 and /bin/zsh; needs git, awk, perl, mktemp.
# Public functions run in subshells: caller options and variables are untouched.
#   kangal_snapshot        tree hash of the inventory via a temp index (real index untouched)
#   kangal_fix_diff BASE [--name-only|--name-status|-U0] [-- literal-path ...]
#   kangal_fix_checks BASE CHK-n candidates on added non-test internal/modules/*.go lines
#   kangal_review_targets  unique "STATUS<TAB>path" lines: branch, worktree, index, untracked
# Inventory (_kangal_scope): everything under internal cmd docs ai-runbooks; repo-wide
# *.go *.md *.svg (hidden dirs included); Makefile mkdocs.yml .gitignore go.mod go.sum. Tracked
# paths stay eligible even if ignored or deleted; ignored untracked files are excluded,
# as are **/__pycache__/** and **/*.pyc (Python bytecode) everywhere.
# Targets are literal inventory paths (no directories or globs); filenames are limited
# to [A-Za-z0-9_./-]. Exit 2 = failure (missing/invalid base, unsupported
# option/target/filename, git or checker error; kangal_fix_checks also on an empty
# fix diff, as from a stale or re-taken base; kangal_review_targets also without
# origin/main or main); never a pass.
# Candidate hits do not change the exit status.

_kangal_scope() {
  "$@" -- ':(top)internal' ':(top)cmd' ':(top)docs' ':(top)ai-runbooks' \
    ':(top,glob)**/*.go' ':(top,glob)**/*.md' ':(top,glob)**/*.svg' \
    ':(top)Makefile' ':(top)mkdocs.yml' ':(top).gitignore' ':(top)go.mod' ':(top)go.sum' \
    ':(top,exclude,glob)**/__pycache__/**' ':(top,exclude,glob)**/*.pyc'
}
_kangal_path_lines() {
  perl -0ne 'chomp; die "unsupported filename: $_\n" unless m{\A[A-Za-z0-9_./-]+\z}; print "$_\n";'
}
_kangal_diff() {
  git -c color.ui=false -c core.quotePath=false diff --no-color \
    --no-ext-diff --no-textconv --no-renames --no-relative --inter-hunk-context=0 \
    --src-prefix=a/ --dst-prefix=b/ "$@"
}
kangal_snapshot() (
  top=$(git rev-parse --show-toplevel) || exit 2
  cd "$top" || exit 2
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/kangal-fix.XXXXXXXX") || exit 2
  trap 'rm -rf "$tmp" || exit 2' EXIT
  # Enumerate using the real index: ignored tracked paths (even deletions) stay
  # eligible, whereas ignored untracked collection/context artifacts do not.
  _kangal_scope git ls-files --cached --others --exclude-standard -z > "$tmp/paths" || exit 2
  _kangal_path_lines < "$tmp/paths" > /dev/null || exit 2
  GIT_INDEX_FILE="$tmp/index" git update-index --add --remove -z --stdin < "$tmp/paths" || exit 2
  GIT_INDEX_FILE="$tmp/index" git write-tree || exit 2
)
kangal_fix_diff() (
  set -o pipefail
  local base current top names arg
  local -a options targets
  options=(); targets=()
  base=$(git rev-parse --verify --end-of-options "${1:-missing}^{tree}") \
    || { echo 'kangal_fix_diff: invalid fix_base' >&2; exit 2; }
  shift
  top=$(git rev-parse --show-toplevel) || exit 2
  cd "$top" || exit 2
  # --with-tree retains deleted base paths for target and filename validation.
  names=$(_kangal_scope git ls-files --with-tree="$base" --cached --others --exclude-standard -z \
    | _kangal_path_lines) || exit 2
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --name-only|--name-status|-U0) options+=("$1"); shift ;;
      --) shift; break ;;
      *) echo "kangal_fix_diff: unsupported option '$1'" >&2; exit 2 ;;
    esac
  done
  for arg in "$@"; do
    # Only literal repository-relative filenames from the inventory are accepted.
    printf '%s\0' "$arg" | _kangal_path_lines > /dev/null || exit 2
    case "
$names
" in
      *"
$arg
"*) targets+=(":(top,literal)$arg") ;;
      *) echo "kangal_fix_diff: unsupported or absent target '$arg'" >&2; exit 2 ;;
    esac
  done
  current=$(kangal_snapshot) || exit 2
  if [ "${#targets[@]}" -eq 0 ]; then
    _kangal_scope _kangal_diff "$base" "$current" "${options[@]}" || exit 2
  else
    _kangal_diff "$base" "$current" "${options[@]}" -- "${targets[@]}" || exit 2
  fi
)
kangal_fix_checks() (
  set -o pipefail
  local diff added
  diff=$(kangal_fix_diff "${1:-}" -U0) || exit 2
  [ -n "$diff" ] \
    || { echo 'kangal_fix_checks: no change since fix_base (stale or re-taken snapshot?)' >&2; exit 2; }
  added=$(printf '%s\n' "$diff" | awk '
    function module(p) {return p ~ /^[ab]\/internal\/modules\/.*\.go$/ && p !~ /_test\.go$/}
    /^Binary files / {if (module($3) || module($(NF-1))) {
                        print "kangal_fix_checks: binary module diff: " $0 > "/dev/stderr"; exit 3}
                      next}
    /^diff --git / {hunk=0; next}
    !hunk && /^\+\+\+ / {file=substr($2,3); next}
    /^@@/ {hunk=1; split($3,a,/[,+]/); line=a[2]; next}
    /^\+/ {if (file ~ /^internal\/modules\/.*\.go$/ && file !~ /_test\.go$/)
             print file ":" line ": " substr($0,2); line++; next}
  ') || exit 2
  check() { printf '%s\n' "$added" | ID="$1" PAT="$2" perl -ne 'print "$ENV{ID} $_" if /$ENV{PAT}/'; }
  check CHK-1-bare-tool   'exec\.Command(Context)?\((?:[A-Za-z_][A-Za-z0-9_.]*, )?"[^/"]' || exit 2
  check CHK-2-follow-read '\bos\.(ReadFile|Open|OpenFile|Readlink|Stat|ReadDir|DirFS)\(|\bioutil\.(ReadFile|ReadDir)\(|\bfilepath\.(EvalSymlinks|Walk|WalkDir|Glob)\(|\bsql\.Open\(' || exit 2
  check CHK-3-log-level   '\b(?:log\.(?:Ctx\((?:[^()]|\([^()]*\))*\)\.|Logger\.)?|zerolog\.Ctx\((?:[^()]|\([^()]*\))*\)\.)(Trace|Info|Warn|Error|Err|Fatal|Panic|WithLevel|Log)\(' || exit 2
  check CHK-4-env-knob    '\bos\.(Getenv|LookupEnv|Environ|ExpandEnv|Expand|UserHomeDir)\(|\b(envDirList|BuildCandidateHomes|NewUserIterator)\(' || exit 2
  check CHK-5-new-limit   '^\S+: \s*(?:const\s+|var\s+)?[A-Za-z_]\w*(?:\s+[A-Za-z_][\w.]*)?\s*=\s*[0-9][0-9_]*(?:\s*(?:<<|\*)\s*[0-9][0-9_]*)*(?:\s*\*\s*time\.[A-Z]\w*)?\s*(?://.*)?$' || exit 2
  check CHK-6-kind-key    '"(record_type|evidence_kind|entry_type)"\s*(:|\]\s*=)' || exit 2
  check CHK-7-status-record '"collection_status"|"record_kind"\s*(?::|\]\s*=)\s*"status"' || exit 2
  check CHK-8-helper-record '"(collection_error|excluded_entry|evidence_partial_emitted)"|\bcollection\.(ErrorRecordKind|ExcludedRecordKind|EvidencePartialCounter)\b' || exit 2
)

kangal_review_targets() (
  set -o pipefail
  top=$(git rev-parse --show-toplevel) || exit 2
  cd "$top" || exit 2
  base_ref=""
  for ref in refs/remotes/origin/main refs/heads/main; do
    if git show-ref --verify --quiet "$ref"; then
      base_ref="$ref"
      break
    else
      rc=$?
      [ "$rc" -eq 1 ] || exit 2
    fi
  done
  [ -n "$base_ref" ] \
    || { echo 'kangal_review_targets: no origin/main or main to diff the branch against' >&2; exit 2; }
  changes=$(
    merge_base=$(git merge-base HEAD "$base_ref") || exit 2
    _kangal_scope _kangal_diff --name-status "$merge_base" HEAD || exit 2
    _kangal_scope _kangal_diff --name-status || exit 2
    _kangal_scope _kangal_diff --cached --name-status || exit 2
    _kangal_scope git ls-files --others --exclude-standard -z \
      | _kangal_path_lines | awk '{print "A\t" $0}' || exit 2
  ) || exit 2
  printf '%s\n' "$changes" | perl -ne '
    next if $_ eq "\n";
    die "unsupported review path/status: $_" unless m{\A[ACDMRTU]\t[A-Za-z0-9_./-]+\n\z};
    print unless $seen{$_}++;
  ' || exit 2
)
