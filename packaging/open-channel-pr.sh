#!/usr/bin/env bash
# Safely opens a pull request against a downstream distribution channel repository
# (e.g. feedback-loop-ai/homebrew-tap).
# Security invariant: reads the GitHub token strictly by environment variable NAME
# (`--token-env`), never accepting or forwarding secret tokens on argv or in git URLs.

set -euo pipefail

usage() {
  cat >&2 <<'USAGE'
Usage: open-channel-pr.sh --repo <owner/repo> --branch <name> --source <file> \
                          --dest <repo-path> --title <title> --token-env <ENV_VAR> [options]

Required:
  --repo <owner/repo>       Target GitHub repository (e.g. feedback-loop-ai/homebrew-tap)
  --branch <name>           PR head branch name (e.g. bump-handfest-0.1.0)
  --source <file>           Local rendered file to copy into the target repo
  --dest <repo-path>        Destination path inside target repo (e.g. Formula/handfest.rb)
  --title <title>           Commit message and pull request title
  --token-env <ENV_VAR>     Environment variable NAME containing the GitHub PAT

Optional:
  --base <branch>           Base branch in target repo (default: main)
  --body <text>             Pull request body text
  --dry-run                 Validate inputs and token presence without making network calls
USAGE
  exit 2
}

validate_repo_slug() {
  local repo="$1"
  if [[ "$repo" == *$'\n'* || "$repo" == *$'\r'* ]]; then
    echo "ERROR: --repo must not contain newline or carriage-return characters" >&2
    exit 1
  fi
  if ! LC_ALL=C bash -c '[[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9_-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$ ]]' _ "$repo"; then
    echo "ERROR: invalid --repo format (expected owner/repo): ${repo}" >&2
    exit 1
  fi
  local name="${repo#*/}"
  local lower_name
  lower_name="$(printf '%s' "$name" | tr '[:upper:]' '[:lower:]')"
  if [[ "$name" == "." || "$name" == ".." || "$lower_name" == ".git" || "$lower_name" == *.git ]]; then
    echo "ERROR: invalid --repo repository name: ${repo}" >&2
    exit 1
  fi
}

validate_title() {
  local title="$1"
  if [[ -z "$title" || "$title" == *$'\n'* || "$title" == *$'\r'* ]] || [[ "$title" =~ ^[[:space:]]*$ ]] || [[ "$title" =~ [[:cntrl:]] ]]; then
    echo "ERROR: --title must be a non-empty single-line string without control characters" >&2
    exit 1
  fi
}

validate_branch_ref() {
  local flag_name="$1"
  local ref="$2"
  if [[ -z "$ref" || "$ref" == -* || "$ref" == /* || "$ref" == */ || "$ref" == "HEAD" || "$ref" == "@" || "$ref" == refs/* ]]; then
    echo "ERROR: invalid ${flag_name} branch name: ${ref}" >&2
    exit 1
  fi
  if [[ "$ref" == *$'\n'* || "$ref" == *$'\r'* ]] || [[ "$ref" =~ [[:space:][:cntrl:]] ]]; then
    echo "ERROR: ${flag_name} branch name must not contain whitespace or control characters" >&2
    exit 1
  fi
  # Validate as a literal short branch name under refs/heads/ (never --branch, which
  # expands checkout shorthand such as @{-1} against the caller's local reflog).
  if ! git check-ref-format "refs/heads/${ref}" >/dev/null 2>&1; then
    echo "ERROR: ${flag_name} is not a valid git branch name: ${ref}" >&2
    exit 1
  fi
}

validate_dest_path() {
  local dest="$1"
  if [[ -z "$dest" || "$dest" == /* || "$dest" == */ || "$dest" == *"//"* ]]; then
    echo "ERROR: --dest must be a canonical repository-relative file path: ${dest}" >&2
    exit 1
  fi
  if [[ "$dest" == *$'\n'* || "$dest" == *$'\r'* ]] || [[ "$dest" =~ [[:cntrl:]] ]]; then
    echo "ERROR: --dest must not contain control characters" >&2
    exit 1
  fi
  local IFS='/'
  read -r -a DEST_SEGMENTS <<< "$dest"
  local seg lower_seg
  for seg in "${DEST_SEGMENTS[@]}"; do
    lower_seg="$(printf '%s' "$seg" | tr '[:upper:]' '[:lower:]')"
    if [[ -z "$seg" || "$seg" == "." || "$seg" == ".." || "$lower_seg" == ".git" ]]; then
      echo "ERROR: --dest contains forbidden path segment '${seg}': ${dest}" >&2
      exit 1
    fi
  done
}

REPO=""
BASE="main"
BRANCH=""
SOURCE_FILE=""
DEST_PATH=""
TITLE=""
BODY=""
TOKEN_ENV=""
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --token)
      echo "ERROR: raw --token flag is forbidden; pass an environment variable name via --token-env" >&2
      exit 2
      ;;
    --repo) [[ $# -ge 2 ]] || usage; REPO="$2"; shift 2 ;;
    --base) [[ $# -ge 2 ]] || usage; BASE="$2"; shift 2 ;;
    --branch) [[ $# -ge 2 ]] || usage; BRANCH="$2"; shift 2 ;;
    --source) [[ $# -ge 2 ]] || usage; SOURCE_FILE="$2"; shift 2 ;;
    --dest) [[ $# -ge 2 ]] || usage; DEST_PATH="$2"; shift 2 ;;
    --title) [[ $# -ge 2 ]] || usage; TITLE="$2"; shift 2 ;;
    --body) [[ $# -ge 2 ]] || usage; BODY="$2"; shift 2 ;;
    --token-env) [[ $# -ge 2 ]] || usage; TOKEN_ENV="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage ;;
    *) echo "ERROR: unknown argument: $1" >&2; usage ;;
  esac
done

[[ -n "$REPO" && -n "$BRANCH" && -n "$SOURCE_FILE" && -n "$DEST_PATH" && -n "$TOKEN_ENV" ]] || usage

if ! command -v git >/dev/null 2>&1; then
  echo "ERROR: required tool not found in PATH: git" >&2
  exit 1
fi

validate_repo_slug "$REPO"
validate_title "$TITLE"

validate_branch_ref "--base" "$BASE"
validate_branch_ref "--branch" "$BRANCH"
if [[ "$BASE" == "$BRANCH" ]]; then
  echo "ERROR: --branch must differ from --base: ${BRANCH}" >&2
  exit 1
fi
DEST_SEGMENTS=()
validate_dest_path "$DEST_PATH"

if ! [[ "$TOKEN_ENV" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
  echo "ERROR: invalid --token-env variable name: $TOKEN_ENV" >&2
  exit 1
fi

if [[ ! -f "$SOURCE_FILE" || ! -r "$SOURCE_FILE" ]]; then
  echo "ERROR: --source file is not readable: $SOURCE_FILE" >&2
  exit 1
fi

TOKEN_VALUE="${!TOKEN_ENV:-}"
if [[ -z "$TOKEN_VALUE" ]]; then
  echo "ERROR: environment variable '${TOKEN_ENV}' is unset or empty" >&2
  exit 1
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "DRY-RUN: would open PR on ${REPO} (${BASE} <- ${BRANCH}) copying ${SOURCE_FILE} -> ${DEST_PATH} using env ${TOKEN_ENV}"
  exit 0
fi

if ! command -v gh >/dev/null 2>&1; then
  echo "ERROR: required tool not found in PATH: gh" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
cleanup() { rm -rf -- "$TMP_DIR"; }
trap cleanup EXIT

ASKPASS="$TMP_DIR/askpass.sh"
cat <<'ASKPASS_EOF' > "$ASKPASS"
#!/usr/bin/env sh
case "$1" in
  *Username*) printf '%s\n' "x-access-token" ;;
  *Password*) printf '%s\n' "$HANDFEST_CHANNEL_TOKEN" ;;
  *) printf '\n' ;;
esac
ASKPASS_EOF
chmod 0700 "$ASKPASS"

export HANDFEST_CHANNEL_TOKEN="$TOKEN_VALUE"
export GH_TOKEN="$TOKEN_VALUE"
export GIT_ASKPASS="$ASKPASS"
export GIT_TERMINAL_PROMPT=0

CLONE_DIR="$TMP_DIR/repo"
git clone --depth 1 --branch "$BASE" "https://github.com/${REPO}.git" "$CLONE_DIR"

# Reject symlinks anywhere along the destination path before creating directories or writing.
cur="$CLONE_DIR"
for ((i = 0; i < ${#DEST_SEGMENTS[@]} - 1; i++)); do
  cur="${cur}/${DEST_SEGMENTS[$i]}"
  if [[ -L "$cur" ]]; then
    echo "ERROR: refusing to traverse symlink in destination path: ${DEST_PATH}" >&2
    exit 1
  fi
  if [[ -e "$cur" && ! -d "$cur" ]]; then
    echo "ERROR: destination parent is not a directory: ${DEST_PATH}" >&2
    exit 1
  fi
done

DEST_FULL="${CLONE_DIR}/${DEST_PATH}"
if [[ -L "$DEST_FULL" ]]; then
  echo "ERROR: refusing to overwrite symlink at destination: ${DEST_PATH}" >&2
  exit 1
fi
if [[ -d "$DEST_FULL" ]]; then
  echo "ERROR: destination path is a directory: ${DEST_PATH}" >&2
  exit 1
fi

mkdir -p -- "$(dirname -- "$DEST_FULL")"
CLONE_REAL="$(CDPATH= cd -- "$CLONE_DIR" && pwd -P)"
DEST_DIR_REAL="$(CDPATH= cd -- "$(dirname -- "$DEST_FULL")" && pwd -P)"
case "$DEST_DIR_REAL" in
  "$CLONE_REAL"|"$CLONE_REAL"/*) ;;
  *)
    echo "ERROR: resolved destination escapes clone directory: ${DEST_PATH}" >&2
    exit 1
    ;;
esac

rm -f -- "$DEST_FULL"
cp -- "$SOURCE_FILE" "$DEST_FULL"
if [[ -L "$DEST_FULL" || ! -f "$DEST_FULL" ]]; then
  echo "ERROR: destination must be a regular file after copy: ${DEST_PATH}" >&2
  exit 1
fi

(
  unset GIT_LITERAL_PATHSPECS GIT_GLOB_PATHSPECS GIT_NOGLOB_PATHSPECS GIT_ICASE_PATHSPECS
  CDPATH= cd -- "$CLONE_DIR"
  git config user.name "handfest-release-bot"
  git config user.email "oss@feedbackloop.ai"
  if git --literal-pathspecs ls-files --error-unmatch -- "$DEST_PATH" >/dev/null 2>&1; then
    if git --literal-pathspecs diff --quiet -- "$DEST_PATH"; then
      echo "No changes to ${DEST_PATH} in ${REPO}; skipping PR."
      exit 0
    fi
  else
    set +e
    git check-ignore --no-index -q -- "./${DEST_PATH}"
    ci_rc=$?
    set -e
    if [[ "$ci_rc" -eq 0 ]]; then
      echo "ERROR: destination path is ignored by repository gitignore rules: ${DEST_PATH}" >&2
      exit 1
    elif [[ "$ci_rc" -ne 1 ]]; then
      echo "ERROR: git check-ignore failed (exit ${ci_rc}) for destination path: ${DEST_PATH}" >&2
      exit 1
    fi
  fi
  git checkout -b "$BRANCH"
  git --literal-pathspecs add -- "$DEST_PATH"
  git commit -m "$TITLE"

  # Fetch remote bump branch if it already exists so --force-with-lease carries an explicit
  # expected OID on retries while still requiring absence ("") on first push.
  EXPECTED_OID=""
  if git fetch --depth 1 origin "refs/heads/${BRANCH}:refs/remotes/origin/${BRANCH}" >/dev/null 2>&1; then
    EXPECTED_OID="$(git rev-parse --verify "refs/remotes/origin/${BRANCH}")"
  fi
  git push --force-with-lease="refs/heads/${BRANCH}:${EXPECTED_OID}" origin "HEAD:refs/heads/${BRANCH}"

  PR_BODY="${BODY:-Automated channel update for ${TITLE}.}"
  REPO_OWNER="${REPO%%/*}"
  EXISTING_PR_JSON="$(gh pr list --repo "$REPO" --state open --base "$BASE" --head "$BRANCH" --limit 1000 --json number,headRefName,baseRefName,state,isCrossRepository,headRepositoryOwner)"
  EXISTING_PR_NUM="$(python3 -I - "$EXISTING_PR_JSON" "$BASE" "$BRANCH" "$REPO_OWNER" <<'PY_PR'
import json, sys
prs = json.loads(sys.argv[1])
base, head, repo_owner = sys.argv[2], sys.argv[3], sys.argv[4].lower()
if not isinstance(prs, list):
    sys.stderr.write("ERROR: unexpected gh pr list JSON payload\n")
    sys.exit(1)
matches = [
    pr["number"]
    for pr in prs
    if isinstance(pr, dict)
    and str(pr.get("state", "")).upper() == "OPEN"
    and pr.get("baseRefName") == base
    and pr.get("headRefName") == head
    and pr.get("isCrossRepository") is False
    and isinstance(pr.get("headRepositoryOwner"), dict)
    and isinstance(pr["headRepositoryOwner"].get("login"), str)
    and pr["headRepositoryOwner"]["login"].lower() == repo_owner
    and type(pr.get("number")) is int
    and pr["number"] > 0
]
if len(matches) == 1:
    print(matches[0])
elif len(matches) > 1:
    sys.stderr.write(f"ERROR: multiple open PRs matched base={base} head={head}: {matches}\n")
    sys.exit(1)
PY_PR
)"
  if [[ -n "$EXISTING_PR_NUM" ]]; then
    gh pr edit "$EXISTING_PR_NUM" --repo "$REPO" --title "$TITLE" --body "$PR_BODY"
  else
    gh pr create --repo "$REPO" --base "$BASE" --head "$BRANCH" --title "$TITLE" --body "$PR_BODY"
  fi
)
