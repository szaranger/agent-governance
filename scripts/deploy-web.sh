#!/usr/bin/env bash
# Publish the static site in docs/ to GitHub Pages.
#
# Usage:
#   ./scripts/deploy-web.sh           # enable Pages from main /docs and rebuild
#   ./scripts/deploy-web.sh --push    # push the current branch, then deploy
#
# Requires: git, gh (authenticated), and docs/ already committed.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

PUSH=0
for arg in "$@"; do
  case "$arg" in
    --push) PUSH=1 ;;
    -h|--help)
      sed -n '2,8p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown argument: $arg" >&2
      echo "Usage: $0 [--push]" >&2
      exit 1
      ;;
  esac
done

need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "Missing required command: $1" >&2
    exit 1
  }
}

need git
need gh

if ! gh auth status >/dev/null 2>&1; then
  echo "GitHub CLI is not authenticated. Run: gh auth login" >&2
  exit 1
fi

for path in docs/index.html docs/.nojekyll docs/css/site.css docs/js/site.js; do
  if [[ ! -f "$path" ]]; then
    echo "Missing site file: $path" >&2
    exit 1
  fi
done

if [[ -n "$(git status --porcelain -- docs)" ]]; then
  echo "docs/ has uncommitted changes. Commit them before deploying." >&2
  git status --short -- docs >&2
  exit 1
fi

BRANCH="$(git rev-parse --abbrev-ref HEAD)"
if [[ "$BRANCH" != "main" ]]; then
  echo "Deploy from main. Current branch is $BRANCH." >&2
  exit 1
fi

REMOTE_URL="$(git remote get-url origin)"
REPO="$(gh repo view --json nameWithOwner --jq .nameWithOwner)"

if [[ "$PUSH" -eq 1 ]]; then
  git push -u origin HEAD
fi

git fetch origin main >/dev/null

LOCAL="$(git rev-parse HEAD)"
REMOTE="$(git rev-parse origin/main)"
if [[ "$LOCAL" != "$REMOTE" ]]; then
  echo "Local main is not on origin/main. Push first, or rerun with --push." >&2
  exit 1
fi

if ! git cat-file -e "origin/main:docs/index.html" 2>/dev/null; then
  echo "origin/main does not contain docs/index.html. Push the site files first." >&2
  exit 1
fi

if gh api "repos/${REPO}/pages" >/dev/null 2>&1; then
  gh api --method PUT "repos/${REPO}/pages" \
    --input - >/dev/null <<'EOF'
{"source":{"branch":"main","path":"/docs"}}
EOF
  echo "Updated GitHub Pages source to main /docs."
else
  gh api --method POST "repos/${REPO}/pages" \
    --input - >/dev/null <<'EOF'
{"source":{"branch":"main","path":"/docs"}}
EOF
  echo "Enabled GitHub Pages from main /docs."
fi

gh api --method POST "repos/${REPO}/pages/builds" >/dev/null
echo "Requested a Pages build."

HTML_URL="$(gh api "repos/${REPO}/pages" --jq .html_url)"
echo "Waiting for ${HTML_URL} ..."

for _ in $(seq 1 30); do
  STATUS="$(gh api "repos/${REPO}/pages" --jq .status)"
  if [[ "$STATUS" == "built" ]]; then
    echo "Deployed: ${HTML_URL}"
    exit 0
  fi
  if [[ "$STATUS" == "errored" ]]; then
    echo "Pages build failed. Check https://github.com/${REPO}/deployments" >&2
    exit 1
  fi
  sleep 4
done

echo "Build is still running (status: ${STATUS}). Site URL: ${HTML_URL}"
echo "Remote: ${REMOTE_URL}"
