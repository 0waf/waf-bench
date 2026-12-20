#!/usr/bin/env bash
# Fetch the pinned BlazeHTTP corpus into a local (git-ignored) cache.
# A valid cache is reused; no clone is performed on subsequent runs.
set -euo pipefail

REPO_URL="https://github.com/chaitin/blazehttp.git"
REF="v0.3.0"
EXPECTED_COMMIT="afc88a94d03db1cd52156c34c3c9c58053c9f658"

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$script_dir/.." && pwd -P)"
CACHE_DIR="$REPO_ROOT/.data/blazehttp/testcases"
DEST="${WAF_CORPUS_DIR:-$CACHE_DIR}"
STAMP="$(dirname "$DEST")/.commit"

usage() {
    cat <<'EOF'
usage: bash scripts/fetch-blazehttp-corpus.sh [--dest DIR]

Fetch the pinned BlazeHTTP corpus (v0.3.0). The default destination is the
repository-local cache .data/blazehttp/testcases (git-ignored). When that cache
is valid, the script reports a cache hit and does not contact git.

DIR is the directory containing recursive *.black / *.white samples; it is the
value passed to the BlazeHTTP harness as WAF_CORPUS_DIR.

Environment:
  WAF_CORPUS_DIR  override the destination directory

Options:
  --dest DIR      override the destination directory
  -h, --help      show this help
EOF
}

while (( $# > 0 )); do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --dest)
            if (( $# < 2 )) || [[ "$2" == --?* ]]; then
                printf '%s: error: --dest requires a directory\n' \
                    "fetch-blazehttp-corpus.sh" >&2
                exit 2
            fi
            DEST="$2"
            shift 2
            ;;
        --dest=*)
            DEST="${1#--dest=}"
            if [[ -z "$DEST" ]]; then
                printf '%s: error: --dest requires a directory\n' \
                    "fetch-blazehttp-corpus.sh" >&2
                exit 2
            fi
            shift
            ;;
        *)
            printf '%s: error: unknown argument: %s\n' \
                "fetch-blazehttp-corpus.sh" "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

STAMP="$(dirname "$DEST")/.commit"

sample_count() {
    find "$1" -type f \( -name '*.black' -o -name '*.white' \) 2>/dev/null | wc -l | tr -d ' '
}

if [[ -d "$DEST" ]] && [[ -f "$STAMP" ]] && \
   [[ "$(cat "$STAMP")" == "$EXPECTED_COMMIT" ]] && \
   (( $(sample_count "$DEST") > 0 )); then
    echo "cache hit: $DEST (pinned corpus $EXPECTED_COMMIT)"
else
    command -v git >/dev/null 2>&1 || {
        echo "fetch-blazehttp-corpus.sh: git is required" >&2
        exit 1
    }
    if [[ -e "$DEST" ]] && [[ -n "$(find "$DEST" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
        echo "fetch-blazehttp-corpus.sh: destination is not empty without a valid cache stamp: $DEST" >&2
        echo "remove it explicitly, or pass a different --dest" >&2
        exit 1
    fi

    TMP="$(mktemp -d "${TMPDIR:-/tmp}/waf-blazehttp-fetch.XXXXXX")"
    trap 'rm -rf -- "$TMP"' EXIT

    git clone --quiet --branch "$REF" --depth 1 "$REPO_URL" "$TMP/blazehttp"
    ACTUAL="$(git -C "$TMP/blazehttp" rev-parse HEAD)"
    if [[ "$ACTUAL" != "$EXPECTED_COMMIT" ]]; then
        echo "fetch-blazehttp-corpus.sh: $REF resolved to $ACTUAL, expected $EXPECTED_COMMIT" >&2
        exit 1
    fi

    mkdir -p "$DEST"
    cp -a "$TMP/blazehttp/testcases/." "$DEST/"
    printf '%s\n' "$EXPECTED_COMMIT" > "$STAMP"
    echo "fetched: $DEST (pinned corpus $EXPECTED_COMMIT)"
fi

BLACK="$(find "$DEST" -type f -name '*.black' | wc -l | tr -d ' ')"
WHITE="$(find "$DEST" -type f -name '*.white' | wc -l | tr -d ' ')"
echo "corpus: $DEST"
echo "samples: $((BLACK + WHITE)) (black $BLACK / white $WHITE)"
echo "export WAF_CORPUS_DIR=$DEST"
