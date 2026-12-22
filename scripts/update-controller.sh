#!/bin/sh
set -eu
umask 077

fail() { printf '%s\n' "$*" >&2; exit 1; }
version=${1:-}
[ "$#" -le 1 ] || fail "Usage: $0 [full release commit SHA]"
if [ "$#" -eq 1 ]; then
    printf '%s\n' "$version" | grep -Eq '^[0-9a-f]{40}$' ||
        fail "Usage: $0 [full release commit SHA]"
fi
cd "$(dirname "$0")/.."
[ -d .state ] && [ -f .env ] || fail "An existing controller checkout is required."
[ -z "$(git status --porcelain --untracked-files=no)" ] || fail "Commit tracked changes before updating."

exec 7>.state/controller-update.lock
flock -n 7 || fail "Another controller update is running."

compose() { docker compose --profile panel "$@"; }
old_commit=$(git rev-parse HEAD)
if git symbolic-ref -q HEAD >/dev/null; then
    upstream=$(git rev-parse --symbolic-full-name '@{upstream}') ||
        fail "Configure an upstream branch for this checkout."
    git fetch
else
    upstream=refs/remotes/origin/main
    git fetch origin "refs/heads/main:$upstream"
fi

environment=$(compose config --environment)
repo=$(printf '%s\n' "$environment" | sed -n 's/^OREM_PANEL_IMAGE=//p')
repo=${repo:-ghcr.io/keshon/orem-panel}
printf '%s\n' "$repo" | grep -Eq '^([a-z0-9.-]+(:[0-9]+)?/)?[a-z0-9._/-]+$' ||
    fail "OREM_PANEL_IMAGE must be an image repository without a tag or digest."

if [ -z "$version" ]; then
    git merge-base --is-ancestor "$old_commit" "$upstream" ||
        fail "The current revision is not on the configured upstream branch."
    candidates=$(git rev-list --first-parent "$old_commit..$upstream")
    for candidate in $candidates "$old_commit"; do
        if result=$(docker manifest inspect "$repo:$candidate" 2>&1); then
            version=$candidate
            break
        fi
        # A missing tag is expected while a newer commit is still being tested.
        # Authentication and network errors must not silently select an older release.
        case "$result" in
            *'no such manifest'*|*'manifest unknown'*|*'MANIFEST_UNKNOWN'*) ;;
            *) fail "Cannot query $repo:$candidate: $result" ;;
        esac
    done
    [ -n "$version" ] || fail "No published fast-forward controller release found."
    printf 'Selected published controller release %s\n' "$version"
fi
git merge-base --is-ancestor "$old_commit" "$version" ||
    fail "The requested release is not a fast-forward from the current revision."
git merge-base --is-ancestor "$version" "$upstream" ||
    fail "The requested release is not published on the configured upstream branch."

image="$repo:$version"
local_image=naive-proxy-panel:local
container=$(compose ps -q panel)
[ -n "$container" ] || fail "The existing panel must be running."
[ "$(docker inspect --format '{{.Config.Image}}' "$container")" = "$local_image" ] ||
    fail "The panel must use the standard local image tag."
old_image=$(docker inspect --format '{{.Image}}' "$container")
docker pull "$image"
new_image=$(docker image inspect --format '{{.Id}}' "$image")
if [ "$old_commit" = "$version" ] && [ "$old_image" = "$new_image" ]; then
    printf 'Controller is already running release %s.\n' "$version"
    exit 0
fi

backup=$(mktemp -d "${HOME}/orem-controller-backup.XXXXXXXX")
printf '%s\n' "$old_commit" > "$backup/commit"
printf '%s\n' "$old_image" > "$backup/image"
rollback_tag="naive-proxy-panel:rollback-$(basename "$backup")"
docker tag "$old_image" "$rollback_tag"
printf '%s\n' "$rollback_tag" > "$backup/rollback-tag"
printf 'Recovery files: %s\n' "$backup"

probe() {
    base=http://127.0.0.1:8090
    cookie="$backup/probe-cookie"
    curl -fsS --max-time 10 -o /dev/null "$base/" &&
    curl -fsS --max-time 10 -c "$cookie" -o /dev/null -H 'Content-Type: application/json' -d '{}' "$base/session" &&
    curl -fsS --max-time 20 -b "$cookie" -o /dev/null "$base/details" &&
    curl -fsS --max-time 20 -b "$cookie" -o /dev/null "$base/setup" &&
    curl -fsS --max-time 10 -b "$cookie" -o /dev/null -H 'Content-Type: application/json' -d '{}' "$base/logout"
}

wait_panel() {
    expected=$1
    attempt=0
    while [ "$attempt" -lt 12 ]; do
        current=$(compose ps -q panel) || current=
        if [ -n "$current" ] &&
            [ "$(docker inspect --format '{{.Image}}' "$current")" = "$expected" ] &&
            [ "$(docker inspect --format '{{.State.Running}}' "$current")" = true ] &&
            probe; then
            rm -f "$backup/probe-cookie"
            return 0
        fi
        attempt=$((attempt + 1))
        sleep 2
    done
    rm -f "$backup/probe-cookie"
    return 1
}

release_state_locks() {
    flock -u 8
    flock -u 9
}

rollback() {
    status=$?
    trap - EXIT INT TERM HUP
    [ "$status" -ne 0 ] || exit 0
    set +e
    printf 'Update failed. Restoring previous controller release.\n' >&2
    release_state_locks
    if git reset --keep "$old_commit" &&
        restore_bootstrap_script &&
        docker tag "$rollback_tag" "$local_image" &&
        compose up -d --no-build --no-deps --force-recreate panel &&
        wait_panel "$old_image"; then
        printf 'Previous controller restored. Recovery files: %s\n' "$backup" >&2
    else
        printf 'Rollback failed. Recovery files: %s\n' "$backup" >&2
    fi
    exit "$status"
}

restore_bootstrap_script() {
    if [ -f "$backup/bootstrap-update-controller.sh" ]; then
        mkdir -p scripts
        cp -p "$backup/bootstrap-update-controller.sh" scripts/update-controller.sh
    fi
}

exec 8>.state/controller-running.lock
exec 9>.state/controller.lock
trap rollback EXIT
trap 'exit 1' INT TERM HUP
compose stop panel
flock -n 8 || fail "Controller runtime is still active."
flock -n 9 || fail "A controller mutation is in progress."
# The panel is stopped, so this is a consistent copy of its private state.
set -- .env .state
[ ! -f compose.override.yaml ] || set -- "$@" compose.override.yaml
[ ! -d clients ] || set -- "$@" clients
[ ! -d data/node-policy ] || set -- "$@" data/node-policy
tar --exclude=.state/controller-update.lock --exclude=.state/controller-running.lock \
    --exclude=.state/controller.lock -czf "$backup/state.tar.gz" "$@"
gzip -t "$backup/state.tar.gz"
# Older installations may have received this script by a manual copy. Keep
# that copy in recovery files so Git can install the tracked release version.
if [ -f scripts/update-controller.sh ] &&
    ! git ls-files --error-unmatch scripts/update-controller.sh >/dev/null 2>&1 &&
    git cat-file -e "$version:scripts/update-controller.sh" 2>/dev/null; then
    mv scripts/update-controller.sh "$backup/bootstrap-update-controller.sh"
fi
git merge --ff-only "$version"
compose config --quiet
docker tag "$new_image" "$local_image"
release_state_locks
compose up -d --no-build --no-deps --force-recreate panel
wait_panel "$new_image" || fail "The new panel did not pass its health checks."
trap - EXIT INT TERM HUP
printf 'Controller updated to %s. Recovery files: %s\n' "$version" "$backup"
