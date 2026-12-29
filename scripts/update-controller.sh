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

enrollment=off
recovery=false
controller_root=$PWD
compose() {
    if [ "$recovery" = true ]; then
        docker compose --project-directory "$controller_root" -f "$backup/compose.yaml" --profile panel "$@"
        return
    fi
    if [ -n "${COMPOSE_FILE:-}" ]; then
        docker compose --profile panel "$@"
        return
    fi
    [ ! -f compose.override.yaml ] || set -- -f compose.override.yaml "$@"
    [ "$enrollment" != on ] || set -- -f deploy/exit/enrollment.compose.yaml --profile enrollment "$@"
    docker compose -f compose.yaml --profile panel "$@"
}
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
enrollment=$(printf '%s\n' "$environment" | sed -n 's/^STACK_ENROLLMENT=//p')
panel_repo=$(printf '%s\n' "$environment" | sed -n 's/^OREM_PANEL_IMAGE=//p')
caddy_repo=$(printf '%s\n' "$environment" | sed -n 's/^OREM_CADDY_IMAGE=//p')
auth_repo=$(printf '%s\n' "$environment" | sed -n 's/^OREM_AUTH_IMAGE=//p')
panel_repo=${panel_repo:-ghcr.io/keshon/orem-panel}
caddy_repo=${caddy_repo:-ghcr.io/keshon/orem-caddy}
auth_repo=${auth_repo:-ghcr.io/keshon/orem-auth}

# An adopted exit can own authorization outside Compose. A stopped service
# still appears in config and must pass the running-container check.
services=$(compose config --services)
for required in panel naive; do
    printf '%s\n' "$services" | grep -Fxq "$required" || fail "Missing controller service: $required"
done
auth_service=
if printf '%s\n' "$services" | grep -Fxq auth; then
    auth_service=auth
fi
for repo in "$panel_repo" "$caddy_repo" ${auth_service:+"$auth_repo"}; do
    printf '%s\n' "$repo" | grep -Eq '^([a-z0-9.-]+(:[0-9]+)?/)?[a-z0-9._/-]+$' ||
        fail "Controller images must be repositories without a tag or digest."
done

if [ -z "$version" ]; then
    git merge-base --is-ancestor "$old_commit" "$upstream" ||
        fail "The current revision is not on the configured upstream branch."
    candidates=$(git rev-list --first-parent "$old_commit..$upstream")
    for candidate in $candidates "$old_commit"; do
        published=true
        for repo in "$panel_repo" "$caddy_repo" ${auth_service:+"$auth_repo"}; do
            if result=$(docker manifest inspect "$repo:$candidate" 2>&1); then
                continue
            fi
            # Missing tags are normal during publication; registry errors are not.
            case "$result" in
                *'no such manifest'*|*'manifest unknown'*|*'MANIFEST_UNKNOWN'*) published=false; break ;;
                *) fail "Cannot query $repo:$candidate: $result" ;;
            esac
        done
        if [ "$published" = true ]; then
            version=$candidate
            break
        fi
    done
    [ -n "$version" ] || fail "No published fast-forward controller release found."
    printf 'Selected published controller release %s\n' "$version"
fi
git merge-base --is-ancestor "$old_commit" "$version" ||
    fail "The requested release is not a fast-forward from the current revision."
git merge-base --is-ancestor "$version" "$upstream" ||
    fail "The requested release is not published on the configured upstream branch."

plan=$(mktemp)
trap 'rm -f "$plan"' EXIT
changed=false
for service in ${auth_service:+"$auth_service"} naive panel; do
    case "$service" in
        auth) repo=$auth_repo; local_image=naive-proxy-auth:local ;;
        naive) repo=$caddy_repo; local_image=naive-proxy-caddy:local ;;
        panel) repo=$panel_repo; local_image=naive-proxy-panel:local ;;
    esac
    container=$(compose ps -q "$service")
    [ -n "$container" ] || fail "The existing $service service must be running."
    [ "$(docker inspect --format '{{.Config.Image}}' "$container")" = "$local_image" ] ||
        fail "$service must use the standard local image tag."
    old_image=$(docker inspect --format '{{.Image}}' "$container")
    docker pull "$repo:$version"
    new_image=$(docker image inspect --format '{{.Id}}' "$repo:$version")
    [ "$old_image" = "$new_image" ] || changed=true
    printf '%s %s %s %s\n' "$service" "$local_image" "$old_image" "$new_image" >> "$plan"
done
if [ "$old_commit" = "$version" ] && [ "$changed" = false ]; then
    printf 'Controller is already running release %s.\n' "$version"
    exit 0
fi

backup=$(mktemp -d "${HOME}/orem-controller-backup.XXXXXXXX")
printf '%s\n' "$old_commit" > "$backup/commit"
cp "$plan" "$backup/images"
compose config > "$backup/compose.yaml"
# Pin the existing project even if the new source changes its default name.
COMPOSE_PROJECT_NAME=$(sed -n 's/^name: //p' "$backup/compose.yaml")
printf '%s\n' "$COMPOSE_PROJECT_NAME" | grep -Eq '^[a-z0-9][a-z0-9_-]*$' ||
    fail "Cannot determine the existing Compose project."
export COMPOSE_PROJECT_NAME
while read -r service local_image old_image new_image; do
    rollback_tag="${local_image%:*}:rollback-$(basename "$backup")"
    docker tag "$old_image" "$rollback_tag"
    printf '%s %s\n' "$service" "$rollback_tag" >> "$backup/rollback-tags"
done < "$plan"
printf 'Recovery files: %s\n' "$backup"

images_ready() {
    while read -r service local_image old_image new_image; do
        expected=$new_image
        [ "$1" != old ] || expected=$old_image
        current=$(compose ps -q "$service") || return 1
        [ -n "$current" ] &&
            [ "$(docker inspect --format '{{.Image}}' "$current")" = "$expected" ] &&
            [ "$(docker inspect --format '{{.State.Running}}' "$current")" = true ] || return 1
        if [ "$service" != panel ]; then
            [ "$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$current")" = healthy ] || return 1
        fi
    done < "$plan"
}

activate() {
    compose up -d --no-build --no-deps --force-recreate --wait --wait-timeout 180 ${auth_service:+"$auth_service"} naive panel
}

restore_images() {
    while read -r service local_image old_image new_image; do
        docker tag "${local_image%:*}:rollback-$(basename "$backup")" "$local_image" || return 1
    done < "$plan"
}

probe() {
    base=http://127.0.0.1:8090
    cookie="$backup/probe-cookie"
    curl -fsS --max-time 10 -o /dev/null "$base/" &&
    curl -fsS --max-time 10 -c "$cookie" -o /dev/null -H 'Content-Type: application/json' -d '{}' "$base/session" &&
    curl -fsS --max-time 20 -b "$cookie" -o /dev/null "$base/details" &&
    curl -fsS --max-time 20 -b "$cookie" -o /dev/null "$base/setup" &&
    curl -fsS --max-time 10 -b "$cookie" -o /dev/null -H 'Content-Type: application/json' -d '{}' "$base/logout"
}

wait_controller() {
    target=$1
    attempt=0
    while [ "$attempt" -lt 12 ]; do
        if images_ready "$target" && probe; then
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
    recovery=true
    printf 'Update failed. Restoring previous controller release.\n' >&2
    if compose stop panel naive ${auth_service:+"$auth_service"} &&
        flock -w 30 8 && flock -w 30 9 &&
        git reset --keep "$old_commit" &&
        restore_bootstrap_script &&
        restore_images &&
        release_state_locks &&
        activate &&
        wait_controller old; then
        printf 'Previous controller restored. Recovery files: %s\n' "$backup" >&2
    else
        printf 'Rollback failed. Recovery files: %s\n' "$backup" >&2
    fi
    rm -f "$plan"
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
compose stop panel naive ${auth_service:+"$auth_service"}
flock -n 8 || fail "Controller runtime is still active."
flock -n 9 || fail "A controller mutation is in progress."
# State writers are stopped; retain certificates and configuration for recovery.
set -- .env .state
[ ! -f compose.override.yaml ] || set -- "$@" compose.override.yaml
[ ! -d clients ] || set -- "$@" clients
for directory in data/node-policy data/caddy data/config; do
    [ ! -d "$directory" ] || set -- "$@" "$directory"
done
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
next_services=$(compose config --services)
if printf '%s\n' "$next_services" | grep -Fxq auth; then
    [ -n "$auth_service" ] || fail "The release changes authorization ownership."
else
    [ -z "$auth_service" ] || fail "The release changes authorization ownership."
fi
while read -r service local_image old_image new_image; do
    docker tag "$new_image" "$local_image"
done < "$plan"
compose run --rm --no-deps naive caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
release_state_locks
activate
wait_controller new || fail "The new controller did not pass its health checks."
trap - INT TERM HUP
trap 'rm -f "$plan"' EXIT
printf 'Controller updated to %s. Recovery files: %s\n' "$version" "$backup"
