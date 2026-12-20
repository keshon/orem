#!/bin/sh
# Legacy rows end at password. New rows add enabled/disabled and an optional creation date subscription token, and allowed route IDs.
candidate=
route_candidate=
route_exports_dirty=false

users_prepare() {
    oremctl prepare-accounts "$ROOT"
}

subscription_feed() {
    oremctl feed "$catalog_file" .state/users
}

replace_user_registry() {
    if [ "$(id -u)" = 0 ]; then
        chown --reference=.state/users "$1" || die 'Could not preserve the registry owner'
    fi
    mv "$1" .state/users
}

users_generate() {
    oremctl export "$catalog_file" "$1"
}

users_cleanup() {
    result=$?
    if [ -n "$candidate" ]; then
        rm -f "$candidate" || printf 'Could not remove the unpublished registry candidate.\n' >&2
        users_generate .state/users || printf 'Could not restore client files; run sh ctl client.\n' >&2
    fi
    if [ -n "$route_candidate" ]; then
        rm -f "$route_candidate" || :
        if [ "$route_exports_dirty" = true ]; then
            (routes_load; users_generate .state/users) ||
                printf 'Could not restore route exports; run sh ctl client.\n' >&2
        fi
    fi
    rmdir "$ROOT/.state/lock"
    exit "$result"
}

users_command() {
    case "$user_action" in
        list) oremctl list "$catalog_file" .state/users; return ;;
        details) oremctl details "$catalog_file" .state/users "${3:-}"; return ;;
        available-routes) oremctl available "$catalog_file" .state/users "$user_name"; return ;;
        link) oremctl link "$catalog_file" .state/users "$user_name" "$profile_route"; return ;;
        routes)
            if [ -z "$selected_routes" ]; then
                oremctl grants "$catalog_file" .state/users "$user_name"
                return
            fi
            ;;
    esac

    candidate=$(mktemp "$ROOT/.state/users.XXXXXX")
    case "$user_action" in
        routes) oremctl change "$catalog_file" .state/users "$user_action" "$user_name" $selected_routes > "$candidate" ;;
        rename) oremctl change "$catalog_file" .state/users "$user_action" "$user_name" "$new_name" > "$candidate" ;;
        *) oremctl change "$catalog_file" .state/users "$user_action" "$user_name" > "$candidate" ;;
    esac

    if cmp -s .state/users "$candidate"; then
        rm -f "$candidate"
        candidate=
        case "$user_action" in
            subscription|subscription-rotate) oremctl subscription "$catalog_file" .state/users "$user_name" ;;
        esac
        return
    fi
    case "$user_action" in
        subscription|subscription-rotate|subscription-revoke) ;;
        rename) ;;
        *)
            if [ -f .state/deployed-mode ] && [ ! -f .state/live-auth ]; then
                die 'Run sh ctl up once to activate live authorization before changing access'
            fi
            ;;
    esac
    case "$user_action" in
        subscription|subscription-rotate|subscription-revoke) ;;
        *) users_generate "$candidate" ;;
    esac
    replace_user_registry "$candidate"
    candidate=
    case "$user_action" in
        subscription|subscription-rotate) oremctl subscription "$catalog_file" .state/users "$user_name" ;;
        add) printf 'Added %s. Private exports: clients/%s/\n' "$user_name" "$user_name" ;;
        remove) printf 'Removed %s and its generated client files.\n' "$user_name" ;;
        password-rotate) printf 'Replaced password for %s. Refresh their profiles.\n' "$user_name" ;;
        rename) printf 'Renamed %s to %s. Private exports: clients/%s/\n' "$user_name" "$new_name" "$new_name" ;;
        enable|disable) printf '%s %sd.\n' "$user_name" "$user_action" ;;
    esac
}
