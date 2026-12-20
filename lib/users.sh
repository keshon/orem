#!/bin/sh
users_prepare() {
    oremctl prepare-accounts "$ROOT"
}

subscription_feed() {
    oremctl feed "$catalog_file" .state/users
}

users_generate() {
    oremctl export "$catalog_file" "$1"
}

users_command() {
    case "$user_action" in
        details) oremctl transaction "$ROOT" user details '' "${3:-}" ;;
        routes) oremctl transaction "$ROOT" user routes "$user_name" $selected_routes ;;
        rename) oremctl transaction "$ROOT" user rename "$user_name" "$new_name" ;;
        link) oremctl transaction "$ROOT" user link "$user_name" "$profile_route" ;;
        *) oremctl transaction "$ROOT" user "$user_action" "$user_name" ;;
    esac
}
