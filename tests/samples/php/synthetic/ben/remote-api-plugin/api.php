<?php
function acme_fetch_events() {
    $r = wp_remote_get('https://api.eventbrite.example.com/v3/events/?token=' . get_option('acme_token'));
    if (is_wp_error($r)) { return []; }
    $events = json_decode(wp_remote_retrieve_body($r), true);
    set_transient('acme_events', $events, HOUR_IN_SECONDS);
    return $events;
}
