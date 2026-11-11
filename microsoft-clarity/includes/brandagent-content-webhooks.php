<?php
/**
 * Brand Agent — WordPress content webhooks (plain-WordPress content sync).
 *
 * Emits push notifications to the Brand Agent backend whenever a post/page is published, edited,
 * unpublished, or deleted, so the backend can incrementally update its Milvus Document index instead
 * of re-crawling the whole site.
 *
 * Unlike the WooCommerce product webhooks in brandagent-webhooks.php (delivered by WC_Webhook, which
 * requires WooCommerce), these are driven by WordPress core hooks and posted directly, so they work on
 * any plain WordPress site. Requests are signed with the dedicated WordPress HMAC contract (X-WordPress-*
 * headers; signature over method + path + timestamp + nonce + sha256(body) + normalized site url +
 * client id), which the backend's WordPressHmac auth scheme validates. This is separate from the
 * WooCommerce product path, which keeps its own X-WooCommerce-* / WooCommerceHmac contract.
 *
 * Delivery: POST {backend}/api/v1/wordpress/webhooks/content/{created|updated|deleted}?store_url=...
 *
 * @package MicrosoftClarity
 */

// Exit if accessed directly
defined( 'ABSPATH' ) || exit;

/**
 * Post types whose changes are synced to the content index. Reuses the same allowlist filter as the
 * content-fetch endpoint so a site that widens one widens both.
 *
 * @return string[]
 */
function brandagent_content_webhook_allowed_types() {
	return apply_filters( 'brandagent_content_fetch_allowed_post_types', array( 'post', 'page' ) );
}

/**
 * Whether content webhooks should currently be emitted. All of the following must hold:
 *   - the store is NOT a WooCommerce store. Content webhooks are the plain-WordPress content path only;
 *     WooCommerce stores sync through the WooCommerce product webhooks (X-WooCommerce-* / WC_Webhook) and
 *     are provisioned with a WooCommerce-keyed secret. Without this guard a WooCommerce store would also
 *     emit its posts/pages here, signed with the wrong (WordPressHmac) contract — a double-emit that fails
 *     backend auth. brandagent_is_woocommerce_store() decides this from the platform recorded with the
 *     stored credential (brandagent_get_hmac_platform()), not from the live plugin state, so the answer
 *     stays stable if WooCommerce is activated or deactivated after onboarding.
 *   - the store is connected (has an HMAC secret);
 *   - the connect handshake completed (BAOauthSuccess);
 *   - the agent has actually been PUBLISHED (BAInjectFrontendScript === 'true'). The backend flips this
 *     via api/config/update only at the end of a successful, RAI-safe publish-agent onboarding — after the
 *     content index is built and the widget is injected (WordPressOnboardingService.OnboardAsync step 4).
 *     Gating on it mirrors WooCommerce, whose webhooks are also created only at publish (the same
 *     BAInjectFrontendScript config-update triggers BrandAgent_Webhooks::create_webhooks). Before publish
 *     there is no Milvus Document collection to apply changes to and the merchant may never publish, so
 *     emitting earlier is wasted work the backend just drops; a blocked/waitlisted (RAI-unsafe) site never
 *     gets the flag, so it never emits. When the agent is later disabled, the flag flips back to 'false'
 *     and emission stops.
 *
 * @return bool
 */
function brandagent_content_webhooks_enabled() {
	if ( brandagent_is_woocommerce_store() ) {
		return false;
	}

	if ( ! brandagent_get_hmac_secret() ) {
		return false;
	}

	if ( (int) get_option( 'BAOauthSuccess' ) !== 1 ) {
		return false;
	}

	// Only after the agent is published and injected (set by the backend at RAI-safe go-live).
	return get_option( 'BAInjectFrontendScript' ) === 'true';
}

/**
 * Build the indexable representation of a single post/page. This is the single source of truth for the
 * content item shape; both the content-fetch endpoint (bulk) and the webhooks (incremental) use it so the
 * two never diverge. Content is returned as the rendered HTML (the_content); tag-stripping / Markdown
 * conversion happens on the Brand Agents server.
 *
 * @param WP_Post $post The post/page.
 * @return array Content item matching the backend WordPressContentItem contract.
 */
function brandagent_build_content_item( $post ) {
	// Page-builder/content filters use the global post even when passed another post's raw body.
	$context_keys = array( 'post', 'id', 'authordata', 'currentday', 'currentmonth', 'page', 'pages', 'multipage', 'more', 'numpages' );
	$previous_context = array();
	foreach ( $context_keys as $key ) {
		if ( array_key_exists( $key, $GLOBALS ) ) {
			$previous_context[ $key ] = $GLOBALS[ $key ];
		}
	}

	try {
		$GLOBALS['post'] = $post;
		setup_postdata( $post );
		$rendered = apply_filters( 'the_content', $post->post_content );

		$cat_terms = wp_get_post_terms( $post->ID, 'category', array( 'fields' => 'names' ) );
		$tag_terms = wp_get_post_terms( $post->ID, 'post_tag', array( 'fields' => 'names' ) );

		// Prefer the featured image; fall back to the first inline image so image-rich posts still get a card
		// image when no thumbnail is set.
		$feature_image = get_the_post_thumbnail_url( $post, 'full' );
		if ( ! $feature_image && preg_match( '/<img[^>]+src=["\']([^"\']+)["\']/i', (string) $rendered, $img_match ) ) {
			$feature_image = $img_match[1];
		}
		$feature_image = $feature_image ? $feature_image : '';

		return array(
			'id'            => (int) $post->ID,
			'type'          => $post->post_type,
			'title'         => get_the_title( $post ),
			'url'           => get_permalink( $post ),
			'feature_image' => $feature_image,
			'content_text'  => $rendered,
			'excerpt'       => has_excerpt( $post ) ? get_the_excerpt( $post ) : '',
			'modified'      => get_post_modified_time( 'c', true, $post ),
			'author'        => get_the_author_meta( 'display_name', $post->post_author ),
			'categories'    => is_wp_error( $cat_terms ) ? array() : array_values( $cat_terms ),
			'tags'          => is_wp_error( $tag_terms ) ? array() : array_values( $tag_terms ),
		);
	} finally {
		// wp_reset_postdata() restores the main query, which may differ from this caller or nested render.
		foreach ( $context_keys as $key ) {
			if ( array_key_exists( $key, $previous_context ) ) {
				$GLOBALS[ $key ] = $previous_context[ $key ];
			} else {
				unset( $GLOBALS[ $key ] );
			}
		}
	}
}

/**
 * Persist delivery for WP-Cron so even the first attempt can inspect the HTTP response without
 * delaying a post save. The public request body and WordPress HMAC contract stay the same.
 *
 * @param string $event One of 'created', 'updated', 'deleted'.
 * @param string $body  JSON request body.
 * @return void
 */
function brandagent_dispatch_content_webhook( $event, $body, $revision_time = null ) {
	if ( ! brandagent_content_webhooks_enabled() ) {
		return;
	}
	brandagent_schedule_content_webhook_retry( $event, $body, 1, 0, $revision_time );
}

/**
 * Build the absolute delivery URL and signed headers for a content webhook. Shared by the hot-path
 * dispatch and the cron retry so the signed path+query and the URL actually posted to never drift: the
 * WordPressHmac signature is computed over method + path+query (exactly as the backend reconstructs it
 * from HttpRequest.Path + QueryString), so any mismatch between the signed path and the delivered URL
 * fails backend verification.
 *
 * Headers are produced by brandagent_wordpress_build_signed_headers() — the single implementation of the
 * WordPressHmac canonical string, whose backend twin is WordPressAuthUtils::BuildInboundCanonicalRequest.
 * Both callers verify brandagent_get_hmac_secret() before reaching here, so the helper's missing-secret
 * WP_Error is unreachable on this path.
 *
 * @param string $event   One of 'created', 'updated', 'deleted'.
 * @param string $body    JSON request body (bound into the signature via its sha256).
 * @param string $backend Backend base URL (already fetched by the caller).
 * @return array [ 0 => absolute URL string, 1 => headers array ].
 */
function brandagent_build_content_webhook_request( $event, $body, $backend ) {
	$store_url      = brandagent_get_connected_store_url();
	$path_and_query = BRANDAGENT_CONTENT_WEBHOOK_BASE_URL . 'content/' . rawurlencode( $event )
		. '?store_url=' . rawurlencode( $store_url );

	$headers                 = brandagent_wordpress_build_signed_headers( $path_and_query, $body, 'POST' );
	$headers['Content-Type'] = 'application/json';

	return array( rtrim( $backend, '/' ) . $path_and_query, $headers );
}

/**
 * Persist outside the autoloaded cron option and outside cache-evictable transients. Cron holds only
 * a small key. Keep one snapshot across attempts, with a one-day cleanup job and a per-post pointer
 * so a pending older save cannot supersede a later edit/delete (even within the same second).
 *
 * @param string $event   One of 'created', 'updated', 'deleted'.
 * @param string $body    JSON request body — the snapshot to redeliver.
 * @param int    $attempt Attempt number this scheduled delivery represents (>= 1).
 * @param int    $delay   Seconds to wait before the retry fires.
 * @return bool Whether the snapshot and delivery job were persisted.
 */
function brandagent_schedule_content_webhook_retry( $event, $body, $attempt, $delay = MINUTE_IN_SECONDS, $revision_time = null, $expected_pending = null ) {
	$item = json_decode( $body, true );
	if ( ! is_array( $item ) || empty( $item['id'] ) || ! in_array( $event, array( 'created', 'updated', 'deleted' ), true ) ) {
		brandagent_log( 'BrandAgent Content Webhook: invalid pending payload', array( 'event' => $event ) );
		return false;
	}
	$connection = hash( 'sha256', brandagent_get_connected_store_url() . "\n" . brandagent_get_hmac_secret() );
	$body_key = 'brandagent_cw_' . md5( $connection . $event . $body );
	$revision_time = null === $revision_time ? microtime( true ) : $revision_time;
	$revision = ( isset( $item['modified'] ) ? $item['modified'] : gmdate( 'c', (int) $revision_time ) ) . '|' . sprintf( '%020.6F', $revision_time ) . '|' . $body_key;
	$previous = get_option( $body_key );
	if ( ( is_array( $expected_pending ) && $previous !== $expected_pending ) || ( false === $expected_pending && false !== $previous ) ) {
		return false;
	}
	$is_retry = (int) $attempt > 1 && is_array( $previous );
	if ( $is_retry && ( false === $previous['body'] || $previous['expires'] <= time() ) ) {
		return false;
	}
	$expires = $is_retry ? $previous['expires'] : time() + DAY_IN_SECONDS;
	// Secure cleanup before persisting a potentially large snapshot. Retries keep the original expiry.
	$cleanup_args = array( $body_key );
	if ( wp_next_scheduled( 'brandagent_expire_content_webhook', $cleanup_args ) !== $expires ) {
		wp_clear_scheduled_hook( 'brandagent_expire_content_webhook', $cleanup_args );
		wp_schedule_single_event( $expires, 'brandagent_expire_content_webhook', $cleanup_args );
	}
	if ( ! wp_next_scheduled( 'brandagent_expire_content_webhook', $cleanup_args ) ) {
		brandagent_log( 'BrandAgent Content Webhook: cleanup scheduling failed', array( 'event' => $event ) );
		return false;
	}
	$pending = array(
		'body'       => $body,
		'post_id'    => (int) $item['id'],
		'expires'    => $expires,
		'connection' => $connection,
		'revision'   => $revision,
	);
	// An active retry must not rewrite a newer same-body delivery while an HTTP attempt is in flight.
	if ( $is_retry ) {
		$pending = $previous;
	} elseif ( ! add_option( $body_key, $pending, '', false ) ) {
		// Legacy migration can create a delivery, but cannot adopt or overwrite a newer save.
		if ( false === $expected_pending || ( get_option( $body_key ) !== $pending && ! update_option( $body_key, $pending, false ) ) ) {
			brandagent_log( 'BrandAgent Content Webhook: pending persistence failed', array( 'event' => $event ) );
			return false;
		}
	}
	if ( 1 === (int) $attempt ) {
		global $wpdb;
		$latest_key = 'brandagent_cw_latest_' . (int) $item['id'];
		// Atomic ordering prevents an overlapping older save from replacing a newer pending revision.
		$written = $wpdb->query( $wpdb->prepare(
			"INSERT INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no') ON DUPLICATE KEY UPDATE option_value = GREATEST(option_value, VALUES(option_value))",
			$latest_key, $revision
		) );
		wp_cache_delete( $latest_key, 'options' );
		wp_cache_delete( 'notoptions', 'options' );
		if ( false === $written || substr( (string) get_option( $latest_key ), -strlen( $body_key ) ) !== $body_key ) {
			brandagent_log( 'BrandAgent Content Webhook: pending revision persistence failed', array( 'event' => $event ) );
			brandagent_clear_content_webhook_retry( $body_key, $pending );
			return false;
		}
	}

	$args = array( $event, $body_key, (int) $attempt, $pending['revision'] );
	if ( ! wp_next_scheduled( 'brandagent_retry_content_webhook', $args ) ) {
		wp_schedule_single_event( time() + (int) $delay, 'brandagent_retry_content_webhook', $args );
	}
	$scheduled = (bool) wp_next_scheduled( 'brandagent_retry_content_webhook', $args );
	if ( ! $scheduled ) {
		brandagent_log( 'BrandAgent Content Webhook: scheduling failed', array( 'event' => $event, 'attempt' => (int) $attempt ) );
		brandagent_clear_content_webhook_retry( $body_key, $pending );
		return false;
	}
	return true;
}

/**
 * Remove a completed/expired snapshot and its latest-revision pointer without clearing a newer save.
 */
function brandagent_clear_content_webhook_retry( $body_key, $expected_pending = null ) {
	if ( ! preg_match( '/^brandagent_cw_[a-f0-9]{32}$/', $body_key ) ) {
		return;
	}
	$pending = null === $expected_pending ? get_option( $body_key ) : $expected_pending;
	global $wpdb;
	$body = is_array( $pending ) ? $pending['body'] : get_transient( $body_key );
	$item = is_string( $body ) ? json_decode( $body, true ) : null;
	// Retain a tiny completed marker until expiry. Clearing the latest pointer immediately would let
	// an older same-second save retry after this successful delivery and become current again.
	if ( is_array( $pending ) && $pending['expires'] > time() ) {
		$expected_value = maybe_serialize( $pending );
		$pending['body'] = false;
		$wpdb->query( $wpdb->prepare(
			"UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND option_value = %s",
			maybe_serialize( $pending ), $body_key, $expected_value
		) );
		wp_cache_delete( $body_key, 'options' );
		delete_transient( $body_key );
		return;
	}
	$post_id = is_array( $pending ) ? $pending['post_id'] : ( is_array( $item ) && isset( $item['id'] ) ? $item['id'] : 0 );
	$latest_key = 'brandagent_cw_latest_' . (int) $post_id;
	$latest = $post_id ? get_option( $latest_key ) : false;
	if ( is_array( $pending ) ) {
		// Do not expire a new same-body delivery that replaced this record after our read.
		$deleted = $wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name = %s AND option_value = %s", $body_key, maybe_serialize( $pending ) ) );
		wp_cache_delete( $body_key, 'options' );
		if ( ! $deleted ) {
			return;
		}
	}
	if ( $post_id ) {
		if ( substr( (string) $latest, -strlen( $body_key ) ) === $body_key ) {
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name = %s AND option_value = %s", $latest_key, $latest ) );
			wp_cache_delete( $latest_key, 'options' );
		}
	}
	delete_transient( $body_key );
}
/** An already-running old cleanup job must not complete a renewed same-body delivery. */
function brandagent_expire_content_webhook( $body_key ) {
	$pending = get_option( $body_key );
	if ( ! is_array( $pending ) ) {
		return;
	}
	if ( $pending['expires'] > time() ) {
		$args = array( $body_key );
		if ( wp_next_scheduled( 'brandagent_expire_content_webhook', $args ) !== $pending['expires'] ) {
			wp_clear_scheduled_hook( 'brandagent_expire_content_webhook', $args );
			wp_schedule_single_event( $pending['expires'], 'brandagent_expire_content_webhook', $args );
		}
		return;
	}
	brandagent_clear_content_webhook_retry( $body_key, $pending );
}
add_action( 'brandagent_expire_content_webhook', 'brandagent_expire_content_webhook', 10, 1 );

/** Remove this site's pending deliveries and non-autoloaded snapshots on uninstall. */
function brandagent_delete_content_webhook_retries() {
	foreach ( (array) _get_cron_array() as $timestamp => $hooks ) {
		foreach ( array( 'brandagent_retry_content_webhook', 'brandagent_expire_content_webhook' ) as $hook ) {
			if ( isset( $hooks[ $hook ] ) ) {
				foreach ( $hooks[ $hook ] as $job ) {
					wp_unschedule_event( $timestamp, $hook, $job['args'] );
				}
			}
		}
	}
	global $wpdb;
	$names = $wpdb->get_col( $wpdb->prepare( "SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like( 'brandagent_cw_' ) . '%' ) );
	foreach ( $names as $name ) {
		delete_option( $name );
	}
}

/** Deliver in cron with fresh HMAC headers, checking visibility and supersession before every attempt. */
function brandagent_retry_content_webhook( $event, $body_key, $attempt = 1, $delivery_revision = null ) {
	if ( ! preg_match( '/^brandagent_cw_[a-f0-9]{32}$/', $body_key ) || ! in_array( $event, array( 'created', 'updated', 'deleted' ), true ) ) {
		return;
	}
	$pending = get_option( $body_key );
	// Legacy transient jobs have three arguments; new jobs own only their scheduled revision.
	if ( null !== $delivery_revision && ( ! is_array( $pending ) || ! isset( $pending['revision'] ) || $pending['revision'] !== $delivery_revision ) ) {
		return;
	}
	// Re-check the same gate as the initial dispatch: a store that disconnected or became a WooCommerce
	// store between scheduling and firing must not deliver.
	if ( ! brandagent_content_webhooks_enabled() ) {
		brandagent_clear_content_webhook_retry( $body_key, $pending );
		return;
	}

	// Consume retries scheduled before the plugin upgrade as well as new durable options.
	$body = is_array( $pending ) ? $pending['body'] : get_transient( $body_key );
	if ( false === $body ) {
		return;
	}
	$connection = hash( 'sha256', brandagent_get_connected_store_url() . "\n" . brandagent_get_hmac_secret() );
	$item = json_decode( $body, true );
	$post = is_array( $item ) && ! empty( $item['id'] ) ? get_post( (int) $item['id'] ) : null;
	$latest = is_array( $item ) && ! empty( $item['id'] ) ? get_option( 'brandagent_cw_latest_' . (int) $item['id'] ) : false;
	$public = $post instanceof WP_Post && 'publish' === $post->post_status && brandagent_content_webhook_eligible_post( $post );
	if ( ! is_array( $item ) || empty( $item['id'] ) ||
		( is_array( $pending ) && ( $pending['expires'] <= time() || ! hash_equals( $pending['connection'], $connection ) ) ) ||
		( $latest && substr( $latest, -strlen( $body_key ) ) !== $body_key ) ||
		( 'deleted' === $event ? $public : ( ! $public || ! isset( $item['modified'] ) || $item['modified'] !== get_post_modified_time( 'c', true, $post ) ) ) ) {
		brandagent_log( 'BrandAgent Content Webhook: expired or superseded delivery skipped', array( 'event' => $event ) );
		brandagent_clear_content_webhook_retry( $body_key, $pending );
		return;
	}

	$secret = brandagent_get_hmac_secret();
	if ( ! $secret ) {
		brandagent_clear_content_webhook_retry( $body_key, $pending );
		return;
	}

	$backend = BrandAgent_Config::get_backend_base_url();
	if ( empty( $backend ) ) {
		brandagent_clear_content_webhook_retry( $body_key, $pending );
		return;
	}

	list( $url, $headers ) = brandagent_build_content_webhook_request( $event, $body, $backend );

	$response = wp_remote_post( $url, array(
		'timeout'  => 10,
		'blocking' => true,
		'headers'  => $headers,
		'body'     => $body,
	) );

	$should_retry  = false;
	$error_message = '';
	$code = 0;

	if ( is_wp_error( $response ) ) {
		$should_retry  = true;
		$error_message = $response->get_error_message();
	} else {
		$code = (int) wp_remote_retrieve_response_code( $response );
		// Retry only transient failures: no response (0), throttling (429), or server errors (5xx). Other
		// 4xx (400/401/404/...) are deterministic — re-sending the same body fails identically — so we stop
		// and leave recovery to a later edit or full reconciliation.
		if ( 0 === $code || 429 === $code || $code >= 500 ) {
			$should_retry  = true;
			$error_message = 'HTTP ' . $code;
		}
	}

	if ( ! $should_retry ) {
		brandagent_clear_content_webhook_retry( $body_key, $pending );
		brandagent_log( $code >= 200 && $code < 300 ? 'BrandAgent Content Webhook: delivery succeeded' : 'BrandAgent Content Webhook: terminal HTTP failure',
			array( 'event' => $event, 'attempt' => (int) $attempt, 'status' => $code ) );
		return;
	}

	$max_attempts = 5;
	if ( (int) $attempt >= $max_attempts ) {
		brandagent_clear_content_webhook_retry( $body_key, $pending );
		brandagent_log(
			'BrandAgent Content Webhook: retry attempts exhausted; giving up',
			array( 'event' => $event, 'attempt' => (int) $attempt, 'error' => $error_message )
		);
		return;
	}

	$next_attempt = (int) $attempt + 1;
	// Exponential backoff capped at 1h: 1, 2, 4, 8 minutes for attempts 1..4.
	$delay_seconds = min( HOUR_IN_SECONDS, (int) pow( 2, (int) $attempt - 1 ) * MINUTE_IN_SECONDS );

	brandagent_log(
		'BrandAgent Content Webhook: scheduling retry',
		array(
			'event'         => $event,
			'attempt'       => (int) $attempt,
			'next_attempt'  => $next_attempt,
			'delay_seconds' => $delay_seconds,
			'error'         => $error_message,
		)
	);

	// Persist/schedule the successor before removing any legacy transient snapshot.
	if ( brandagent_schedule_content_webhook_retry( $event, $body, $next_attempt, $delay_seconds, null, $pending ) && get_option( $body_key ) === false ) {
		delete_transient( $body_key );
	}
}
add_action( 'brandagent_retry_content_webhook', 'brandagent_retry_content_webhook', 10, 4 );

/**
 * Emit a create/update webhook carrying the full content item.
 *
 * @param string  $event 'created' or 'updated'.
 * @param WP_Post $post  The post/page.
 * @return void
 */
function brandagent_send_content_upsert_webhook( $event, $post, $revision_time = null ) {
	brandagent_dispatch_content_webhook( $event, wp_json_encode( brandagent_build_content_item( $post ) ), $revision_time );
}

/**
 * Emit a delete webhook carrying just the id/type (the backend removes the doc by deterministic id).
 *
 * @param int    $post_id   The post/page id.
 * @param string $post_type The post type.
 * @return void
 */
function brandagent_send_content_delete_webhook( $post_id, $post_type, $revision_time = null ) {
	brandagent_dispatch_content_webhook( 'deleted', wp_json_encode( array(
		'id'   => (int) $post_id,
		'type' => $post_type,
	) ), $revision_time );
}

/**
 * Record a pending content event for this request and flush it on shutdown, instead of dispatching
 * inline from transition_post_status.
 *
 * Two reasons to defer. First, timing: transition_post_status fires inside wp_insert_post(), before the
 * REST controller runs handle_featured_media(), handle_terms() and the registered-meta writes — so on the
 * ordinary block-editor flow (write post, set featured image + category, Publish) an inline build ships
 * feature_image:"", categories:[] and tags:[], and stays wrong until some later unrelated edit re-fires
 * the hook. On create_item it is guaranteed wrong because handle_featured_media() always runs after the
 * insert. Building on shutdown means terms, meta and the featured image are already persisted. (We stay on
 * shutdown rather than wp_after_insert_post because the plugin's readme.txt floor is WP 4.0 and that hook
 * is 5.6+.) Second, dedup: with meta boxes registered a single Gutenberg save runs wp_update_post more
 * than once, so keying by post id collapses the repeated saves to one delivery (one the_content render).
 *
 * The shutdown flush is registered exactly once per request — on the first queued event — and its closure
 * captures $queued by reference so entries added by later calls in the same request are still seen.
 *
 * Deletes from before_delete_post are NOT routed here: the row is gone by shutdown, so that handler must
 * dispatch inline.
 *
 * @param int    $post_id   The post/page id.
 * @param string $event     'created', 'updated' or 'deleted'.
 * @param string $post_type Post type, required for the delete payload (build re-fetches the post for upserts).
 * @return void
 */
function brandagent_queue_content_event( $post_id, $event, $post_type = '' ) {
	static $queued = array();

	if ( empty( $queued ) ) {
		add_action( 'shutdown', function () use ( &$queued ) {
			foreach ( $queued as $id => $pending ) {
				if ( 'deleted' === $pending['event'] ) {
					brandagent_send_content_delete_webhook( $id, $pending['type'], $pending['revision_time'] );
					continue;
				}

				$post = get_post( $id );
				if ( $post instanceof WP_Post ) {
					brandagent_send_content_upsert_webhook( $pending['event'], $post, $pending['revision_time'] );
				}
			}
		} );
	}

	$queued[ (int) $post_id ] = array(
		'event' => $event,
		'type'  => $post_type,
		'revision_time' => microtime( true ),
	);
}

/**
 * Whether a post is eligible for content webhooks (allowed type, not a revision/autosave, not
 * password-protected). Password-protected posts are excluded to stay identical to the bulk content-fetch
 * endpoint, which filters them out via has_password=false — otherwise gated content would leak into the
 * index through the incremental path but never appear in a full fetch.
 *
 * @param WP_Post|int $post Post object or id.
 * @return bool
 */
function brandagent_content_webhook_eligible_post( $post ) {
	if ( defined( 'DOING_AUTOSAVE' ) && DOING_AUTOSAVE ) {
		return false;
	}

	$post = get_post( $post );
	if ( ! $post instanceof WP_Post ) {
		return false;
	}

	if ( wp_is_post_revision( $post ) || wp_is_post_autosave( $post ) ) {
		return false;
	}

	if ( '' !== $post->post_password ) {
		return false;
	}

	return in_array( $post->post_type, brandagent_content_webhook_allowed_types(), true );
}

/**
 * Core create/update/unpublish signal. transition_post_status fires on every insert/update with both the
 * old and new status, so it is the single source of truth:
 *   - non-publish  -> publish      : created (when the new state is indexable)
 *   - publish      -> publish       : updated when still indexable; deleted when it just became
 *                                     non-indexable (password added, or post type left the allowlist)
 *   - publish      -> not-publish   : deleted (unpublished / trashed — remove from the index)
 * Draft-to-draft edits are never indexed, so they are ignored.
 *
 * Eligibility is evaluated per-branch rather than as a single up-front gate: gating the whole handler on
 * brandagent_content_webhook_eligible_post() would suppress the delete when a live, indexed post becomes
 * gated/non-indexable, leaving that content exposed in the backend index.
 *
 * @param string  $new_status New post status.
 * @param string  $old_status Previous post status.
 * @param WP_Post $post       The post.
 * @return void
 */
function brandagent_on_transition_post_status( $new_status, $old_status, $post ) {
	if ( ! brandagent_content_webhooks_enabled() ) {
		return;
	}

	// Structural guard only (never act on autosaves/revisions or a non-post). Deliberately narrower than
	// brandagent_content_webhook_eligible_post(): password / allowlist eligibility is applied per-branch
	// below so a transition from indexable to non-indexable can still emit a delete.
	if ( defined( 'DOING_AUTOSAVE' ) && DOING_AUTOSAVE ) {
		return;
	}
	if ( ! $post instanceof WP_Post || wp_is_post_revision( $post ) || wp_is_post_autosave( $post ) ) {
		return;
	}

	$was_published   = ( 'publish' === $old_status );
	$is_published    = ( 'publish' === $new_status );
	$upsert_eligible = brandagent_content_webhook_eligible_post( $post );

	if ( $is_published && ! $was_published ) {
		// Newly published: index it only if indexable. A post first published already gated (password /
		// non-allowlisted type) was never in the index, so there is nothing to delete.
		if ( $upsert_eligible ) {
			brandagent_queue_content_event( $post->ID, 'created' );
		}
	} elseif ( $is_published && $was_published ) {
		// Edit of a live post. Still indexable -> upsert the new content. Just became non-indexable while
		// staying published (password added, or post type moved out of the allowlist) -> delete so gated
		// content is not left in the index. Deleting a doc that was never indexed is a safe backend no-op.
		if ( $upsert_eligible ) {
			brandagent_queue_content_event( $post->ID, 'updated' );
		} else {
			brandagent_queue_content_event( $post->ID, 'deleted', $post->post_type );
		}
	} elseif ( ! $is_published && $was_published ) {
		// Unpublished / trashed -> always remove from the index.
		brandagent_queue_content_event( $post->ID, 'deleted', $post->post_type );
	}
}
add_action( 'transition_post_status', 'brandagent_on_transition_post_status', 10, 3 );

/**
 * Permanent deletion (emptying trash / wp_delete_post). transition_post_status does not fire here, so
 * this ensures a hard-deleted post is removed from the index. Deleting an already-removed document is a
 * safe no-op on the backend, so the overlap with the trash transition above is harmless.
 *
 * @param int $post_id The post id being deleted.
 * @return void
 */
function brandagent_on_before_delete_post( $post_id ) {
	if ( ! brandagent_content_webhooks_enabled() ) {
		return;
	}

	// Reuse the shared eligibility predicate so the delete path applies the exact same rules
	// (allowed type, not a revision/autosave, not password-protected) as create/update.
	if ( ! brandagent_content_webhook_eligible_post( $post_id ) ) {
		return;
	}

	$post = get_post( $post_id );
	brandagent_send_content_delete_webhook( $post->ID, $post->post_type );
}
add_action( 'before_delete_post', 'brandagent_on_before_delete_post', 10, 1 );
