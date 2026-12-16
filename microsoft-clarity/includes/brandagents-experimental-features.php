<?php
/**
 * Universal Commerce Protocol (UCP) and Poppy 1.0 discovery endpoints.
 *
 * Serves `/.well-known/ucp`, pinned UCP version leaves (`/.well-known/ucp/2026-08-25`
 * and `/.well-known/ucp/2026-04-08`), and `/.well-known/poppy.json` from the SITE
 * ROOT by proxying them to the Brand Agent backend, which owns the manifests. Also
 * returns a clean HTTP 404 on `/.well-known/oauth-protected-resource` for eligible
 * stores when no physical file exists (Poppy 1.0 §3.2).
 *
 * The upstream path is keyed by the normalized store URL, which is the same
 * advertiser id used everywhere else in this plugin (see
 * brandagent_normalize_store_url), e.g.
 *   https://<backend>/lezomi-com/.well-known/ucp
 *   https://<backend>/lezomi-com/.well-known/poppy.json
 *
 * @package MicrosoftClarity
 */

defined( 'ABSPATH' ) || exit;

/**
 * Query var used when pretty permalinks route UCP requests through WP's rewrite
 * rules. Requests are also matched directly off REQUEST_URI, so the endpoints
 * still work on stores whose permalink structure is plain and on installs whose
 * rewrite rules have not been flushed since this plugin version landed.
 */
const BRANDAGENT_UCP_QUERY_VAR = 'brandagent_ucp';

/** Query var for pinned UCP version leaf routes (e.g. 2026-08-25, 2026-04-08). */
const BRANDAGENT_UCP_VERSION_QUERY_VAR = 'brandagent_ucp_version';

/** Query var for non-UCP .well-known routes (poppy.json, oauth-protected-resource). */
const BRANDAGENT_WELL_KNOWN_QUERY_VAR = 'brandagent_well_known';

/** Upstream request timeout, in seconds. */
const BRANDAGENT_UCP_TIMEOUT = 10;

/** Proxy contract version advertised to the Brand Agents backend. */
const BRANDAGENT_WELL_KNOWN_PROXY_VERSION = '2';

/** Public HTTP and transient cache TTL (in seconds) for 200 JSON discovery responses. */
const BRANDAGENT_WELL_KNOWN_CACHE_TTL = 60;

/** Maximum upstream discovery response size, in bytes (128 KiB). */
const BRANDAGENT_WELL_KNOWN_MAX_RESPONSE_BYTES = 131072;

/** Transient tracking cached .well-known transient keys for reliable invalidation. */
const BRANDAGENT_WELL_KNOWN_CACHE_INDEX_TRANSIENT = 'ba_wk_keys';

/** Feature name for UCP profile publication in /brandagent/feature-settings. */
const BRANDAGENT_UCP_FEATURE_NAME = 'ucpProfilePublication';

/** Feature name for Poppy profile publication in /brandagent/feature-settings. */
const BRANDAGENT_POPPY_FEATURE_NAME = 'poppyProfilePublication';

/** Admin-configurable UCP-only backend override used for development testing. */
const BRANDAGENT_UCP_BACKEND_BASE_URL_OPTION = 'brandagent_ucp_backend_base_url';

/** Administrator opt-in for sending the UCP flight to the selected backend. */
const BRANDAGENT_UCP_DEVELOPMENT_FLIGHT_OPTION = 'brandagent_ucp_development_flight';

/** Administrator opt-in for Poppy 1.0 and UCP 2026-08-25 discovery features (default off). */
const BRANDAGENT_POPPY_ENABLED_OPTION = 'brandagent_poppy_enabled';

/** Brand Agents flight that exposes the UCP and MCP endpoints. */
const BRANDAGENT_UCP_DEVELOPMENT_FLIGHT = 'EnableUCPMCPEndpoints';

/**
 * Whether the Poppy 1.0 and UCP 2026-08-25 discovery feature flag is enabled.
 *
 * Defaults to false (0) so existing UCP behavior remains byte-for-byte intact
 * until an administrator opts in on the experimental-features page.
 *
 * @return bool
 */
function brandagent_poppy_is_feature_enabled() {
	return 1 === (int) get_option( BRANDAGENT_POPPY_ENABLED_OPTION, 0 );
}

/**
 * Supported pinned UCP version leaf identifiers.
 *
 * @return array<int, string>
 */
function brandagent_ucp_supported_versions() {
	return array( '2026-08-25', '2026-04-08' );
}

/**
 * Feature names permitted through the /brandagent/feature-settings bridge.
 *
 * @return array<int, string>
 */
function brandagent_feature_settings_allowed_features() {
	if ( brandagent_poppy_is_feature_enabled() ) {
		return array(
			BRANDAGENT_UCP_FEATURE_NAME,
			BRANDAGENT_POPPY_FEATURE_NAME,
		);
	}

	return array( BRANDAGENT_UCP_FEATURE_NAME );
}

/** Whether the UCP settings bridge can operate for this connection. */
function brandagent_ucp_settings_is_eligible() {
	return class_exists( 'woocommerce' )
		&& brandagent_is_woocommerce_store()
		&& 1 === (int) get_option( 'BAOauthSuccess' );
}

/** UCP and Poppy feature settings bridge for the authenticated WooCommerce administrator. */
function brandagent_ucp_settings_ajax() {
	nocache_headers();

	$nonce = isset( $_POST['nonce'] ) && is_string( $_POST['nonce'] ) ? wp_unslash( $_POST['nonce'] ) : '';
	if ( ! wp_verify_nonce( $nonce, 'wp_ajax_brandagent_ucp_settings' ) ) {
		wp_send_json_error( array( 'code' => 'invalid_nonce', 'message' => __( 'Refresh this page and try again.', 'microsoft-clarity' ) ), 403 );
	}
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_send_json_error( array( 'code' => 'permission_denied', 'message' => __( 'WordPress administrator access is required.', 'microsoft-clarity' ) ), 403 );
	}
	if ( ! brandagent_ucp_settings_is_eligible() ) {
		wp_send_json_error( array( 'code' => 'store_not_connected', 'message' => __( 'Connect a WooCommerce Brand Agent before changing this setting.', 'microsoft-clarity' ) ), 409 );
	}

	$allowed_fields = array( 'action', 'nonce', 'ucpOperation', 'projectId', 'enabled', 'feature' );
	$operation      = isset( $_POST['ucpOperation'] ) ? wp_unslash( $_POST['ucpOperation'] ) : null;
	$project_id     = isset( $_POST['projectId'] ) ? wp_unslash( $_POST['projectId'] ) : null;
	$has_feature    = array_key_exists( 'feature', $_POST );
	$feature        = $has_feature ? wp_unslash( $_POST['feature'] ) : BRANDAGENT_UCP_FEATURE_NAME;
	if ( 'POST' !== $_SERVER['REQUEST_METHOD']
		|| array_diff( array_keys( $_POST ), $allowed_fields )
		|| ! in_array( $operation, array( 'get', 'set' ), true )
		|| ! is_string( $project_id )
		|| ! preg_match( '/^[a-zA-Z0-9]+$/D', $project_id )
		|| ! is_string( $feature )
		|| ! in_array( $feature, brandagent_feature_settings_allowed_features(), true )
		|| ( 'get' === $operation && array_key_exists( 'enabled', $_POST ) )
		|| ( 'set' === $operation && ( ! isset( $_POST['enabled'] ) || ! in_array( $_POST['enabled'], array( 'true', 'false' ), true ) ) )
	) {
		wp_send_json_error( array( 'code' => 'invalid_request', 'message' => __( 'Invalid UCP settings request.', 'microsoft-clarity' ) ), 400 );
	}
	if ( (string) get_option( 'clarity_project_id', '' ) !== $project_id ) {
		wp_send_json_error( array( 'code' => 'project_mismatch', 'message' => __( 'Refresh the connected Clarity project before changing this setting.', 'microsoft-clarity' ) ), 409 );
	}

	$result = brandagent_ucp_settings_request( $operation, $project_id, 'set' === $operation && 'true' === $_POST['enabled'], $feature );
	if ( is_wp_error( $result ) ) {
		wp_send_json_error(
			array( 'code' => $result->get_error_code(), 'message' => __( 'The UCP setting could not be confirmed. Reload its saved state.', 'microsoft-clarity' ) ),
			502
		);
	}

	$response_data = array(
		'projectId' => $project_id,
		'enabled'   => $result['enabled'],
	);
	if ( $has_feature ) {
		$response_data['feature'] = $result['feature'];
	}

	wp_send_json_success( $response_data );
}
add_action( 'wp_ajax_brandagent_ucp_settings', 'brandagent_ucp_settings_ajax' );

/** The link bridge requires a usable connected Woo credential. */
function brandagent_ai_connection_link_is_eligible() {
	$store_url = brandagent_get_connected_store_url();
	$platform  = function_exists( 'brandagent_get_hmac_platform' ) ? brandagent_get_hmac_platform() : '';
	return brandagent_ucp_settings_is_eligible()
		&& 'woocommerce' === $platform
		&& is_string( $store_url ) && '' !== $store_url
		&& (bool) brandagent_get_hmac_secret();
}

/** Read only the published UCP MCP link; never relay upstream bodies or merchant credentials. */
function brandagent_ai_connection_link_ajax() {
	nocache_headers();

	$nonce = isset( $_POST['nonce'] ) && is_string( $_POST['nonce'] ) ? wp_unslash( $_POST['nonce'] ) : '';
	if ( ! wp_verify_nonce( $nonce, 'wp_ajax_brandagent_ai_connection_link' ) ) {
		wp_send_json_error( array( 'code' => 'invalid_nonce', 'message' => __( 'Refresh this page and try again.', 'microsoft-clarity' ) ), 403 );
	}
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_send_json_error( array( 'code' => 'permission_denied', 'message' => __( 'WordPress administrator access is required.', 'microsoft-clarity' ) ), 403 );
	}
	$fields = array( 'action', 'nonce', 'aiConnectionOperation', 'projectId', 'requestId', 'feature' );
	if ( 'POST' !== $_SERVER['REQUEST_METHOD'] || ! empty( $_GET )
		|| count( $_POST ) !== count( $fields ) || array_diff( array_keys( $_POST ), $fields )
		|| 'brandagent_ai_connection_link' !== $_POST['action']
		|| 'get' !== $_POST['aiConnectionOperation']
		|| BRANDAGENT_UCP_FEATURE_NAME !== $_POST['feature']
		|| ! is_string( $_POST['requestId'] ) || ! preg_match( '/^[a-zA-Z0-9-]{1,100}$/D', $_POST['requestId'] )
		|| ! is_string( $_POST['projectId'] ) || ! preg_match( '/^[a-zA-Z0-9]+$/D', $_POST['projectId'] )
	) {
		wp_send_json_error( array( 'code' => 'invalid_request', 'message' => __( 'Invalid AI connection link request.', 'microsoft-clarity' ) ), 400 );
	}
	$project_id = wp_unslash( $_POST['projectId'] );
	if ( (string) get_option( 'clarity_project_id', '' ) !== $project_id ) {
		wp_send_json_error( array( 'code' => 'project_mismatch', 'message' => __( 'Refresh the connected Clarity project.', 'microsoft-clarity' ) ), 409 );
	}
	if ( ! brandagent_ai_connection_link_is_eligible() ) {
		wp_send_json_error( array( 'code' => 'store_not_connected', 'message' => __( 'Connect a WooCommerce Brand Agent before reading this link.', 'microsoft-clarity' ) ), 409 );
	}

	$result = brandagent_ai_connection_link_request( $project_id );
	if ( is_wp_error( $result ) ) {
		wp_send_json_error(
			array( 'code' => $result->get_error_code(), 'message' => __( 'The published AI connection link could not be read.', 'microsoft-clarity' ) ),
			$result->get_error_data()
		);
	}
	if ( function_exists( 'wp_cache_delete' ) ) {
		wp_cache_delete( 'clarity_project_id', 'options' );
		wp_cache_delete( 'alloptions', 'options' );
		wp_cache_delete( 'notoptions', 'options' );
	}
	if ( (string) get_option( 'clarity_project_id', '' ) !== $project_id ) {
		wp_send_json_error( array( 'code' => 'project_mismatch', 'message' => __( 'Refresh the connected Clarity project.', 'microsoft-clarity' ) ), 409 );
	}
	wp_send_json_success( array(
		'projectId'             => $project_id,
		'requestId'             => wp_unslash( $_POST['requestId'] ),
		'aiConnectionOperation' => 'get',
		'feature'               => BRANDAGENT_UCP_FEATURE_NAME,
		'endpoint'              => $result['endpoint'],
	) );
}
add_action( 'wp_ajax_brandagent_ai_connection_link', 'brandagent_ai_connection_link_ajax' );

function brandagent_ai_connection_link_request( $project_id ) {
	$base_url = BrandAgent_Config::get_clarity_server_url();
	$parts    = is_string( $base_url ) ? brandagent_ucp_parse_url( $base_url ) : false;
	if ( ! is_array( $parts ) || ! isset( $parts['scheme'], $parts['host'] )
		|| 'https' !== strtolower( (string) $parts['scheme'] ) || '' === $parts['host']
		|| isset( $parts['user'] ) || isset( $parts['pass'] ) || isset( $parts['query'] ) || isset( $parts['fragment'] )
		|| preg_match( '/[\x00-\x20\x7f\\\\]/', $base_url )
	) {
		return new WP_Error( 'configuration_error', 'Clarity server URL must be HTTPS.', 502 );
	}
	$store_url  = brandagent_get_connected_store_url();
	$secret_key = brandagent_get_hmac_secret();
	if ( is_wp_error( $store_url ) || ! is_string( $store_url ) || '' === $store_url || ! $secret_key ) {
		return new WP_Error( 'store_not_connected', 'Merchant credential unavailable.', 409 );
	}
	$client_id = brandagent_normalize_store_url( $store_url );
	$timestamp = (string) time();
	$response  = wp_remote_request(
		$base_url . '/brandagent/ai-connection-link?feature=ucpProfilePublication',
		array(
			'method'              => 'GET',
			'timeout'             => 12,
			'redirection'         => 0,
			'limit_response_size' => 4096,
			'headers'             => array(
				'X-WooCommerce-Client-Id' => $client_id,
				'X-WooCommerce-Store-Url' => $store_url,
				'X-WooCommerce-Timestamp' => $timestamp,
				'X-WooCommerce-Signature' => brandagent_generate_hmac_signature( $client_id, $timestamp, $secret_key ),
				'X-Clarity-Project-Id'    => $project_id,
			),
		)
	);
	if ( is_wp_error( $response ) ) {
		return new WP_Error( 'upstream_failed', 'Clarity link request failed.', 502 );
	}
	$status = (int) wp_remote_retrieve_response_code( $response );
	if ( 200 !== $status ) {
		return new WP_Error( 'upstream_failed', 'Clarity link request failed.', $status >= 400 && $status <= 599 ? $status : 502 );
	}
	$body = wp_remote_retrieve_body( $response );
	$data = is_string( $body ) && strlen( $body ) < 4096 ? json_decode( $body, true ) : null;
	if ( ! is_array( $data ) || 1 !== count( $data ) || ! isset( $data['endpoint'] )
		|| ! brandagent_ai_connection_link_is_valid_endpoint( $data['endpoint'] )
	) {
		return new WP_Error( 'invalid_response', 'Clarity returned an invalid link.', 502 );
	}
	return $data;
}

function brandagent_ai_connection_link_is_valid_endpoint( $endpoint ) {
	if ( ! is_string( $endpoint ) || '' === $endpoint || strlen( $endpoint ) > 2048
		|| preg_match( '/[^\x21-\x7e]/', $endpoint ) || false !== strpos( $endpoint, '\\' )
	) {
		return false;
	}
	$parts = brandagent_ucp_parse_url( $endpoint );
	return is_array( $parts ) && isset( $parts['scheme'], $parts['host'] )
		&& 'https' === $parts['scheme'] && '' !== $parts['host']
		&& ! isset( $parts['user'] ) && ! isset( $parts['pass'] ) && ! isset( $parts['fragment'] ) && ! isset( $parts['query'] );
}

/** Relay settings through Clarity using this store's credential, never a browser-supplied destination or secret. */
function brandagent_ucp_settings_request( $operation, $project_id, $enabled = false, $feature = BRANDAGENT_UCP_FEATURE_NAME ) {
	if ( ! is_string( $feature ) || ! in_array( $feature, brandagent_feature_settings_allowed_features(), true ) ) {
		return new WP_Error( 'invalid_request', 'Unsupported feature setting.' );
	}

	$store_url  = brandagent_get_connected_store_url();
	$secret_key = brandagent_get_hmac_secret();
	if ( ! $secret_key ) {
		return new WP_Error( 'store_not_connected', 'Merchant credential unavailable.' );
	}

	$client_id = brandagent_normalize_store_url( $store_url );
	$timestamp = (string) time();
	$args      = array(
		'method'              => 'set' === $operation ? 'PUT' : 'GET',
		'timeout'             => 12,
		'redirection'         => 0,
		'limit_response_size' => 4096,
		'headers'             => array(
			'Accept'                 => 'application/json',
			'Content-Type'           => 'application/json',
			'X-Clarity-Project-Id'    => $project_id,
			'X-WooCommerce-Client-Id' => $client_id,
			'X-WooCommerce-Store-Url' => $store_url,
			'X-WooCommerce-Timestamp' => $timestamp,
			'X-WooCommerce-Signature' => brandagent_generate_hmac_signature( $client_id, $timestamp, $secret_key ),
		),
	);
	if ( 'set' === $operation ) {
		$args['body'] = wp_json_encode( array( 'feature' => $feature, 'enabled' => (bool) $enabled ) );
	}
	$path     = '/brandagent/feature-settings' . ( 'set' === $operation ? '' : '?feature=' . rawurlencode( $feature ) );
	$response = wp_remote_request( BrandAgent_Config::get_clarity_server_url() . $path, $args );
	if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
		return new WP_Error( 'upstream_failed', 'Clarity could not confirm the UCP setting.' );
	}
	$data = json_decode( wp_remote_retrieve_body( $response ), true );
	if ( ! is_array( $data ) || 2 !== count( $data ) || ! isset( $data['feature'] ) || $feature !== $data['feature']
		|| ! isset( $data['enabled'] ) || ! is_bool( $data['enabled'] )
		|| ( 'set' === $operation && (bool) $enabled !== $data['enabled'] )
	) {
		return new WP_Error( 'invalid_response', 'Clarity returned an unconfirmed UCP setting.' );
	}

	if ( 'set' === $operation && brandagent_poppy_is_feature_enabled() ) {
		brandagent_well_known_invalidate_cache();
	}

	return $data;
}

/**
 * Parse a URL while retaining compatibility with the plugin's WordPress 4.0 minimum.
 *
 * WordPress's wp_parse_url() was added after WordPress 4.0. PHP's parse_url()
 * provides the behavior needed here on older installations.
 *
 * @param string $url       URL to parse.
 * @param int    $component Optional PHP_URL_* component.
 * @return mixed Parsed URL value.
 */
function brandagent_ucp_parse_url( $url, $component = -1 ) {
	if ( function_exists( 'wp_parse_url' ) ) {
		return wp_parse_url( $url, $component );
	}

	return parse_url( $url, $component ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- Required fallback for the declared WordPress 4.0 minimum.
}

/**
 * Normalize the submitted development-flight opt-in to a stored integer.
 *
 * @param mixed $value Submitted setting value.
 * @return int 1 when enabled; otherwise 0.
 */
function brandagent_ucp_sanitize_enabled( $value ) {
	return 1 === (int) $value ? 1 : 0;
}

/**
 * Validate the optional UCP development backend URL.
 *
 * An empty value disables the override. Only an absolute HTTP(S) origin/path,
 * with optional query parameters, is accepted because the saved value is used
 * as the destination of a server-side request. Invalid submissions leave the
 * previous value unchanged.
 *
 * @param mixed $value Submitted setting value.
 * @return string Sanitized URL, or the previously saved value when invalid.
 */
function brandagent_ucp_sanitize_backend_base_url( $value ) {
	$value = trim( (string) $value );
	if ( '' === $value ) {
		return '';
	}

	$sanitized = esc_url_raw( $value, array( 'http', 'https' ) );
	$parts     = brandagent_ucp_parse_url( $sanitized );
	if (
		empty( $sanitized ) ||
		! is_array( $parts ) ||
		empty( $parts['scheme'] ) ||
		empty( $parts['host'] ) ||
		! in_array( strtolower( $parts['scheme'] ), array( 'http', 'https' ), true ) ||
		isset( $parts['fragment'] )
	) {
		add_settings_error(
			BRANDAGENT_UCP_BACKEND_BASE_URL_OPTION,
			'brandagent_ucp_backend_base_url_invalid',
			'Enter an absolute HTTP(S) URL without a fragment.'
		);
		return (string) get_option( BRANDAGENT_UCP_BACKEND_BASE_URL_OPTION, '' );
	}

	return $sanitized;
}

/** Register the experimental UCP settings with the WordPress Settings API. */
function brandagent_ucp_register_experimental_settings() {
	register_setting(
		'brandagent_ucp_feature_settings',
		BRANDAGENT_UCP_BACKEND_BASE_URL_OPTION,
		'brandagent_ucp_sanitize_backend_base_url'
	);

	register_setting(
		'brandagent_ucp_feature_settings',
		BRANDAGENT_UCP_DEVELOPMENT_FLIGHT_OPTION,
		'brandagent_ucp_sanitize_enabled'
	);

	register_setting(
		'brandagent_ucp_feature_settings',
		BRANDAGENT_POPPY_ENABLED_OPTION,
		'brandagent_ucp_sanitize_enabled'
	);
}
add_action( 'admin_init', 'brandagent_ucp_register_experimental_settings' );

/** Register an administrator-only experimental-features page without a menu item. */
function brandagent_add_experimental_features_page() {
	add_submenu_page(
		'',
		'Brand Agents Experimental Features',
		'Brand Agents Experimental Features',
		'manage_options',
		'brandagents-experimental-features',
		'brandagent_render_experimental_features_page'
	);
}
// An empty parent registers an admin.php page without attaching it to a menu.
// Administrators can open it directly with ?page=brandagents-experimental-features.
add_action( 'admin_menu', 'brandagent_add_experimental_features_page' );

/** Render the administrator-only experimental-features settings page. */
function brandagent_render_experimental_features_page() {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}

	$override           = (string) get_option( BRANDAGENT_UCP_BACKEND_BASE_URL_OPTION, '' );
	$development_flight = 1 === (int) get_option( BRANDAGENT_UCP_DEVELOPMENT_FLIGHT_OPTION, 0 );
	$poppy_enabled      = brandagent_poppy_is_feature_enabled();
	?>
	<div class="wrap brandagents-experimental-features">
		<h1>Brand Agents Experimental Features</h1>
		<p>Try Brand Agents features before they are generally available. These settings apply only to this WordPress site.</p>
		<?php settings_errors(); ?>
		<style>
			.brandagents-experimental-features { max-width: 860px; }
			.brandagent-feature-card { background: #fff; border: 1px solid #c3c4c7; border-radius: 4px; box-shadow: 0 1px 1px rgba(0, 0, 0, 0.04); margin-top: 20px; padding: 24px; }
			.brandagent-feature-header { align-items: flex-start; display: flex; gap: 24px; justify-content: space-between; }
			.brandagent-feature-header h2 { margin: 0 0 8px; }
			.brandagent-feature-header p { margin: 0; max-width: 620px; }
			.brandagent-feature-settings { margin-top: 28px; }
			.brandagent-feature-settings summary { cursor: pointer; font-size: 1.3em; font-weight: 600; line-height: 1.4; }
			.brandagent-feature-settings summary:focus { outline: 2px solid #2271b1; outline-offset: 2px; }
			.brandagent-feature-settings .dashicons { color: #50575e; margin-right: 6px; vertical-align: text-bottom; }
			.brandagent-feature-settings-content { margin-top: 12px; }
			.brandagent-environment { color: #50575e; font-weight: 600; }
			@media screen and (max-width: 782px) {
				.brandagent-feature-header { gap: 16px; }
				.brandagent-feature-card { padding: 20px; }
			}
		</style>
		<div class="brandagent-feature-card">
			<div class="brandagent-feature-header">
				<div>
					<h2>UCP &amp; Poppy discovery endpoints</h2>
					<p>Publish <code>/.well-known/ucp</code> and <code>/.well-known/poppy.json</code> so compatible agents can discover this store's Brand Agents capabilities. This requires a Brand Agents connection. Production normally requires the Brand Agents <code>global.EnableUCPMCPEndpoints</code> feature flag; test requests can use the feature flight configured below.</p>
				</div>
			</div>
			<p>Manage UCP and Poppy publication in Clarity's Brand Agent configuration. Legacy <code>/.well-known/ucp</code> discovery is controlled by the saved Brand Agents capability alone; Poppy 1.0 and UCP 2026-08-25 endpoints require both the saved Brand Agents capability and the default-off local feature flag in Feature Settings below.</p>

			<details class="brandagent-feature-settings">
				<summary><span class="dashicons dashicons-admin-generic" aria-hidden="true"></span>Feature Settings</summary>
				<div class="brandagent-feature-settings-content">
					<form method="post" action="options.php">
						<?php settings_fields( 'brandagent_ucp_feature_settings' ); ?>
						<p>Configure development behavior for the discovery endpoints.</p>
						<table class="form-table" role="presentation">
							<tr>
								<th scope="row"><label for="brandagent-ucp-backend-base-url">Development Brand Agents URL</label></th>
								<td>
									<input
										type="url"
										class="regular-text code"
										id="brandagent-ucp-backend-base-url"
										name="<?php echo esc_attr( BRANDAGENT_UCP_BACKEND_BASE_URL_OPTION ); ?>"
										value="<?php echo esc_attr( $override ); ?>"
										placeholder="https://dev-brand-agent.example.com"
									/>
									<p class="description">Leave blank to use the production Brand Agents environment. Paths and query parameters are supported; URL fragments are not.</p>
									<p class="brandagent-environment">Current environment: <?php echo esc_html( empty( $override ) ? 'Production' : 'Custom development' ); ?></p>
									<p class="description">This override affects only the UCP and Poppy discovery endpoints. Other Brand Agents requests continue using the environment supplied by Clarity.</p>
								</td>
							</tr>
							<tr>
								<th scope="row">UCP development flight</th>
								<td>
									<input type="hidden" name="<?php echo esc_attr( BRANDAGENT_UCP_DEVELOPMENT_FLIGHT_OPTION ); ?>" value="0" />
									<label for="brandagent-ucp-development-flight">
										<input
											type="checkbox"
											id="brandagent-ucp-development-flight"
											name="<?php echo esc_attr( BRANDAGENT_UCP_DEVELOPMENT_FLIGHT_OPTION ); ?>"
											value="1"
											<?php checked( $development_flight ); ?>
										/>
										Send <code>setflight=<?php echo esc_html( BRANDAGENT_UCP_DEVELOPMENT_FLIGHT ); ?></code>
									</label>
									<p class="description">Applied to the selected Brand Agents environment, including production when the development URL is blank. Leave unchecked for normal production requests.</p>
								</td>
							</tr>
							<tr>
								<th scope="row">Poppy 1.0 &amp; UCP 2026-08-25</th>
								<td>
									<input type="hidden" name="<?php echo esc_attr( BRANDAGENT_POPPY_ENABLED_OPTION ); ?>" value="0" />
									<label for="brandagent-poppy-enabled">
										<input
											type="checkbox"
											id="brandagent-poppy-enabled"
											name="<?php echo esc_attr( BRANDAGENT_POPPY_ENABLED_OPTION ); ?>"
											value="1"
											<?php checked( $poppy_enabled ); ?>
										/>
										Enable Poppy 1.0 &amp; UCP 2026-08-25 discovery endpoints
									</label>
									<p class="description">Enables <code>/.well-known/poppy.json</code>, pinned <code>/.well-known/ucp/{version}</code> leaves, <code>/.well-known/oauth-protected-resource</code> 404 handling, 60-second discovery caching, plain WordPress discovery proxying, and <code>poppyProfilePublication</code> feature settings. Leave unchecked to preserve legacy UCP behavior.</p>
								</td>
							</tr>
						</table>
						<?php submit_button( 'Save Feature Settings' ); ?>
					</form>
				</div>
			</details>
		</div>
	</div>
	<?php
}

/**
 * Register the rewrite rules for Brand Agents .well-known discovery endpoints.
 *
 * Called from brandagent_register_routes() on `init` and again on activation
 * before flush_rewrite_rules(), matching how the existing Brand Agent proxy
 * routes are registered.
 */
function brandagent_ucp_register_routes() {
	add_rewrite_rule(
		'^\.well-known/ucp/?$',
		'index.php?' . BRANDAGENT_UCP_QUERY_VAR . '=1',
		'top'
	);

	if ( ! brandagent_poppy_is_feature_enabled() ) {
		return;
	}

	$versions_pattern = implode( '|', brandagent_ucp_supported_versions() );

	add_rewrite_rule(
		'^\.well-known/ucp/(' . $versions_pattern . ')/?$',
		'index.php?' . BRANDAGENT_UCP_QUERY_VAR . '=1&' . BRANDAGENT_UCP_VERSION_QUERY_VAR . '=$matches[1]',
		'top'
	);

	add_rewrite_rule(
		'^\.well-known/poppy\.json$',
		'index.php?' . BRANDAGENT_WELL_KNOWN_QUERY_VAR . '=poppy',
		'top'
	);

	add_rewrite_rule(
		'^\.well-known/oauth-protected-resource$',
		'index.php?' . BRANDAGENT_WELL_KNOWN_QUERY_VAR . '=oauth-protected-resource',
		'top'
	);
}

/**
 * Expose the discovery query vars so WP keeps them when the rewrite rules match.
 *
 * @param array $vars Registered query vars.
 * @return array
 */
function brandagent_ucp_register_query_vars( $vars ) {
	$vars[] = BRANDAGENT_UCP_QUERY_VAR;
	$vars[] = BRANDAGENT_UCP_VERSION_QUERY_VAR;
	$vars[] = BRANDAGENT_WELL_KNOWN_QUERY_VAR;
	return $vars;
}
add_filter( 'query_vars', 'brandagent_ucp_register_query_vars' );

/**
 * Read a query var from $wp->query_vars during parse_request, falling back to get_query_var().
 *
 * @param string      $name Query var name.
 * @param object|null $wp   Optional WP instance passed to parse_request.
 * @return mixed
 */
function brandagent_well_known_get_query_var( $name, $wp = null ) {
	if ( is_object( $wp ) && isset( $wp->query_vars ) && is_array( $wp->query_vars ) && isset( $wp->query_vars[ $name ] ) ) {
		return $wp->query_vars[ $name ];
	}

	return get_query_var( $name );
}

/**
 * Match the current request against the supported .well-known discovery routes.
 *
 * Checks rewritten query vars first, then falls back to REQUEST_URI so the
 * endpoints work even when permalink structure is plain or rewrite rules have
 * not yet been flushed. Enforces exact-path and no-query-string rules for
 * /.well-known/poppy.json (even when WordPress trims trailing slashes before
 * applying rewrite rules).
 *
 * @param object|null $wp Optional WP instance passed to parse_request.
 * @return array<string, string>|null Matched route metadata, or null when not matched.
 */
function brandagent_well_known_match_request( $wp = null ) {
	if ( ! brandagent_poppy_is_feature_enabled() ) {
		if ( 1 === intval( brandagent_well_known_get_query_var( BRANDAGENT_UCP_QUERY_VAR, $wp ) ) ) {
			$version = brandagent_well_known_get_query_var( BRANDAGENT_UCP_VERSION_QUERY_VAR, $wp );
			if ( is_string( $version ) && '' !== $version ) {
				return null;
			}
			return array(
				'type'          => 'ucp',
				'version'       => '',
				'upstream_path' => '/.well-known/ucp',
				'cache_route'   => 'ucp',
			);
		}

		if ( ! isset( $_SERVER['REQUEST_URI'] ) || ! is_string( $_SERVER['REQUEST_URI'] ) ) {
			return null;
		}

		$request_uri = sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) );
		$path        = brandagent_ucp_parse_url( $request_uri, PHP_URL_PATH );
		if ( is_string( $path ) && '/.well-known/ucp' === rtrim( $path, '/' ) ) {
			return array(
				'type'          => 'ucp',
				'version'       => '',
				'upstream_path' => '/.well-known/ucp',
				'cache_route'   => 'ucp',
			);
		}

		return null;
	}

	$raw_request_uri = isset( $_SERVER['REQUEST_URI'] ) && is_string( $_SERVER['REQUEST_URI'] )
		? wp_unslash( $_SERVER['REQUEST_URI'] )
		: '';
	$query_pos        = '' !== $raw_request_uri ? strpos( $raw_request_uri, '?' ) : false;
	$raw_path         = false === $query_pos ? $raw_request_uri : substr( $raw_request_uri, 0, $query_pos );
	$has_query_string = false !== $query_pos
		|| ( isset( $_SERVER['QUERY_STRING'] ) && is_string( $_SERVER['QUERY_STRING'] ) && '' !== $_SERVER['QUERY_STRING'] );

	$well_known_var = brandagent_well_known_get_query_var( BRANDAGENT_WELL_KNOWN_QUERY_VAR, $wp );
	if ( 'poppy' === $well_known_var ) {
		if ( $has_query_string ) {
			return null;
		}
		if ( '' !== $raw_path && '/.well-known/poppy.json' !== substr( $raw_path, -23 ) ) {
			return null;
		}
		return array(
			'type'          => 'poppy',
			'upstream_path' => '/.well-known/poppy.json',
			'cache_route'   => 'poppy',
		);
	}

	if ( 'oauth-protected-resource' === $well_known_var ) {
		if ( '' !== $raw_path && '/.well-known/oauth-protected-resource' !== substr( $raw_path, -37 ) ) {
			return null;
		}
		return array(
			'type'          => 'oauth-protected-resource',
			'upstream_path' => '',
			'cache_route'   => '',
		);
	}

	if ( 1 === intval( brandagent_well_known_get_query_var( BRANDAGENT_UCP_QUERY_VAR, $wp ) ) ) {
		$version = brandagent_well_known_get_query_var( BRANDAGENT_UCP_VERSION_QUERY_VAR, $wp );
		$version = is_string( $version ) ? $version : '';
		if ( '' === $version ) {
			return array(
				'type'          => 'ucp',
				'version'       => '',
				'upstream_path' => '/.well-known/ucp',
				'cache_route'   => 'ucp',
			);
		}
		if ( in_array( $version, brandagent_ucp_supported_versions(), true ) ) {
			return array(
				'type'          => 'ucp',
				'version'       => $version,
				'upstream_path' => '/.well-known/ucp/' . $version,
				'cache_route'   => 'ucp_' . $version,
			);
		}
		return null;
	}

	if ( '' === $raw_path || '/' !== $raw_path[0] || ( strlen( $raw_path ) >= 2 && '/' === $raw_path[1] ) ) {
		return null;
	}

	if ( '/.well-known/poppy.json' === $raw_path ) {
		if ( $has_query_string ) {
			return null;
		}
		return array(
			'type'          => 'poppy',
			'upstream_path' => '/.well-known/poppy.json',
			'cache_route'   => 'poppy',
		);
	}

	if ( '/.well-known/oauth-protected-resource' === $raw_path ) {
		return array(
			'type'          => 'oauth-protected-resource',
			'upstream_path' => '',
			'cache_route'   => '',
		);
	}

	$normalized_ucp_path = ( strlen( $raw_path ) > 1 && '/' === substr( $raw_path, -1 ) )
		? substr( $raw_path, 0, -1 )
		: $raw_path;

	if ( '/.well-known/ucp' === $normalized_ucp_path ) {
		return array(
			'type'          => 'ucp',
			'version'       => '',
			'upstream_path' => '/.well-known/ucp',
			'cache_route'   => 'ucp',
		);
	}

	foreach ( brandagent_ucp_supported_versions() as $version ) {
		if ( '/.well-known/ucp/' . $version === $normalized_ucp_path ) {
			return array(
				'type'          => 'ucp',
				'version'       => $version,
				'upstream_path' => '/.well-known/ucp/' . $version,
				'cache_route'   => 'ucp_' . $version,
			);
		}
	}

	return null;
}

/**
 * True when the current request matches a Brand Agents .well-known route.
 *
 * @param object|null $wp Optional WP instance passed to parse_request.
 * @return bool
 */
function brandagent_ucp_is_request( $wp = null ) {
	return null !== brandagent_well_known_match_request( $wp );
}

/**
 * Check whether a physical file exists beneath ABSPATH for coexistence safety.
 *
 * @param string $relative_path Path relative to ABSPATH (e.g. '.well-known/poppy.json').
 * @return bool
 */
function brandagent_well_known_physical_file_exists( $relative_path ) {
	return defined( 'ABSPATH' )
		&& is_string( ABSPATH )
		&& '' !== ABSPATH
		&& is_file( trailingslashit( ABSPATH ) . ltrim( $relative_path, '/\\' ) );
}

/**
 * Whether WordPress is installed at the domain root (home_url() path is empty or '/').
 *
 * Poppy 1.0 discovery requires a root-domain installation; subdirectory installs
 * must return a clean 404 rather than serving /.well-known/poppy.json.
 *
 * @return bool
 */
function brandagent_well_known_is_root_install() {
	$home_url = home_url();
	if ( ! is_string( $home_url ) || '' === trim( $home_url ) ) {
		return false;
	}

	$parts = brandagent_ucp_parse_url( $home_url );
	if ( ! is_array( $parts ) || empty( $parts['host'] ) ) {
		return false;
	}

	$path = isset( $parts['path'] ) ? $parts['path'] : '';
	return '' === $path || '/' === $path;
}

/**
 * Parse the trusted site authority from WordPress configuration.
 *
 * @return array<string, mixed>|null Trusted scheme, lowercase host, and non-default explicit port.
 */
function brandagent_well_known_parse_trusted_site() {
	$candidates = array( home_url(), brandagent_get_connected_store_url() );
	foreach ( $candidates as $candidate ) {
		if ( ! is_string( $candidate ) || '' === trim( $candidate ) ) {
			continue;
		}
		$parts = brandagent_ucp_parse_url( $candidate );
		if ( ! is_array( $parts ) || empty( $parts['host'] ) || ! is_string( $parts['host'] ) ) {
			continue;
		}
		$scheme = isset( $parts['scheme'] ) && is_string( $parts['scheme'] ) ? strtolower( $parts['scheme'] ) : 'https';
		$host   = strtolower( rtrim( trim( $parts['host'] ), '.' ) );
		if ( '' === $host ) {
			continue;
		}
		$port = isset( $parts['port'] ) ? (int) $parts['port'] : null;
		if ( null !== $port && ( $port < 1 || $port > 65535 ) ) {
			$port = null;
		}
		$explicit_port = null;
		if ( null !== $port && 443 !== $port && ! ( 'http' === $scheme && 80 === $port ) ) {
			$explicit_port = $port;
		}
		return array(
			'scheme'        => $scheme,
			'host'          => $host,
			'explicit_port' => $explicit_port,
		);
	}

	return null;
}

/**
 * Return the trusted serving-host allowlist (configured host + apex/www. sibling,
 * preserving any non-443 port).
 *
 * @return array<int, string>
 */
function brandagent_well_known_get_allowed_serving_hosts() {
	$site = brandagent_well_known_parse_trusted_site();
	if ( null === $site ) {
		return array();
	}

	$host        = $site['host'];
	$port_suffix = null !== $site['explicit_port'] ? ':' . $site['explicit_port'] : '';
	$hosts       = array( $host . $port_suffix );

	$unbracketed = trim( $host, '[]' );
	$is_ip       = false !== filter_var( $unbracketed, FILTER_VALIDATE_IP );
	if ( ! $is_ip && false !== strpos( $host, '.' ) ) {
		if ( 0 === strpos( $host, 'www.' ) ) {
			$apex = substr( $host, 4 );
			if ( '' !== $apex && false !== strpos( $apex, '.' ) ) {
				$hosts[] = $apex . $port_suffix;
			}
		} else {
			$hosts[] = 'www.' . $host . $port_suffix;
		}
	}

	return array_values( array_unique( $hosts ) );
}

/**
 * Derive a safe X-MSBA-Serving-Host header value from the trusted site host and
 * the request Host header.
 *
 * Accepts only the trusted site host or its apex/www. counterpart with the same
 * non-443 port. Never trusts arbitrary Host or X-Forwarded-Host headers.
 *
 * @return string Serving host (e.g. 'example.com', 'www.example.com', 'example.com:8443'), or empty string.
 */
function brandagent_well_known_get_serving_host() {
	$site = brandagent_well_known_parse_trusted_site();
	if ( null === $site ) {
		return '';
	}

	$allowed_hosts = brandagent_well_known_get_allowed_serving_hosts();
	$default_host  = $allowed_hosts[0];

	if ( ! isset( $_SERVER['HTTP_HOST'] ) || ! is_string( $_SERVER['HTTP_HOST'] ) ) {
		return $default_host;
	}

	$raw_host = trim( wp_unslash( $_SERVER['HTTP_HOST'] ) );
	if ( '' === $raw_host ) {
		return $default_host;
	}

	$req_host = '';
	$req_port = null;
	if ( 1 === preg_match( '/^(\[[0-9a-f:]+\])(?::([1-9][0-9]{0,4}))?$/i', $raw_host, $matches ) ) {
		$req_host = strtolower( $matches[1] );
		$req_port = isset( $matches[2] ) && '' !== $matches[2] ? (int) $matches[2] : null;
	} elseif ( 1 === preg_match( '/^([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*)(?::([1-9][0-9]{0,4}))?$/i', $raw_host, $matches ) ) {
		$req_host = strtolower( $matches[1] );
		$req_port = isset( $matches[2] ) && '' !== $matches[2] ? (int) $matches[2] : null;
	} else {
		return $default_host;
	}

	if ( null !== $req_port && ( $req_port < 1 || $req_port > 65535 ) ) {
		return $default_host;
	}

	$req_explicit_port = null;
	if ( null !== $req_port && 443 !== $req_port && ! ( 'http' === $site['scheme'] && 80 === $req_port ) ) {
		$req_explicit_port = $req_port;
	}

	$candidate = $req_host . ( null !== $req_explicit_port ? ':' . $req_explicit_port : '' );
	if ( in_array( $candidate, $allowed_hosts, true ) ) {
		return $candidate;
	}

	return $default_host;
}

/**
 * Compute the WordPress transient key for a cached 200 discovery response.
 *
 * Uses a 38-character md5-based key so `_transient_timeout_<key>` fits within
 * WordPress 4.0's historical 64-character option_name column limit. Including
 * the resolved upstream URL binds the cache entry to the connected store
 * identity, backend environment, and development flight as well as the route
 * and serving host.
 *
 * @param string $route_key    Normalized discovery route key.
 * @param string $serving_host Serving host value.
 * @param string $upstream_url Resolved upstream manifest URL.
 * @return string
 */
function brandagent_well_known_cache_key( $route_key, $serving_host, $upstream_url = '' ) {
	return 'ba_wk_' . md5( $route_key . '|' . strtolower( (string) $serving_host ) . '|' . (string) $upstream_url );
}

/**
 * Store a 200 JSON discovery response in a short-lived transient and track its key.
 *
 * @param string               $cache_key Transient key.
 * @param array<string,string> $payload   Cached body and content_type.
 * @return void
 */
function brandagent_well_known_cache_set( $cache_key, $payload ) {
	set_transient( $cache_key, $payload, BRANDAGENT_WELL_KNOWN_CACHE_TTL );

	$indexed_keys = get_transient( BRANDAGENT_WELL_KNOWN_CACHE_INDEX_TRANSIENT );
	if ( ! is_array( $indexed_keys ) ) {
		$indexed_keys = array();
	}
	if ( ! in_array( $cache_key, $indexed_keys, true ) ) {
		$indexed_keys[] = $cache_key;
		set_transient( BRANDAGENT_WELL_KNOWN_CACHE_INDEX_TRANSIENT, $indexed_keys, BRANDAGENT_WELL_KNOWN_CACHE_TTL );
	}
}

/**
 * Invalidate all cached .well-known discovery transients for this site.
 *
 * Deletes both tracked transient keys and the full deterministic matrix of
 * supported routes x allowed serving hosts for the current upstream URLs so
 * invalidation works across database transients and external object caches
 * without touching wp_options.
 *
 * @return void
 */
function brandagent_well_known_invalidate_cache() {
	$keys = array();

	$indexed_keys = get_transient( BRANDAGENT_WELL_KNOWN_CACHE_INDEX_TRANSIENT );
	if ( is_array( $indexed_keys ) ) {
		foreach ( $indexed_keys as $key ) {
			if ( is_string( $key ) && '' !== $key ) {
				$keys[ $key ] = true;
			}
		}
	}

	$route_paths = array(
		'poppy' => '/.well-known/poppy.json',
		'ucp'   => '/.well-known/ucp',
	);
	foreach ( brandagent_ucp_supported_versions() as $version ) {
		$route_paths[ 'ucp_' . $version ] = '/.well-known/ucp/' . $version;
	}

	$hosts = brandagent_well_known_get_allowed_serving_hosts();
	if ( empty( $hosts ) ) {
		$hosts = array( '' );
	}

	foreach ( $route_paths as $route_key => $route_path ) {
		$upstream_url = brandagent_ucp_build_upstream_url( $route_path );
		foreach ( $hosts as $host ) {
			$keys[ brandagent_well_known_cache_key( $route_key, $host, $upstream_url ) ] = true;
		}
	}

	foreach ( array_keys( $keys ) as $cache_key ) {
		delete_transient( $cache_key );
	}
	delete_transient( BRANDAGENT_WELL_KNOWN_CACHE_INDEX_TRANSIENT );
}
/**
 * Clear discovery caches and schedule a soft rewrite-rule refresh when the
 * Poppy/UCP 2026-08-25 feature flag changes.
 *
 * @return void
 */
function brandagent_poppy_on_feature_flag_change() {
	brandagent_well_known_invalidate_cache();
	if ( function_exists( 'delete_option' ) ) {
		delete_option( 'rewrite_rules' );
	}
}
add_action( 'add_option_' . BRANDAGENT_UCP_BACKEND_BASE_URL_OPTION, 'brandagent_well_known_invalidate_cache' );
add_action( 'update_option_' . BRANDAGENT_UCP_BACKEND_BASE_URL_OPTION, 'brandagent_well_known_invalidate_cache' );
add_action( 'add_option_' . BRANDAGENT_UCP_DEVELOPMENT_FLIGHT_OPTION, 'brandagent_well_known_invalidate_cache' );
add_action( 'update_option_' . BRANDAGENT_UCP_DEVELOPMENT_FLIGHT_OPTION, 'brandagent_well_known_invalidate_cache' );
add_action( 'add_option_' . BRANDAGENT_POPPY_ENABLED_OPTION, 'brandagent_poppy_on_feature_flag_change' );
add_action( 'update_option_' . BRANDAGENT_POPPY_ENABLED_OPTION, 'brandagent_poppy_on_feature_flag_change' );
add_action( 'delete_option_' . BRANDAGENT_POPPY_ENABLED_OPTION, 'brandagent_poppy_on_feature_flag_change' );
add_action( 'add_option_brandagent_connected_store_url', 'brandagent_well_known_invalidate_cache' );
add_action( 'update_option_brandagent_connected_store_url', 'brandagent_well_known_invalidate_cache' );
add_action( 'delete_option_brandagent_connected_store_url', 'brandagent_well_known_invalidate_cache' );

/**
 * Whether the local connection can proxy UCP and Poppy discovery.
 *
 * When the Poppy/UCP 2026-08-25 feature flag is off (default), preserves the
 * legacy WooCommerce-only eligibility check. When enabled, gates on completed
 * Brand Agents onboarding (BAOauthSuccess == 1) so both connected WooCommerce
 * stores and connected plain WordPress sites are supported while the upstream
 * profile enforces canonical feature settings and platform capabilities.
 *
 * @return bool
 */
function brandagent_ucp_is_enabled() {
	if ( ! brandagent_poppy_is_feature_enabled() && ! brandagent_is_woocommerce_store() ) {
		return false;
	}

	return 1 === (int) get_option( 'BAOauthSuccess' );
}

/**
 * Build the upstream manifest URL for this store and discovery path.
 *
 * @param string $well_known_path Well-known discovery path (defaults to '/.well-known/ucp').
 * @return string Empty string when the backend URL cannot be resolved or path is unsupported.
 */
function brandagent_ucp_build_upstream_url( $well_known_path = '/.well-known/ucp' ) {
	$allowed_paths = array( '/.well-known/ucp', '/.well-known/poppy.json' );
	foreach ( brandagent_ucp_supported_versions() as $version ) {
		$allowed_paths[] = '/.well-known/ucp/' . $version;
	}
	if ( ! is_string( $well_known_path ) || ! in_array( $well_known_path, $allowed_paths, true ) ) {
		return '';
	}

	$backend_base_url   = (string) get_option( BRANDAGENT_UCP_BACKEND_BASE_URL_OPTION, '' );
	$development_flight = 1 === (int) get_option( BRANDAGENT_UCP_DEVELOPMENT_FLIGHT_OPTION, 0 );
	if ( empty( $backend_base_url ) ) {
		$backend_base_url = BrandAgent_Config::get_backend_base_url();
	}
	if ( empty( $backend_base_url ) ) {
		return '';
	}

	$normalized_store_url = brandagent_normalize_store_url( brandagent_get_connected_store_url() );
	if ( empty( $normalized_store_url ) ) {
		return '';
	}

	// Append the manifest path before an optional query string so development
	// endpoints can carry routing or version parameters without producing an
	// invalid URL such as https://host?api-version=1/store/.well-known/ucp.
	$query_position = strpos( $backend_base_url, '?' );
	$query_string   = '';
	if ( false !== $query_position ) {
		$query_string     = substr( $backend_base_url, $query_position + 1 );
		$backend_base_url = substr( $backend_base_url, 0, $query_position );
	}

	$url = trailingslashit( $backend_base_url ) . rawurlencode( $normalized_store_url ) . $well_known_path;
	if ( '' !== $query_string ) {
		$url .= '?' . $query_string;
	}

	// The explicit administrator opt-in may force this feature in any selected
	// environment without changing the server's global rollout.
	if ( $development_flight ) {
		$url = add_query_arg( 'setflight', BRANDAGENT_UCP_DEVELOPMENT_FLIGHT, $url );
	}

	return $url;
}

/** Build a clean, uncacheable 404 response payload for discovery endpoints. */
function brandagent_well_known_not_found_response() {
	return array(
		'status'  => 404,
		'nocache' => true,
		'headers' => array(
			'Cache-Control' => 'no-store',
		),
		'body'    => '',
	);
}

/** Send a definitive empty 404 response for an unavailable discovery manifest. */
function brandagent_ucp_serve_not_found() {
	status_header( 404 );
	nocache_headers();
	header( 'Cache-Control: no-store' );
	exit;
}

/**
 * Proxy /.well-known/ucp using legacy (flag-off) behavior: WooCommerce-only,
 * Accept-only header, no transient cache, and Cache-Control: no-store.
 *
 * @return array<string, mixed> Response descriptor.
 */
function brandagent_well_known_build_legacy_ucp_response() {
	if ( ! brandagent_ucp_is_enabled() ) {
		return brandagent_well_known_not_found_response();
	}

	$upstream_url = brandagent_ucp_build_upstream_url( '/.well-known/ucp' );
	if ( empty( $upstream_url ) ) {
		brandagent_log( 'BrandAgent UCP: no backend URL available; not serving the manifest' );
		return brandagent_well_known_not_found_response();
	}

	// The destination can be supplied by an administrator for testing, so use
	// WordPress's SSRF-safe request wrapper to reject unsafe hosts and redirects.
	$response = wp_safe_remote_get(
		$upstream_url,
		array(
			'timeout' => BRANDAGENT_UCP_TIMEOUT,
			'headers' => array( 'Accept' => 'application/json' ),
		)
	);

	if ( is_wp_error( $response ) ) {
		brandagent_log(
			'BrandAgent UCP: upstream request failed',
			array( 'error' => $response->get_error_message() )
		);
		return brandagent_well_known_not_found_response();
	}

	$status_code = wp_remote_retrieve_response_code( $response );
	$body        = wp_remote_retrieve_body( $response );

	if ( 200 !== intval( $status_code ) ) {
		brandagent_log(
			'BrandAgent UCP: upstream did not return a manifest',
			array( 'status' => $status_code )
		);
		return brandagent_well_known_not_found_response();
	}

	$content_type = wp_remote_retrieve_header( $response, 'content-type' );
	if ( is_array( $content_type ) ) {
		$content_type = reset( $content_type );
	}
	if ( ! is_string( $content_type ) || '' === trim( $content_type ) ) {
		$content_type = 'application/json; charset=utf-8';
	} else {
		$content_type = str_replace( array( "\r", "\n" ), '', trim( $content_type ) );
	}

	return array(
		'status'  => 200,
		'nocache' => true,
		'headers' => array(
			'Content-Type'  => $content_type,
			'Cache-Control' => 'no-store',
		),
		'body'    => $body,
	);
}

/**
 * Resolve and prepare the HTTP response for a Brand Agents .well-known request.
 *
 * Returns null when the request does not match or should be yielded to a physical
 * file / normal WordPress handling.
 *
 * @param object|null $wp Optional WP instance passed to parse_request.
 * @return array<string, mixed>|null Response descriptor, or null to return early.
 */
function brandagent_well_known_build_response( $wp = null ) {
	$route = brandagent_well_known_match_request( $wp );
	if ( null === $route ) {
		return null;
	}

	if ( ! brandagent_poppy_is_feature_enabled() ) {
		return brandagent_well_known_build_legacy_ucp_response();
	}

	if ( 'poppy' === $route['type'] && brandagent_well_known_physical_file_exists( '.well-known/poppy.json' ) ) {
		return null;
	}

	if ( 'oauth-protected-resource' === $route['type'] ) {
		if ( brandagent_well_known_physical_file_exists( '.well-known/oauth-protected-resource' ) ) {
			return null;
		}
		if ( ! brandagent_ucp_is_enabled() ) {
			return null;
		}
		return brandagent_well_known_not_found_response();
	}

	if ( ! brandagent_ucp_is_enabled() ) {
		return brandagent_well_known_not_found_response();
	}

	if ( 'poppy' === $route['type'] && ! brandagent_well_known_is_root_install() ) {
		return brandagent_well_known_not_found_response();
	}

	$upstream_url = brandagent_ucp_build_upstream_url( $route['upstream_path'] );
	if ( empty( $upstream_url ) ) {
		brandagent_log( 'BrandAgent Well-Known: no backend URL available; not serving the manifest' );
		return brandagent_well_known_not_found_response();
	}

	$serving_host = brandagent_well_known_get_serving_host();
	$cache_key    = brandagent_well_known_cache_key( $route['cache_route'], $serving_host, $upstream_url );
	$cached       = get_transient( $cache_key );
	if ( is_array( $cached )
		&& isset( $cached['body'], $cached['content_type'] )
		&& is_string( $cached['body'] )
		&& '' !== $cached['body']
		&& is_string( $cached['content_type'] )
		&& '' !== $cached['content_type']
	) {
		return array(
			'status'  => 200,
			'nocache' => false,
			'headers' => array(
				'Content-Type'  => $cached['content_type'],
				'Cache-Control' => 'public, max-age=' . BRANDAGENT_WELL_KNOWN_CACHE_TTL,
			),
			'body'    => $cached['body'],
		);
	}

	$request_headers = array(
		'Accept'               => 'application/json',
		'X-MSBA-Proxy-Version' => BRANDAGENT_WELL_KNOWN_PROXY_VERSION,
	);
	if ( '' !== $serving_host ) {
		$request_headers['X-MSBA-Serving-Host'] = $serving_host;
	}

	// The destination can be supplied by an administrator for testing, so use
	// WordPress's SSRF-safe request wrapper with redirects disabled and a bounded response size.
	$response = wp_safe_remote_get(
		$upstream_url,
		array(
			'timeout'             => BRANDAGENT_UCP_TIMEOUT,
			'redirection'         => 0,
			'limit_response_size' => BRANDAGENT_WELL_KNOWN_MAX_RESPONSE_BYTES,
			'headers'             => $request_headers,
		)
	);

	if ( is_wp_error( $response ) ) {
		brandagent_log(
			'BrandAgent Well-Known: upstream request failed',
			array( 'error' => $response->get_error_message() )
		);
		return brandagent_well_known_not_found_response();
	}

	$status_code = wp_remote_retrieve_response_code( $response );
	$body        = wp_remote_retrieve_body( $response );

	// Anything other than a 200 means the backend has no manifest for this store.
	// Return a definitive uncached 404 rather than forwarding an error body.
	if ( 200 !== intval( $status_code ) ) {
		brandagent_log(
			'BrandAgent Well-Known: upstream did not return a manifest',
			array( 'status' => $status_code )
		);
		return brandagent_well_known_not_found_response();
	}

	if ( ! is_string( $body ) || strlen( $body ) > BRANDAGENT_WELL_KNOWN_MAX_RESPONSE_BYTES ) {
		brandagent_log( 'BrandAgent Well-Known: upstream manifest exceeded size limit' );
		return brandagent_well_known_not_found_response();
	}

	$decoded = '' !== trim( $body ) ? json_decode( $body, false ) : null;
	if ( ! is_object( $decoded ) || JSON_ERROR_NONE !== json_last_error() ) {
		brandagent_log( 'BrandAgent Well-Known: upstream returned a non-JSON manifest body' );
		return brandagent_well_known_not_found_response();
	}

	$raw_content_type = wp_remote_retrieve_header( $response, 'content-type' );
	if ( is_array( $raw_content_type ) ) {
		$raw_content_type = reset( $raw_content_type );
	}
	$raw_content_type = is_string( $raw_content_type ) ? str_replace( array( "\r", "\n" ), '', trim( $raw_content_type ) ) : '';
	if ( '' === $raw_content_type ) {
		$content_type = 'application/json; charset=utf-8';
	} else {
		$media_parts = explode( ';', $raw_content_type, 2 );
		$media_type  = strtolower( trim( $media_parts[0] ) );
		if ( 1 !== preg_match( '/^application\/(?:json|[a-z0-9.+-]+\+json)$/', $media_type ) ) {
			brandagent_log(
				'BrandAgent Well-Known: upstream returned a non-JSON Content-Type',
				array( 'content_type' => $media_type )
			);
			return brandagent_well_known_not_found_response();
		}
		$content_type = $media_type . '; charset=utf-8';
	}

	brandagent_well_known_cache_set(
		$cache_key,
		array(
			'body'         => $body,
			'content_type' => $content_type,
		)
	);

	return array(
		'status'  => 200,
		'nocache' => false,
		'headers' => array(
			'Content-Type'  => $content_type,
			'Cache-Control' => 'public, max-age=' . BRANDAGENT_WELL_KNOWN_CACHE_TTL,
		),
		'body'    => $body,
	);
}

/**
 * Serve Brand Agents .well-known discovery endpoints by proxying the backend manifest.
 *
 * Hooked on `parse_request` so the response is emitted before WP loads template
 * machinery. When the store is not eligible, or the backend cannot be reached,
 * this sends a definitive 404 before WordPress can route an unknown path to the
 * site's front page.
 *
 * @param object|null $wp Optional WP instance passed by parse_request.
 */
function brandagent_ucp_maybe_serve( $wp = null ) {
	$response = brandagent_well_known_build_response( $wp );
	if ( null === $response ) {
		// When the Poppy/UCP 2026-08-25 flag is on and a rewrite rule matched a strict
		// .well-known route without a physical file that was rejected (e.g. query string,
		// trailing slash, or ineligible oauth-protected-resource), mark it 404 so WP
		// does not render the site homepage with HTTP 200. When the flag is off, never
		// touch $wp->query_vars.
		if ( brandagent_poppy_is_feature_enabled()
			&& is_object( $wp ) && isset( $wp->query_vars ) && is_array( $wp->query_vars )
			&& isset( $wp->query_vars[ BRANDAGENT_WELL_KNOWN_QUERY_VAR ] )
		) {
			$matched_var = $wp->query_vars[ BRANDAGENT_WELL_KNOWN_QUERY_VAR ];
			$is_physical = ( 'poppy' === $matched_var && brandagent_well_known_physical_file_exists( '.well-known/poppy.json' ) )
				|| ( 'oauth-protected-resource' === $matched_var && brandagent_well_known_physical_file_exists( '.well-known/oauth-protected-resource' ) );
			if ( ! $is_physical && in_array( $matched_var, array( 'poppy', 'oauth-protected-resource' ), true ) ) {
				unset( $wp->query_vars[ BRANDAGENT_WELL_KNOWN_QUERY_VAR ] );
				$wp->query_vars['error'] = '404';
			}
		}
		return;
	}

	if ( 404 === (int) $response['status'] ) {
		brandagent_ucp_serve_not_found();
	}

	if ( ! empty( $response['nocache'] ) ) {
		nocache_headers();
	} elseif ( function_exists( 'header_remove' ) ) {
		header_remove( 'Cache-Control' );
		header_remove( 'Pragma' );
		header_remove( 'Expires' );
	}

	status_header( (int) $response['status'] );
	foreach ( $response['headers'] as $header_name => $header_value ) {
		header( $header_name . ': ' . $header_value );
	}

	echo $response['body']; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- verbatim JSON manifest from the Brand Agent backend.
	exit;
}
add_action( 'parse_request', 'brandagent_ucp_maybe_serve' );
