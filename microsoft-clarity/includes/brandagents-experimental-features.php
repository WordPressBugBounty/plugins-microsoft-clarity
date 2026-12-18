<?php
/**
 * Universal Commerce Protocol (UCP) and Poppy 1.0 discovery endpoints.
 *
 * Serves `/.well-known/ucp`, pinned UCP version leaves (`/.well-known/ucp/2026-08-25`
 * and `/.well-known/ucp/2026-04-08`), and `/.well-known/poppy.json` from the SITE
 * ROOT by proxying them to the Brand Agent backend, which owns the manifests. Also
 * returns a clean fallback HTTP 404 on `/.well-known/oauth-protected-resource`
 * during late `template_redirect` (priority 99) for eligible root installs when no
 * physical file or third-party WordPress handler serves it (Poppy 1.0 §3.2).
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

/** Upstream request timeout, in seconds. */
const BRANDAGENT_UCP_TIMEOUT = 10;

/** Proxy contract version advertised to the Brand Agents backend. */
const BRANDAGENT_WELL_KNOWN_PROXY_VERSION = '2';

/** Public HTTP Cache-Control max-age (in seconds) for 200 JSON discovery responses. */
const BRANDAGENT_WELL_KNOWN_CACHE_TTL = 60;

/** Maximum upstream discovery response size, in bytes (128 KiB). */
const BRANDAGENT_WELL_KNOWN_MAX_RESPONSE_BYTES = 131072;

/** Feature name for UCP profile publication in /brandagent/feature-settings. */
const BRANDAGENT_UCP_FEATURE_NAME = 'ucpProfilePublication';

/** Feature name for Poppy profile publication in /brandagent/feature-settings. */
const BRANDAGENT_POPPY_FEATURE_NAME = 'poppyProfilePublication';

/** Admin-configurable UCP-only backend override used for development testing. */
const BRANDAGENT_UCP_BACKEND_BASE_URL_OPTION = 'brandagent_ucp_backend_base_url';

/** Administrator opt-in for sending the UCP flight to the selected backend. */
const BRANDAGENT_UCP_DEVELOPMENT_FLIGHT_OPTION = 'brandagent_ucp_development_flight';

/** Brand Agents flight that exposes the UCP and MCP endpoints. */
const BRANDAGENT_UCP_DEVELOPMENT_FLIGHT = 'EnableUCPMCPEndpoints';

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
	return array(
		BRANDAGENT_UCP_FEATURE_NAME,
		BRANDAGENT_POPPY_FEATURE_NAME,
	);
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
			<p>Manage UCP and Poppy publication in Clarity's Brand Agent configuration. Saved Brand Agents capabilities and server-side rollout flights control discovery; there is no separate WordPress opt-in.</p>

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
 * Rewrite-rule regex patterns owned by Brand Agents UCP discovery endpoints.
 *
 * @return array<int, string>
 */
function brandagent_ucp_rewrite_rule_patterns() {
	$versions_pattern = implode( '|', brandagent_ucp_supported_versions() );

	return array(
		'^\.well-known/ucp/?$',
		'^\.well-known/ucp/(' . $versions_pattern . ')/?$',
	);
}

/**
 * Whether WP::parse_request() matched one of this plugin's own UCP rewrite rules.
 *
 * @param object|null $wp Optional WP instance passed to parse_request.
 * @return bool
 */
function brandagent_ucp_matched_own_rewrite_rule( $wp = null ) {
	return is_object( $wp )
		&& isset( $wp->matched_rule )
		&& is_string( $wp->matched_rule )
		&& in_array( $wp->matched_rule, brandagent_ucp_rewrite_rule_patterns(), true );
}

/**
 * Register the rewrite rules for Brand Agents UCP discovery endpoints.
 *
 * Called from brandagent_register_routes() on `init` and again on activation
 * before flush_rewrite_rules(), matching how the existing Brand Agent proxy
 * routes are registered. `/.well-known/poppy.json` (on `parse_request`) and
 * `/.well-known/oauth-protected-resource` (fallback 404 on late
 * `template_redirect`) are matched directly off REQUEST_URI so they work
 * without requiring rewrite flushes.
 */
function brandagent_ucp_register_routes() {
	$patterns = brandagent_ucp_rewrite_rule_patterns();

	add_rewrite_rule(
		$patterns[0],
		'index.php?' . BRANDAGENT_UCP_QUERY_VAR . '=1',
		'top'
	);

	add_rewrite_rule(
		$patterns[1],
		'index.php?' . BRANDAGENT_UCP_QUERY_VAR . '=1&' . BRANDAGENT_UCP_VERSION_QUERY_VAR . '=$matches[1]',
		'top'
	);
}

/**
 * Clear stale persisted discovery rewrite rules left by upgrades (e.g. obsolete
 * 0.10.41-0.10.42 top-priority `poppy.json` / `oauth-protected-resource` rules,
 * or pre-0.10.41 UCP rules missing pinned version leaves) without adding new
 * options or steady-state DB writes.
 *
 * Runs on `init` (priority 20, after `brandagent_register_routes()` at priority
 * 10 and before `WP::parse_request()`), so automatic updates clear stale rules
 * on the very first frontend request without waiting for an admin visit.
 */
function brandagent_well_known_cleanup_stale_rewrite_rules() {
	if ( function_exists( 'wp_installing' ) && wp_installing() ) {
		return;
	}

	$rules = get_option( 'rewrite_rules' );
	if ( ! is_array( $rules ) ) {
		return;
	}

	$patterns       = brandagent_ucp_rewrite_rule_patterns();
	$has_stale_rule = ( isset( $rules['^\.well-known/poppy\.json$'] )
		&& 'index.php?brandagent_well_known=poppy' === $rules['^\.well-known/poppy\.json$'] )
		|| ( isset( $rules['^\.well-known/oauth-protected-resource$'] )
			&& 'index.php?brandagent_well_known=oauth-protected-resource' === $rules['^\.well-known/oauth-protected-resource$'] )
		|| ( isset( $rules[ $patterns[0] ] )
			&& 'index.php?' . BRANDAGENT_UCP_QUERY_VAR . '=1' === $rules[ $patterns[0] ]
			&& ! isset( $rules[ $patterns[1] ] ) );

	if ( $has_stale_rule ) {
		delete_option( 'rewrite_rules' );
		if ( isset( $GLOBALS['wp_rewrite'] ) && is_object( $GLOBALS['wp_rewrite'] ) ) {
			$GLOBALS['wp_rewrite']->rules = null;
		}
	}
}
add_action( 'init', 'brandagent_well_known_cleanup_stale_rewrite_rules', 20 );

/**
 * Expose the UCP query vars so WP keeps them when the rewrite rules match.
 *
 * @param array $vars Registered query vars.
 * @return array
 */
function brandagent_ucp_register_query_vars( $vars ) {
	$vars[] = BRANDAGENT_UCP_QUERY_VAR;
	$vars[] = BRANDAGENT_UCP_VERSION_QUERY_VAR;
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
 * Whether a discovery query var was supplied directly via $_GET, $_POST, or the
 * raw query string rather than internally populated by a WordPress rewrite rule.
 *
 * Rejecting request-supplied discovery query vars prevents public query-var spoofing
 * (e.g. GET /?brandagent_ucp=1 or POST overrides) from poisoning CDN caches on
 * arbitrary storefront URLs.
 *
 * @param string $name            Query var name.
 * @param string $raw_request_uri Optional raw REQUEST_URI value.
 * @return bool
 */
function brandagent_well_known_query_var_is_spoofed( $name, $raw_request_uri = '' ) {
	if ( isset( $_GET ) && is_array( $_GET ) && array_key_exists( $name, $_GET ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Checking presence only to reject spoofed public query vars.
		return true;
	}

	if ( isset( $_POST ) && is_array( $_POST ) && array_key_exists( $name, $_POST ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Checking presence only to reject spoofed public query vars.
		return true;
	}

	$query_string = '';
	if ( '' !== $raw_request_uri ) {
		$query_pos = strpos( $raw_request_uri, '?' );
		if ( false !== $query_pos ) {
			$query_string = (string) substr( $raw_request_uri, $query_pos + 1 );
		}
	}
	if ( '' === $query_string && isset( $_SERVER['QUERY_STRING'] ) && is_string( $_SERVER['QUERY_STRING'] ) ) {
		$query_string = $_SERVER['QUERY_STRING'];
	}

	if ( '' !== $query_string ) {
		$parsed = array();
		parse_str( $query_string, $parsed );
		if ( array_key_exists( $name, $parsed ) ) {
			return true;
		}
	}

	return false;
}

/**
 * Match the current request against the supported .well-known discovery routes.
 *
 * Checks rewritten UCP query vars first (ignoring any query var supplied via
 * $_GET / query string and verifying the request path suffix), then falls back
 * to REQUEST_URI so all endpoints work on both pretty and plain permalinks and
 * on installs whose rewrite rules have not been flushed. Enforces exact-path
 * and no-query-string rules for /.well-known/poppy.json.
 *
 * @param object|null $wp Optional WP instance passed to parse_request.
 * @return array<string, string>|null Matched route metadata, or null when not matched.
 */
function brandagent_well_known_match_request( $wp = null ) {
	$raw_request_uri  = isset( $_SERVER['REQUEST_URI'] ) && is_string( $_SERVER['REQUEST_URI'] )
		? wp_unslash( $_SERVER['REQUEST_URI'] )
		: '';
	$query_pos        = '' !== $raw_request_uri ? strpos( $raw_request_uri, '?' ) : false;
	$raw_path         = false === $query_pos ? $raw_request_uri : substr( $raw_request_uri, 0, $query_pos );
	$has_query_string = false !== $query_pos
		|| ( isset( $_SERVER['QUERY_STRING'] ) && is_string( $_SERVER['QUERY_STRING'] ) && '' !== $_SERVER['QUERY_STRING'] );

	if ( '' !== $raw_path && ( '/' !== $raw_path[0] || ( strlen( $raw_path ) >= 2 && '/' === $raw_path[1] ) ) ) {
		return null;
	}

	$normalized_ucp_path = ( strlen( $raw_path ) > 1 && '/' === substr( $raw_path, -1 ) )
		? substr( $raw_path, 0, -1 )
		: $raw_path;

	if ( 1 === intval( brandagent_well_known_get_query_var( BRANDAGENT_UCP_QUERY_VAR, $wp ) )
		&& ! brandagent_well_known_query_var_is_spoofed( BRANDAGENT_UCP_QUERY_VAR, $raw_request_uri )
		&& ! brandagent_well_known_query_var_is_spoofed( BRANDAGENT_UCP_VERSION_QUERY_VAR, $raw_request_uri )
	) {
		$version = brandagent_well_known_get_query_var( BRANDAGENT_UCP_VERSION_QUERY_VAR, $wp );
		$version = is_string( $version ) ? $version : '';
		if ( '' === $version ) {
			if ( '' !== $raw_path && '/.well-known/ucp' !== substr( $normalized_ucp_path, -16 ) ) {
				return null;
			}
			return array(
				'type'          => 'ucp',
				'version'       => '',
				'upstream_path' => '/.well-known/ucp',
			);
		}
		if ( in_array( $version, brandagent_ucp_supported_versions(), true ) ) {
			$expected_suffix = '/.well-known/ucp/' . $version;
			if ( '' !== $raw_path && $expected_suffix !== substr( $normalized_ucp_path, -strlen( $expected_suffix ) ) ) {
				return null;
			}
			return array(
				'type'          => 'ucp',
				'version'       => $version,
				'upstream_path' => '/.well-known/ucp/' . $version,
			);
		}
		return null;
	}

	if ( '' === $raw_path ) {
		return null;
	}

	if ( '/.well-known/poppy.json' === $raw_path ) {
		if ( $has_query_string ) {
			return null;
		}
		return array(
			'type'          => 'poppy',
			'upstream_path' => '/.well-known/poppy.json',
		);
	}

	if ( '/.well-known/oauth-protected-resource' === $raw_path ) {
		return array(
			'type'          => 'oauth-protected-resource',
			'upstream_path' => '',
		);
	}

	if ( '/.well-known/ucp' === $normalized_ucp_path ) {
		return array(
			'type'          => 'ucp',
			'version'       => '',
			'upstream_path' => '/.well-known/ucp',
		);
	}

	foreach ( brandagent_ucp_supported_versions() as $version ) {
		if ( '/.well-known/ucp/' . $version === $normalized_ucp_path ) {
			return array(
				'type'          => 'ucp',
				'version'       => $version,
				'upstream_path' => '/.well-known/ucp/' . $version,
			);
		}
	}

	return null;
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
 * Whether the local connection can proxy UCP and Poppy discovery.
 *
 * Gates on completed Brand Agents onboarding (BAOauthSuccess == 1) so both
 * connected WooCommerce stores and connected plain WordPress sites are
 * supported while the upstream profile enforces canonical feature settings
 * and platform capabilities.
 *
 * @return bool
 */
function brandagent_ucp_is_enabled() {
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
 * Resolve and prepare the HTTP response for a Brand Agents .well-known request.
 *
 * Matches legacy UCP's `parse_request` lifecycle for proxied discovery endpoints:
 * - Returns null when the request does not match, for `oauth-protected-resource`
 *   (whose unclaimed fallback 404 is deferred to late `template_redirect` so
 *   third-party OAuth/MCP plugins can respond first), when a physical file exists,
 *   or when `poppy.json` is requested on an unconnected site.
 * - Returns clean 404 + no-store for `ucp` on unconnected sites (matching
 *   master UCP), `poppy.json` on subdirectory installs, and upstream errors / 404s.
 * - Returns 200 JSON + `Cache-Control: public, max-age=60` for valid upstream
 *   manifests.
 *
 * @param object|null $wp Optional WP instance passed to parse_request.
 * @return array<string, mixed>|null Response descriptor, or null to yield.
 */
function brandagent_well_known_build_response( $wp = null ) {
	$route = brandagent_well_known_match_request( $wp );
	if ( null === $route ) {
		if ( brandagent_ucp_matched_own_rewrite_rule( $wp ) ) {
			return brandagent_well_known_not_found_response();
		}
		return null;
	}

	if ( 'poppy' === $route['type'] && brandagent_well_known_physical_file_exists( '.well-known/poppy.json' ) ) {
		return null;
	}

	if ( 'oauth-protected-resource' === $route['type'] ) {
		// Defer fallback 404 emission to late template_redirect (priority 99) so
		// third-party OAuth/MCP plugins can serve their own metadata first,
		// including when server-side Brand Agents publication is disabled.
		return null;
	}

	if ( ! brandagent_ucp_is_enabled() ) {
		if ( 'poppy' === $route['type'] ) {
			return null;
		}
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

	$serving_host    = brandagent_well_known_get_serving_host();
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
 * Hooked on `parse_request` (matching master UCP) so the response is emitted
 * before WP loads template machinery. When a manifest is unavailable or the
 * backend cannot be reached, sends a definitive 404 + no-store before WordPress
 * can route an unknown path to the site's front page.
 *
 * @param object|null $wp Optional WP instance passed by parse_request.
 */
function brandagent_ucp_maybe_serve( $wp = null ) {
	$response = brandagent_well_known_build_response( $wp );
	if ( null === $response ) {
		return;
	}

	if ( 404 === (int) $response['status'] ) {
		brandagent_ucp_serve_not_found();
	}

	if ( function_exists( 'header_remove' ) ) {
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

/**
 * Whether a query var's effective value matches an externally supplied value
 * from `$_POST`, `$_GET`, or the raw query string.
 *
 * @param string $name            Query var name.
 * @param mixed  $value           Effective value from `$wp->query_vars`.
 * @param string $raw_request_uri Optional raw REQUEST_URI value.
 * @return bool
 */
function brandagent_well_known_query_var_matches_external_value( $name, $value, $raw_request_uri = '' ) {
	$unslashed_value = wp_unslash( $value );

	foreach ( array( isset( $_POST ) ? $_POST : null, isset( $_GET ) ? $_GET : null ) as $source ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.NonceVerification.Recommended -- Comparing effective query var values against request inputs only.
		if ( is_array( $source ) && array_key_exists( $name, $source ) ) {
			$external           = $source[ $name ];
			$unslashed_external = wp_unslash( $external );
			if ( $value === $external || $value === $unslashed_external || $unslashed_value === $unslashed_external ) {
				return true;
			}
		}
	}

	$query_string = '';
	if ( '' !== $raw_request_uri ) {
		$query_pos = strpos( $raw_request_uri, '?' );
		if ( false !== $query_pos ) {
			$query_string = (string) substr( $raw_request_uri, $query_pos + 1 );
		}
	}
	if ( '' === $query_string && isset( $_SERVER['QUERY_STRING'] ) && is_string( $_SERVER['QUERY_STRING'] ) ) {
		$query_string = wp_unslash( $_SERVER['QUERY_STRING'] );
	}

	if ( '' !== $query_string ) {
		$parsed = array();
		parse_str( $query_string, $parsed );
		if ( array_key_exists( $name, $parsed )
			&& ( $value === $parsed[ $name ] || $unslashed_value === $parsed[ $name ] )
		) {
			return true;
		}
	}

	return false;
}

/**
 * Whether `$wp->query_vars` contains any internally populated route query var
 * rather than only public parameters supplied externally via `$_GET`, `$_POST`,
 * or the raw query string.
 *
 * @param object|null $wp Optional WP instance (defaults to global $wp).
 * @return bool
 */
function brandagent_oauth_protected_resource_has_route_query_vars( $wp = null ) {
	if ( null === $wp && isset( $GLOBALS['wp'] ) && is_object( $GLOBALS['wp'] ) ) {
		$wp = $GLOBALS['wp'];
	}

	if ( ! is_object( $wp ) || ! isset( $wp->query_vars ) || ! is_array( $wp->query_vars ) ) {
		return false;
	}

	$matched_query_vars = array();
	if ( isset( $wp->matched_query )
		&& is_string( $wp->matched_query )
		&& '' !== $wp->matched_query
		&& 'brandagent_well_known=oauth-protected-resource' !== $wp->matched_query
	) {
		parse_str( $wp->matched_query, $matched_query_vars );
	}

	$raw_request_uri = isset( $_SERVER['REQUEST_URI'] ) && is_string( $_SERVER['REQUEST_URI'] )
		? wp_unslash( $_SERVER['REQUEST_URI'] )
		: '';

	foreach ( $wp->query_vars as $query_var => $value ) {
		if ( ! is_string( $query_var ) ) {
			continue;
		}
		if ( array_key_exists( $query_var, $matched_query_vars ) && $matched_query_vars[ $query_var ] === $value ) {
			return true;
		}
		if ( ! brandagent_well_known_query_var_matches_external_value( $query_var, $value, $raw_request_uri ) ) {
			return true;
		}
	}

	return false;
}

/**
 * Whether Clarity should suppress canonical redirects and emit a fallback empty
 * 404 for an unclaimed `/.well-known/oauth-protected-resource` request.
 *
 * Evaluates after WordPress query resolution so physical files, rewrite/REST/
 * query handlers, and earlier `template_redirect` (priority 0-98) OAuth/MCP
 * plugins can respond first regardless of server-side Brand Agents publication
 * state. On Plain permalinks, WordPress routes unrecognized `.well-known/*`
 * paths to the homepage (`is_404() === false`) with empty `$wp->query_vars`;
 * allow the fallback 404 there too unless an internal route query var claimed
 * the request.
 *
 * @param object|null $wp Optional WP instance (defaults to global $wp).
 * @return bool
 */
function brandagent_oauth_protected_resource_should_serve_not_found( $wp = null ) {
	if ( null === $wp && isset( $GLOBALS['wp'] ) && is_object( $GLOBALS['wp'] ) ) {
		$wp = $GLOBALS['wp'];
	}

	$route = brandagent_well_known_match_request( $wp );
	if ( null === $route || 'oauth-protected-resource' !== $route['type'] ) {
		return false;
	}

	if ( ! brandagent_ucp_is_enabled()
		|| ! brandagent_well_known_is_root_install()
		|| brandagent_well_known_physical_file_exists( '.well-known/oauth-protected-resource' )
	) {
		return false;
	}

	if ( function_exists( 'is_404' ) && is_404() ) {
		return true;
	}

	// If a stale 0.10.41-0.10.42 top-priority oauth-protected-resource rewrite rule
	// still matched in flight (e.g. object-cache race), WordPress clears is_404()
	// and drops the removed brandagent_well_known query var leaving no internal
	// route query vars. Third-party rewrite rules have their own matched_query and
	// query vars and are left untouched.
	if ( is_object( $wp )
		&& isset( $wp->matched_rule )
		&& '^\.well-known/oauth-protected-resource$' === $wp->matched_rule
		&& isset( $wp->matched_query )
		&& 'brandagent_well_known=oauth-protected-resource' === $wp->matched_query
		&& isset( $wp->query_vars )
		&& is_array( $wp->query_vars )
		&& ! brandagent_oauth_protected_resource_has_route_query_vars( $wp )
	) {
		return true;
	}

	if ( '' === (string) get_option( 'permalink_structure', '' ) ) {
		return ! brandagent_oauth_protected_resource_has_route_query_vars( $wp );
	}

	return false;
}

/**
 * Suppress WordPress canonical redirects for unclaimed
 * `/.well-known/oauth-protected-resource` requests so third-party
 * `template_redirect` handlers can respond and unclaimed requests fall through
 * to our clean 404 + no-store fallback.
 *
 * @param string|false $redirect_url Candidate canonical redirect URL.
 * @return string|false
 */
function brandagent_oauth_protected_resource_suppress_redirect_canonical( $redirect_url ) {
	if ( brandagent_oauth_protected_resource_should_serve_not_found() ) {
		return false;
	}

	return $redirect_url;
}
add_filter( 'redirect_canonical', 'brandagent_oauth_protected_resource_suppress_redirect_canonical' );

/**
 * Suppress WordPress guessed-permalink 404 redirects for unclaimed
 * `/.well-known/oauth-protected-resource` requests.
 *
 * @param bool $do_redirect Whether WordPress should guess a 404 redirect target.
 * @return bool
 */
function brandagent_oauth_protected_resource_suppress_guess_404( $do_redirect ) {
	if ( brandagent_oauth_protected_resource_should_serve_not_found() ) {
		return false;
	}

	return $do_redirect;
}
add_filter( 'do_redirect_guess_404_permalink', 'brandagent_oauth_protected_resource_suppress_guess_404' );

/**
 * Emit a clean empty 404 + no-store fallback for unclaimed
 * `/.well-known/oauth-protected-resource` requests after earlier
 * `template_redirect` handlers (priority 0-98) have had a chance to respond.
 */
function brandagent_oauth_protected_resource_maybe_serve_not_found() {
	if ( ! brandagent_oauth_protected_resource_should_serve_not_found() ) {
		return;
	}

	brandagent_ucp_serve_not_found();
}
add_action( 'template_redirect', 'brandagent_oauth_protected_resource_maybe_serve_not_found', 99 );
