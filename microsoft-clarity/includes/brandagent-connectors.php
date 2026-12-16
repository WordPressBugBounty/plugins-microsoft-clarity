<?php
/**
 * Brand Agent third-party connectors.
 *
 * The Clarity dashboard iframe owns the UI. This file is the privileged HMAC
 * bridge: admin-ajax operations are signed here and sent directly to AdsAgentServer.
 * The browser never receives the merchant secret, advertiser id, or connector id.
 *
 * @package MicrosoftClarity
 */

defined( 'ABSPATH' ) || exit;

define( 'BRANDAGENT_CONNECTORS_PATH', '/api/v1/advertiser/connectors' );
define( 'BRANDAGENT_HOUSECALL_PRO_SUBMIT_API_KEY_PATH', '/api/v1/advertiser/connectors/housecallpro/api-key' );
define( 'BRANDAGENT_HOUSECALL_PRO_API_KEY_VALIDATE_PATH', '/api/housecallpro/api-key/validate' );
define( 'BRANDAGENT_CONNECTOR_SQUARE_PROVIDER_ID', 'square' );
define( 'BRANDAGENT_CONNECTOR_HUBSPOT_PROVIDER_ID', 'hubspot' );
define( 'BRANDAGENT_CONNECTOR_CALENDLY_PROVIDER_ID', 'calendly' );
define( 'BRANDAGENT_CONNECTOR_JOBBER_PROVIDER_ID', 'jobber' );
define( 'BRANDAGENT_CONNECTOR_HOUSECALL_PRO_PROVIDER_ID', 'housecallpro' );
define( 'BRANDAGENT_CONNECTOR_SALESFORCE_PROVIDER_ID', 'salesforce' );
define( 'BRANDAGENT_CONNECTOR_EMAIL_PROVIDER_ID', 'email' );
define( 'BRANDAGENT_CONNECTOR_HCP_MANAGEMENT_PROTOCOL_VERSION', 1 );
define( 'BRANDAGENT_CONNECTOR_MAXIMUM_API_KEY_BYTES', 4096 );
define( 'BRANDAGENT_CONNECTOR_MAXIMUM_DURATION_MINUTES', 24 * 60 );
define( 'BRANDAGENT_CONNECTOR_MAXIMUM_SERVICE_COUNT', 200 );
define( 'BRANDAGENT_CONNECTOR_MAXIMUM_SERVICE_ID_BYTES', 512 );
define( 'BRANDAGENT_CONNECTOR_MAXIMUM_SERVICE_NAME_BYTES', 512 );
define( 'BRANDAGENT_CONNECTOR_MAXIMUM_DISPLAY_NAME_LENGTH', 80 );
define( 'BRANDAGENT_CONNECTOR_MAXIMUM_SERVICE_CATALOG_BYTES', 256 * 1024 );
define( 'BRANDAGENT_CONNECTOR_MAXIMUM_OPERATION_POLL_ATTEMPTS', 3 );

/**
 * @return array Provider ids this plugin may proxy to AdsAgentServer.
 */
function brandagent_connectors_supported_provider_ids() {
	return array(
		BRANDAGENT_CONNECTOR_SQUARE_PROVIDER_ID,
		BRANDAGENT_CONNECTOR_HUBSPOT_PROVIDER_ID,
		BRANDAGENT_CONNECTOR_CALENDLY_PROVIDER_ID,
		BRANDAGENT_CONNECTOR_JOBBER_PROVIDER_ID,
		BRANDAGENT_CONNECTOR_HOUSECALL_PRO_PROVIDER_ID,
		BRANDAGENT_CONNECTOR_SALESFORCE_PROVIDER_ID,
		BRANDAGENT_CONNECTOR_EMAIL_PROVIDER_ID,
	);
}

/**
 * @return bool Whether this site has a usable plain-WordPress Brand Agents connection.
 */
function brandagent_connectors_has_wordpress_connection() {
	return function_exists( 'brandagent_wordpress_has_connection' )
		&& brandagent_wordpress_has_connection();
}

/**
 * admin-ajax entry point used by js/add_window_listeners.js after a
 * WORDPRESS_CONNECTOR_REQUEST postMessage from the Clarity iframe.
 *
 * The iframe does not send the nonce or connector ids. The parent holds the nonce
 * via wp_localize_script and PHP resolves connector ids from status.
 */
add_action( 'wp_ajax_brandagent_connectors', 'brandagent_connectors_ajax' );
function brandagent_connectors_ajax() {
	if ( function_exists( 'nocache_headers' ) ) {
		nocache_headers();
	}

	$nonce = isset( $_POST['nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['nonce'] ) ) : '';
	if ( ! wp_verify_nonce( $nonce, 'wp_ajax_brandagent_connectors' ) ) {
		wp_send_json_error( array( 'message' => 'Invalid nonce.' ), 403 );
	}

	if ( ! current_user_can( 'manage_options' ) ) {
		wp_send_json_error( array( 'message' => 'WordPress administrator access is required.' ), 403 );
	}

	if ( ! brandagent_connectors_has_wordpress_connection() ) {
		$code    = 'wordpress_connection_incomplete';
		$message = 'The WordPress Brand Agent connection has not completed on this site. Complete the Brand Agent connection in the Clarity plugin, then retry the integration.';
		if ( ! function_exists( 'brandagent_wordpress_has_connection' ) ) {
			$code    = 'wordpress_connection_unavailable';
			$message = 'The WordPress Brand Agent connection component is unavailable. Update or reinstall the Clarity plugin, then reconnect Brand Agent and retry the integration.';
		} elseif ( get_option( 'BAOauthSuccess' ) == 1 ) {
			$code    = 'wordpress_hmac_secret_unavailable';
			$message = 'The WordPress Brand Agent connection is marked complete, but its HMAC credential is missing or could not be read. Reconnect Brand Agent in the Clarity plugin, then retry the integration. If this continues, contact support.';
		}

		wp_send_json_error(
			array(
				'code'    => $code,
				'message' => $message,
			),
			409
		);
	}

	$raw_operation   = isset( $_POST['operation'] ) ? wp_unslash( $_POST['operation'] ) : 'status';
	$raw_provider_id = isset( $_POST['providerId'] ) ? wp_unslash( $_POST['providerId'] ) : '';
	if ( ! is_string( $raw_operation ) || ! is_string( $raw_provider_id ) ) {
		wp_send_json_error(
			array(
				'code'    => 'invalid_request',
				'message' => 'Invalid connector request.',
			),
			400
		);
	}

	$operation                     = sanitize_key( $raw_operation );
	$provider_id                   = sanitize_key( $raw_provider_id );
	$api_key                       = isset( $_POST['apiKey'] ) ? wp_unslash( $_POST['apiKey'] ) : null;
	$duration_minutes              = isset( $_POST['durationMinutes'] ) ? wp_unslash( $_POST['durationMinutes'] ) : null;
	$configuration                 = isset( $_POST['configuration'] ) ? wp_unslash( $_POST['configuration'] ) : null;
	$email_inbox                   = isset( $_POST['emailInbox'] ) ? wp_unslash( $_POST['emailInbox'] ) : null;
	$operation_id                  = isset( $_POST['operationId'] ) ? wp_unslash( $_POST['operationId'] ) : null;
	$authorization_state           = isset( $_POST['authorizationState'] ) ? wp_unslash( $_POST['authorizationState'] ) : null;
	$expected_config_revision      = isset( $_POST['expectedConfigurationRevision'] ) ? wp_unslash( $_POST['expectedConfigurationRevision'] ) : null;
	$service_catalog_version       = isset( $_POST['serviceCatalogVersion'] ) ? wp_unslash( $_POST['serviceCatalogVersion'] ) : null;
	unset( $_POST['apiKey'], $_POST['authorizationState'] );

	$replace_pending_authorization = false;
	if ( isset( $_POST['replacePendingAuthorization'] ) ) {
		$replace_pending_authorization = brandagent_connectors_parse_boolean(
			wp_unslash( $_POST['replacePendingAuthorization'] )
		);
		if ( null === $replace_pending_authorization ) {
			$api_key             = null;
			$authorization_state = null;
			wp_send_json_error(
				array(
					'code'    => 'invalid_request',
					'message' => 'Invalid connector request.',
				),
				400
			);
		}
	}

	$expected_authorization_version = null;
	if ( isset( $_POST['expectedAuthorizationVersion'] ) ) {
		$raw_expected_authorization_version = wp_unslash( $_POST['expectedAuthorizationVersion'] );
		if ( ! is_scalar( $raw_expected_authorization_version ) ) {
			$api_key             = null;
			$authorization_state = null;
			wp_send_json_error(
				array(
					'code'    => 'invalid_request',
					'message' => 'Invalid connector request.',
				),
				400
			);
		}
		$expected_authorization_version = sanitize_text_field(
			(string) $raw_expected_authorization_version
		);
	}
	$result = brandagent_connectors_execute_operation(
		$operation,
		$provider_id,
		$replace_pending_authorization,
		$expected_authorization_version,
		$api_key,
		$duration_minutes,
		$configuration,
		array(
			'operationId'                   => $operation_id,
			'authorizationState'            => $authorization_state,
			'expectedConfigurationRevision' => $expected_config_revision,
			'serviceCatalogVersion'         => $service_catalog_version,
		),
		$email_inbox
	);
	$api_key             = null;
	$authorization_state = null;

	if ( is_wp_error( $result ) ) {
		$error_data = $result->get_error_data();
		$status     = ( is_array( $error_data ) && isset( $error_data['status'] ) )
			? (int) $error_data['status']
			: 500;
		if ( $status < 400 || $status > 599 ) {
			$status = 500;
		}
		$error = array(
			'code'    => $result->get_error_code(),
			'message' => $result->get_error_message(),
		);
		if ( is_array( $error_data ) && isset( $error_data['connector'] ) ) {
			$error['connector'] = brandagent_connectors_project_connector_for_ui( $error_data['connector'] );
		}
		if ( is_array( $error_data ) && isset( $error_data['services'] ) ) {
			$error['services'] = $error_data['services'];
		}
		if ( is_array( $error_data ) && isset( $error_data['operation'] ) ) {
			$error['operation'] = $error_data['operation'];
		}
		if ( is_array( $error_data ) && isset( $error_data['operationId'] ) && is_string( $error_data['operationId'] ) ) {
			$error['operationId'] = $error_data['operationId'];
		}
		if ( is_array( $error_data ) && isset( $error_data['authorizationCompleted'] ) && is_bool( $error_data['authorizationCompleted'] ) ) {
			$error['authorizationCompleted'] = $error_data['authorizationCompleted'];
		}
		if ( is_array( $error_data ) && isset( $error_data['configurationApplied'] ) && is_bool( $error_data['configurationApplied'] ) ) {
			$error['configurationApplied'] = $error_data['configurationApplied'];
		}
		if ( is_array( $error_data ) && isset( $error_data['configurationErrorCode'] ) && is_string( $error_data['configurationErrorCode'] ) ) {
			$error['configurationErrorCode'] = $error_data['configurationErrorCode'];
		}
		wp_send_json_error( $error, $status );
	}

	wp_send_json_success( $result );
}

/**
 * Parse a strict boolean value from an admin-ajax field.
 *
 * @param mixed $value Candidate value.
 * @return bool|null Parsed value, or null when invalid.
 */
function brandagent_connectors_parse_boolean( $value ) {
	if ( is_bool( $value ) ) {
		return $value;
	}

	if ( is_int( $value ) && ( 0 === $value || 1 === $value ) ) {
		return 1 === $value;
	}

	if ( ! is_string( $value ) ) {
		return null;
	}

	$normalized = strtolower( trim( $value ) );
	if ( '1' === $normalized || 'true' === $normalized ) {
		return true;
	}

	if ( '0' === $normalized || 'false' === $normalized ) {
		return false;
	}

	return null;
}

/**
 * Count a UTF-8 string using the UTF-16 code units used by JavaScript and AdsAgentServer.
 *
 * @param mixed $value Candidate string.
 * @return int|null UTF-16 length.
 */
function brandagent_connectors_utf16_length( $value ) {
	if ( ! is_string( $value ) ) {
		return null;
	}

	$characters = preg_split( '//u', $value, -1, PREG_SPLIT_NO_EMPTY );
	if ( false === $characters ) {
		return null;
	}

	$length = 0;
	foreach ( $characters as $character ) {
		$length += 4 === strlen( $character ) ? 2 : 1;
	}

	return $length;
}

/**
 * Derive the legacy display-name fallback using the AdsAgentServer truncation rule.
 *
 * @param string $name Valid canonical service name.
 * @return string|null Safe display name.
 */
function brandagent_connectors_default_display_name( $name ) {
	$characters = preg_split( '//u', $name, -1, PREG_SPLIT_NO_EMPTY );
	if ( false === $characters ) {
		return null;
	}

	$display_name = '';
	$length       = 0;
	foreach ( $characters as $character ) {
		$character_length = 4 === strlen( $character ) ? 2 : 1;
		if ( $length + $character_length > BRANDAGENT_CONNECTOR_MAXIMUM_DISPLAY_NAME_LENGTH ) {
			break;
		}

		$display_name .= $character;
		$length       += $character_length;
	}

	$display_name = rtrim( $display_name );
	return '' === $display_name ? null : $display_name;
}

/**
 * Validate a merchant-owned service display name.
 *
 * @param mixed $value Candidate display name.
 * @return string|null Valid display name.
 */
function brandagent_connectors_validate_display_name( $value ) {
	$display_name_length = brandagent_connectors_utf16_length( $value );
	if (
		! is_string( $value )
		|| '' === $value
		|| trim( $value ) !== $value
		|| null === $display_name_length
		|| $display_name_length > BRANDAGENT_CONNECTOR_MAXIMUM_DISPLAY_NAME_LENGTH
		|| preg_match( '/[\x00-\x1F\x7F]/', $value )
		|| preg_match( '/[\x{0085}\x{2028}\x{2029}\x{200E}\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}]/u', $value )
	) {
		return null;
	}

	return $value;
}

/**
 * Sanitize a safe machine-readable error or disabled code.
 *
 * @param mixed       $value    Candidate code.
 * @param string|null $fallback Fallback code when invalid.
 * @return string|null Safe code or fallback.
 */
function brandagent_connectors_sanitize_error_code( $value, $fallback = null ) {
	if ( ! is_string( $value ) ) {
		return $fallback;
	}

	$trimmed = strtolower( trim( $value ) );
	return preg_match( '/^[a-z0-9_]{1,96}$/', $trimmed ) ? $trimmed : $fallback;
}

/**
 * Validate a canonical UUID string.
 *
 * @param mixed $value Candidate UUID.
 * @return string|null Lowercase UUID or null.
 */
function brandagent_connectors_validate_uuid( $value ) {
	if ( ! is_string( $value ) ) {
		return null;
	}

	$trimmed = strtolower( trim( $value ) );
	return preg_match( '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/', $trimmed )
		? $trimmed
		: null;
}

/**
 * Generate a fresh UUID v4 for state-bound connector mutations.
 *
 * @return string Lowercase UUID v4.
 */
function brandagent_connectors_generate_uuid_v4() {
	if ( function_exists( 'wp_generate_uuid4' ) ) {
		$uuid = brandagent_connectors_validate_uuid( wp_generate_uuid4() );
		if ( null !== $uuid ) {
			return $uuid;
		}
	}

	$bytes    = random_bytes( 16 );
	$bytes[6] = chr( ( ord( $bytes[6] ) & 0x0f ) | 0x40 );
	$bytes[8] = chr( ( ord( $bytes[8] ) & 0x3f ) | 0x80 );
	$hex      = bin2hex( $bytes );

	return sprintf(
		'%s-%s-%s-%s-%s',
		substr( $hex, 0, 8 ),
		substr( $hex, 8, 4 ),
		substr( $hex, 12, 4 ),
		substr( $hex, 16, 4 ),
		substr( $hex, 20, 12 )
	);
}

/**
 * Validate an opaque one-time authorization state token.
 *
 * @param mixed $value Candidate state token.
 * @return string|null Valid state token or null.
 */
function brandagent_connectors_validate_authorization_state( $value ) {
	if (
		! is_string( $value )
		|| '' === $value
		|| trim( $value ) !== $value
		|| strlen( $value ) > 4096
		|| preg_match( '/[\x00-\x20\x7F]/', $value )
		|| preg_match( '/[\x{0085}\x{2028}\x{2029}\x{200E}\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}]/u', $value )
	) {
		return null;
	}

	return $value;
}

/**
 * Run one allowlisted connector operation.
 *
 * @param string          $operation                      Requested operation.
 * @param string          $provider_id                    Target provider id (required for every operation but status).
 * @param bool            $replace_pending_authorization  Whether to replace the observed pending authorization.
 * @param int|string|null $expected_authorization_version Version required when replacing pending authorization.
 * @param mixed           $api_key                        API key used only by validate_api_key and submit_api_key.
 * @param mixed           $duration_minutes               Default duration used only by submit_api_key.
 * @param mixed           $configuration                  Structured configuration used by submit_api_key/apply_configuration.
 * @param array           $options                        Optional v1 protocol parameters (operationId, authorizationState, expectedConfigurationRevision, serviceCatalogVersion).
 * @param mixed           $email_inbox                    Inbox payload used only by email_inbox_* operations.
 * @return array|WP_Error Result payload.
 */
function brandagent_connectors_execute_operation(
	$operation,
	$provider_id,
	$replace_pending_authorization = false,
	$expected_authorization_version = null,
	$api_key = null,
	$duration_minutes = null,
	$configuration = null,
	$options = array(),
	$email_inbox = null
) {
	$options                        = is_array( $options ) ? $options : array();
	$raw_operation_id               = isset( $options['operationId'] ) ? $options['operationId'] : null;
	$raw_authorization_state        = isset( $options['authorizationState'] ) ? $options['authorizationState'] : null;
	$raw_expected_config_revision   = isset( $options['expectedConfigurationRevision'] ) ? $options['expectedConfigurationRevision'] : null;
	$raw_service_catalog_version    = isset( $options['serviceCatalogVersion'] ) ? $options['serviceCatalogVersion'] : null;
	$has_protocol_options           = null !== $raw_operation_id || null !== $raw_authorization_state
		|| null !== $raw_expected_config_revision || null !== $raw_service_catalog_version;

	if ( 0 === strpos( $operation, 'email_inbox_' ) ) {
		if ( BRANDAGENT_CONNECTOR_EMAIL_PROVIDER_ID !== $provider_id || $replace_pending_authorization
			|| null !== $expected_authorization_version || null !== $api_key
			|| null !== $duration_minutes || null !== $configuration || $has_protocol_options ) {
			return new WP_Error( 'invalid_request', 'Invalid inbox request.', array( 'status' => 400 ) );
		}
		return brandagent_connectors_email_inbox_operation( $operation, $email_inbox );
	}
	// Generic disconnect stays available so an email connection without a current inbox can be recovered.
	if ( null !== $email_inbox
		|| ( BRANDAGENT_CONNECTOR_EMAIL_PROVIDER_ID === $provider_id && 'disconnect' !== $operation ) ) {
		return new WP_Error( 'verified_inbox_required', 'Use verified inbox management for email leads.', array( 'status' => 400 ) );
	}
	if ( 'status' === $operation ) {
		if (
			null !== $api_key
			|| null !== $duration_minutes
			|| null !== $configuration
			|| null !== $raw_operation_id
			|| null !== $raw_authorization_state
			|| null !== $raw_expected_config_revision
			|| null !== $raw_service_catalog_version
		) {
			return new WP_Error(
				'invalid_request',
				'API-key fields are only valid for API-key authorization.',
				array( 'status' => 400 )
			);
		}
		return brandagent_connectors_get_status();
	}

	if (
		! in_array(
			$operation,
			array( 'connect', 'validate_api_key', 'submit_api_key', 'apply_configuration', 'operation_status', 'reauthorize', 'sync', 'disconnect' ),
			true
		)
	) {
		return new WP_Error(
			'invalid_operation',
			'Unsupported connector operation.',
			array( 'status' => 400 )
		);
	}

	if ( ! in_array( $provider_id, brandagent_connectors_supported_provider_ids(), true ) ) {
		return new WP_Error(
			'unsupported_provider',
			'This plugin does not support the requested connector provider.',
			array( 'status' => 400 )
		);
	}

	if (
		BRANDAGENT_CONNECTOR_HOUSECALL_PRO_PROVIDER_ID === $provider_id
		&& in_array( $operation, array( 'connect', 'reauthorize' ), true )
	) {
		return new WP_Error(
			'api_key_required',
			'Housecall Pro requires an API key.',
			array( 'status' => 400 )
		);
	}

	if ( 'validate_api_key' === $operation ) {
		if ( BRANDAGENT_CONNECTOR_HOUSECALL_PRO_PROVIDER_ID !== $provider_id ) {
			return new WP_Error(
				'unsupported_provider',
				'The requested connector does not support API-key validation.',
				array( 'status' => 400 )
			);
		}

		if (
			$replace_pending_authorization
			|| null !== $expected_authorization_version
			|| null !== $duration_minutes
			|| null !== $configuration
			|| null !== $raw_operation_id
			|| null !== $raw_authorization_state
			|| null !== $raw_expected_config_revision
			|| null !== $raw_service_catalog_version
		) {
			return new WP_Error(
				'invalid_request',
				'API-key validation does not accept authorization or configuration fields.',
				array( 'status' => 400 )
			);
		}

		$validated_api_key = brandagent_connectors_validate_api_key( $api_key );
		$api_key           = null;
		if ( is_wp_error( $validated_api_key ) ) {
			return $validated_api_key;
		}

		return brandagent_connectors_validate_housecall_pro_api_key( $validated_api_key );
	}

	if ( 'operation_status' === $operation ) {
		if ( BRANDAGENT_CONNECTOR_HOUSECALL_PRO_PROVIDER_ID !== $provider_id ) {
			return new WP_Error(
				'unsupported_provider',
				'Operation status is not supported for the requested connector.',
				array( 'status' => 400 )
			);
		}

		if (
			$replace_pending_authorization
			|| null !== $expected_authorization_version
			|| null !== $api_key
			|| null !== $duration_minutes
			|| null !== $configuration
			|| null !== $raw_authorization_state
			|| null !== $raw_expected_config_revision
			|| null !== $raw_service_catalog_version
		) {
			return new WP_Error(
				'invalid_request',
				'Operation status only accepts a valid operation id.',
				array( 'status' => 400 )
			);
		}

		$operation_id = brandagent_connectors_validate_uuid( $raw_operation_id );
		if ( null === $operation_id ) {
			return new WP_Error(
				'invalid_request',
				'A valid UUID operation id is required.',
				array( 'status' => 400 )
			);
		}

		return brandagent_connectors_get_housecall_pro_operation_status( $provider_id, $operation_id );
	}

	if ( 'apply_configuration' === $operation ) {
		if ( BRANDAGENT_CONNECTOR_HOUSECALL_PRO_PROVIDER_ID !== $provider_id ) {
			return new WP_Error(
				'unsupported_provider',
				'Configuration is not supported for the requested connector.',
				array( 'status' => 400 )
			);
		}

		if (
			null !== $api_key
			|| null !== $duration_minutes
			|| $replace_pending_authorization
			|| null !== $raw_authorization_state
		) {
			return new WP_Error(
				'invalid_request',
				'Configuration is not supported for the requested connector.',
				array( 'status' => 400 )
			);
		}

		$operation_id = null;
		if ( null !== $raw_operation_id && '' !== $raw_operation_id ) {
			$operation_id = brandagent_connectors_validate_uuid( $raw_operation_id );
			if ( null === $operation_id ) {
				return new WP_Error(
					'invalid_request',
					'A valid UUID operation id is required.',
					array( 'status' => 400 )
				);
			}
		}

		$parsed_expected_auth_version = null;
		if ( null !== $expected_authorization_version && '' !== $expected_authorization_version ) {
			$parsed_expected_auth_version = brandagent_connectors_parse_authorization_version(
				$expected_authorization_version
			);
			if ( null === $parsed_expected_auth_version ) {
				return new WP_Error(
					'invalid_request',
					'Enter a valid expected authorization version.',
					array( 'status' => 400 )
				);
			}
		}

		$parsed_expected_config_revision = null;
		if ( null !== $raw_expected_config_revision && '' !== $raw_expected_config_revision ) {
			$parsed_expected_config_revision = brandagent_connectors_parse_authorization_version(
				$raw_expected_config_revision
			);
			if ( null === $parsed_expected_config_revision ) {
				return new WP_Error(
					'invalid_request',
					'Enter a valid expected configuration revision.',
					array( 'status' => 400 )
				);
			}
		}

		$parsed_service_catalog_version = null;
		if ( null !== $raw_service_catalog_version && '' !== $raw_service_catalog_version ) {
			$parsed_service_catalog_version = brandagent_connectors_validate_service_catalog_version(
				$raw_service_catalog_version
			);
			if ( null === $parsed_service_catalog_version ) {
				return new WP_Error(
					'invalid_service_catalog',
					'Housecall Pro returned an invalid service catalog.',
					array( 'status' => 400 )
				);
			}
		}

		$validated_configuration = brandagent_connectors_parse_api_key_configuration( $configuration, null, true );
		if ( is_wp_error( $validated_configuration ) ) {
			return $validated_configuration;
		}

		return brandagent_connectors_apply_configuration_operation(
			$provider_id,
			$validated_configuration,
			array(
				'operationId'                   => $operation_id,
				'expectedAuthorizationVersion'  => $parsed_expected_auth_version,
				'expectedConfigurationRevision' => $parsed_expected_config_revision,
				'serviceCatalogVersion'         => $parsed_service_catalog_version,
			)
		);
	}

	if ( 'submit_api_key' === $operation ) {
		if ( BRANDAGENT_CONNECTOR_HOUSECALL_PRO_PROVIDER_ID !== $provider_id ) {
			$api_key = null;
			return new WP_Error(
				'unsupported_provider',
				'The requested connector does not support API-key authorization.',
				array( 'status' => 400 )
			);
		}

		if ( null !== $raw_expected_config_revision || null !== $raw_service_catalog_version ) {
			$api_key = null;
			return new WP_Error(
				'invalid_request',
				'API-key submission does not accept configuration revision or catalog version preconditions.',
				array( 'status' => 400 )
			);
		}

		$parsed_expected_auth_version = null !== $expected_authorization_version && '' !== $expected_authorization_version
			? brandagent_connectors_parse_authorization_version( $expected_authorization_version )
			: null;
		if ( null === $parsed_expected_auth_version && null !== $expected_authorization_version && '' !== $expected_authorization_version ) {
			$api_key = null;
			return new WP_Error(
				'expected_authorization_version_required',
				'A positive expected authorization version is required to replace pending authorization.',
				array( 'status' => 400 )
			);
		}
		if ( ! $replace_pending_authorization && null !== $parsed_expected_auth_version ) {
			$api_key = null;
			return new WP_Error(
				'replace_pending_authorization_required',
				'Expected authorization version is only valid when replacing pending authorization.',
				array( 'status' => 400 )
			);
		}
		if ( $replace_pending_authorization && null === $parsed_expected_auth_version ) {
			$api_key = null;
			return new WP_Error(
				'expected_authorization_version_required',
				'A positive expected authorization version is required to replace pending authorization.',
				array( 'status' => 400 )
			);
		}
		if ( null !== $raw_operation_id && ( $replace_pending_authorization || null !== $parsed_expected_auth_version ) ) {
			$api_key = null;
			return new WP_Error(
				'invalid_request',
				'Pending authorization replacement fields cannot be combined with a pre-supplied operation id.',
				array( 'status' => 400 )
			);
		}

		$operation_id        = null;
		$authorization_state = null;
		if ( null !== $raw_operation_id || null !== $raw_authorization_state ) {
			$operation_id        = brandagent_connectors_validate_uuid( $raw_operation_id );
			$authorization_state = brandagent_connectors_validate_authorization_state( $raw_authorization_state );
			if ( null === $operation_id || null === $authorization_state ) {
				$api_key = null;
				return new WP_Error(
					'invalid_request',
					'A valid operation id and authorization state are required.',
					array( 'status' => 400 )
				);
			}
		}

		$validated_api_key = brandagent_connectors_validate_api_key( $api_key );
		$api_key           = null;
		if ( is_wp_error( $validated_api_key ) ) {
			return $validated_api_key;
		}

		$validated_configuration = null;
		if ( null !== $configuration || null !== $duration_minutes ) {
			$validated_configuration = brandagent_connectors_parse_api_key_configuration(
				$configuration,
				$duration_minutes,
				false
			);
			if ( is_wp_error( $validated_configuration ) ) {
				return $validated_configuration;
			}
		}

		return brandagent_connectors_connect_api_key_provider(
			$provider_id,
			$validated_api_key,
			$validated_configuration,
			array(
				'replacePendingAuthorization'  => (bool) $replace_pending_authorization,
				'expectedAuthorizationVersion' => $parsed_expected_auth_version,
				'operationId'                  => $operation_id,
				'authorizationState'           => $authorization_state,
			)
		);
	}

	if (
		null !== $raw_operation_id
		|| null !== $raw_authorization_state
		|| null !== $raw_expected_config_revision
		|| null !== $raw_service_catalog_version
	) {
		return new WP_Error(
			'invalid_request',
			'Protocol operation fields are not valid for this connector operation.',
			array( 'status' => 400 )
		);
	}

	$reauthorization_payload = null;
	if ( 'reauthorize' === $operation ) {
		if ( $replace_pending_authorization ) {
			$expected_authorization_version = brandagent_connectors_parse_authorization_version(
				$expected_authorization_version
			);
			if ( null === $expected_authorization_version ) {
				return new WP_Error(
					'expected_authorization_version_required',
					'A positive expected authorization version is required to replace pending authorization.',
					array( 'status' => 400 )
				);
			}
			$reauthorization_payload = array(
				'replacePendingAuthorization'  => true,
				'expectedAuthorizationVersion' => $expected_authorization_version,
			);
		} elseif ( null !== $expected_authorization_version && '' !== $expected_authorization_version ) {
			return new WP_Error(
				'replace_pending_authorization_required',
				'Expected authorization version is only valid when replacing pending authorization.',
				array( 'status' => 400 )
			);
		}
	} elseif ( $replace_pending_authorization || null !== $expected_authorization_version ) {
		return new WP_Error(
			'invalid_request',
			'Pending authorization replacement is only valid for reauthorization.',
			array( 'status' => 400 )
		);
	}

	if ( null !== $api_key || null !== $duration_minutes || null !== $configuration ) {
		return new WP_Error(
			'invalid_request',
			'API-key fields are only valid for API-key authorization.',
			array( 'status' => 400 )
		);
	}

	if ( 'connect' === $operation ) {
		$response = brandagent_connectors_api_request(
			'POST',
			'',
			array( 'providerId' => $provider_id )
		);
		return is_wp_error( $response ) ? $response : brandagent_connectors_validate_authorization_response( $response );
	}

	$status = brandagent_connectors_get_raw_status();
	if ( is_wp_error( $status ) ) {
		return $status;
	}

	$connector = brandagent_connectors_find_provider_item( $status['connectors'], $provider_id );
	if ( empty( $connector['connectorId'] ) ) {
		return new WP_Error(
			'connector_not_found',
			'No connector exists for the requested provider.',
			array( 'status' => 404 )
		);
	}

	$connector_id = rawurlencode( $connector['connectorId'] );
	switch ( $operation ) {
		case 'reauthorize':
			$response = brandagent_connectors_api_request(
				'POST',
				'/' . $connector_id . ':reauthorize',
				$reauthorization_payload
			);
			return is_wp_error( $response ) ? $response : brandagent_connectors_validate_authorization_response( $response );
		case 'sync':
			$response = brandagent_connectors_api_request( 'POST', '/' . $connector_id . ':sync' );
			return is_wp_error( $response ) ? $response : brandagent_connectors_project_sync_response_for_ui( $response );
		case 'disconnect':
			$response = brandagent_connectors_api_request( 'DELETE', '/' . $connector_id );
			return is_wp_error( $response ) ? $response : array( 'disconnected' => true );
	}

	return new WP_Error(
		'invalid_operation',
		'Unsupported connector operation.',
		array( 'status' => 400 )
	);
}

/**
 * Validate a submitted API key without changing its supported character set.
 *
 * @param mixed $value Candidate API key.
 * @return string|WP_Error Trimmed key or validation error.
 */
function brandagent_connectors_validate_api_key( $value ) {
	if ( ! is_string( $value ) || strlen( $value ) > BRANDAGENT_CONNECTOR_MAXIMUM_API_KEY_BYTES ) {
		return new WP_Error(
			'invalid_api_key',
			'Enter a valid Housecall Pro API key.',
			array( 'status' => 400 )
		);
	}

	if (
		preg_match( '/[\x00-\x1F\x7F]/', $value )
		|| preg_match( '/[\x{0085}\x{2028}\x{2029}\x{200E}\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}]/u', $value )
	) {
		return new WP_Error(
			'invalid_api_key',
			'Enter a valid Housecall Pro API key.',
			array( 'status' => 400 )
		);
	}

	$value = trim( $value );
	if ( '' === $value ) {
		return new WP_Error(
			'api_key_required',
			'Enter your Housecall Pro API key.',
			array( 'status' => 400 )
		);
	}

	return $value;
}

/**
 * Parse a bounded appointment duration.
 *
 * @param mixed $value Candidate duration.
 * @return int|null Parsed duration or null when invalid.
 */
function brandagent_connectors_parse_duration_minutes( $value ) {
	if ( is_int( $value ) ) {
		$parsed = $value;
	} elseif ( is_string( $value ) && preg_match( '/^[1-9][0-9]*$/', $value ) ) {
		$parsed = (int) $value;
	} else {
		return null;
	}

	return $parsed >= 1 && $parsed <= BRANDAGENT_CONNECTOR_MAXIMUM_DURATION_MINUTES
		? $parsed
		: null;
}

/**
 * Parse a persisted duration, preserving explicit 0 durationMinutes without coercing to 60.
 *
 * @param mixed $value    Candidate duration.
 * @param bool  $selected Whether the service is selected.
 * @return int|null Parsed duration or null when invalid.
 */
function brandagent_connectors_parse_persisted_duration_minutes( $value, $selected ) {
	if ( 0 === $value || '0' === $value ) {
		return 0;
	}

	return brandagent_connectors_parse_duration_minutes( $value );
}

/**
 * Parse Housecall Pro configuration payload.
 *
 * @param mixed $configuration       Structured browser configuration.
 * @param mixed $duration_minutes    Explicit uniform duration when configuration is omitted.
 * @param bool  $allow_display_names Whether display_names mode is allowed for this operation.
 * @return array|WP_Error Validated configuration.
 */
function brandagent_connectors_parse_api_key_configuration(
	$configuration,
	$duration_minutes,
	$allow_display_names = true
) {
	if ( null === $configuration ) {
		if ( null === $duration_minutes ) {
			return new WP_Error(
				'invalid_configuration',
				'Enter a valid Housecall Pro service configuration.',
				array( 'status' => 400 )
			);
		}

		$validated_duration = brandagent_connectors_parse_duration_minutes( $duration_minutes );
		if ( null === $validated_duration ) {
			return new WP_Error(
				'invalid_duration',
				'Enter a default duration from 1 to 1440 minutes.',
				array( 'status' => 400 )
			);
		}

		return array(
			'mode'            => 'default',
			'durationMinutes' => $validated_duration,
		);
	}

	if ( null !== $duration_minutes ) {
		return new WP_Error(
			'invalid_configuration',
			'Enter a valid Housecall Pro service configuration.',
			array( 'status' => 400 )
		);
	}

	if ( is_string( $configuration ) ) {
		$trimmed_configuration = trim( $configuration );
		if (
			'' === $trimmed_configuration
			|| '{' !== $trimmed_configuration[0]
			|| strlen( $configuration ) > BRANDAGENT_CONNECTOR_MAXIMUM_SERVICE_CATALOG_BYTES
		) {
			return new WP_Error(
				'invalid_configuration',
				'Enter a valid Housecall Pro service configuration.',
				array( 'status' => 400 )
			);
		}
		$configuration = json_decode( $configuration, true );
	}

	if ( ! is_array( $configuration ) || ! isset( $configuration['mode'] ) ) {
		return new WP_Error(
			'invalid_configuration',
			'Enter a valid Housecall Pro service configuration.',
			array( 'status' => 400 )
		);
	}

	if ( 'default' === $configuration['mode'] ) {
		$validated_duration = isset( $configuration['durationMinutes'] )
			? brandagent_connectors_parse_duration_minutes( $configuration['durationMinutes'] )
			: null;
		if ( null === $validated_duration ) {
			return new WP_Error(
				'invalid_duration',
				'Enter a default duration from 1 to 1440 minutes.',
				array( 'status' => 400 )
			);
		}

		return array(
			'mode'            => 'default',
			'durationMinutes' => $validated_duration,
		);
	}

	if ( 'display_names' === $configuration['mode'] ) {
		if ( ! $allow_display_names ) {
			return new WP_Error(
				'invalid_configuration',
				'Enter a valid Housecall Pro service configuration.',
				array( 'status' => 400 )
			);
		}

		if (
			! isset( $configuration['services'] )
			|| ! is_array( $configuration['services'] )
			|| empty( $configuration['services'] )
			|| count( $configuration['services'] ) > BRANDAGENT_CONNECTOR_MAXIMUM_SERVICE_COUNT
		) {
			return new WP_Error(
				'invalid_configuration',
				'Enter valid Housecall Pro product names.',
				array( 'status' => 400 )
			);
		}

		$services    = array();
		$service_ids = array();
		foreach ( $configuration['services'] as $service ) {
			$service_id = is_array( $service ) && isset( $service['serviceId'] )
				? brandagent_connectors_validate_service_id( $service['serviceId'] )
				: null;
			$has_display_name = is_array( $service ) && array_key_exists( 'displayName', $service );
			$raw_display_name = $has_display_name ? $service['displayName'] : null;
			$display_name     = null;
			$valid_display    = false;
			if ( $has_display_name ) {
				if ( null === $raw_display_name ) {
					$display_name  = null;
					$valid_display = true;
				} else {
					$display_name  = brandagent_connectors_validate_display_name( $raw_display_name );
					$valid_display = null !== $display_name;
				}
			}
			if (
				null === $service_id
				|| ! $valid_display
				|| isset( $service_ids[ $service_id ] )
			) {
				return new WP_Error(
					'invalid_configuration',
					'Enter valid Housecall Pro product names.',
					array( 'status' => 400 )
				);
			}

			$service_ids[ $service_id ] = true;
			$services[]                 = array(
				'serviceId'   => $service_id,
				'displayName' => $display_name,
			);
		}

		return array(
			'mode'     => 'display_names',
			'services' => $services,
		);
	}

	if (
		'per_service' !== $configuration['mode']
		|| ! isset( $configuration['services'] )
		|| ! is_array( $configuration['services'] )
		|| empty( $configuration['services'] )
		|| count( $configuration['services'] ) > BRANDAGENT_CONNECTOR_MAXIMUM_SERVICE_COUNT
	) {
		return new WP_Error(
			'invalid_configuration',
			'Enter a valid Housecall Pro service configuration.',
			array( 'status' => 400 )
		);
	}

	$services    = array();
	$service_ids = array();
	foreach ( $configuration['services'] as $service ) {
		$service_id = is_array( $service ) && isset( $service['serviceId'] )
			? brandagent_connectors_validate_service_id( $service['serviceId'] )
			: null;
		$duration   = is_array( $service ) && isset( $service['durationMinutes'] )
			? brandagent_connectors_parse_duration_minutes( $service['durationMinutes'] )
			: null;
		if (
			null === $service_id
			|| null === $duration
			|| isset( $service_ids[ $service_id ] )
		) {
			return new WP_Error(
				'invalid_configuration',
				'Enter a valid Housecall Pro service configuration.',
				array( 'status' => 400 )
			);
		}

		$service_ids[ $service_id ] = true;
		$services[]                 = array(
			'serviceId'       => $service_id,
			'durationMinutes' => $duration,
		);
	}

	return array(
		'mode'     => 'per_service',
		'services' => $services,
	);
}

/**
 * Validate the canonical service-catalog precondition.
 *
 * @param mixed $value Candidate version.
 * @return string|null Valid version.
 */
function brandagent_connectors_validate_service_catalog_version( $value ) {
	return is_string( $value ) && preg_match( '/^v1:[a-f0-9]{64}$/', $value )
		? $value
		: null;
}

/**
 * Extract the positive configuration revision from a raw Housecall Pro connector.
 *
 * @param mixed $connector Raw connector.
 * @return int|null Positive configuration revision or null.
 */
function brandagent_connectors_extract_configuration_revision( $connector ) {
	if ( ! is_array( $connector ) ) {
		return null;
	}

	if ( isset( $connector['configurationRevision'] ) ) {
		$revision = brandagent_connectors_parse_authorization_version( $connector['configurationRevision'] );
		if ( null !== $revision ) {
			return $revision;
		}
	}

	if (
		isset( $connector['providerDetails'] )
		&& is_array( $connector['providerDetails'] )
		&& isset( $connector['providerDetails']['configurationRevision'] )
	) {
		return brandagent_connectors_parse_authorization_version(
			$connector['providerDetails']['configurationRevision']
		);
	}

	return null;
}

/**
 * Extract the valid service catalog version from a raw Housecall Pro connector.
 *
 * @param mixed $connector Raw connector.
 * @return string|null Valid v1:<64-hex> version or null.
 */
function brandagent_connectors_extract_service_catalog_version( $connector ) {
	if ( ! is_array( $connector ) ) {
		return null;
	}

	if ( isset( $connector['serviceCatalogVersion'] ) ) {
		$version = brandagent_connectors_validate_service_catalog_version( $connector['serviceCatalogVersion'] );
		if ( null !== $version ) {
			return $version;
		}
	}

	if (
		isset( $connector['providerDetails'] )
		&& is_array( $connector['providerDetails'] )
		&& isset( $connector['providerDetails']['serviceCatalogVersion'] )
	) {
		return brandagent_connectors_validate_service_catalog_version(
			$connector['providerDetails']['serviceCatalogVersion']
		);
	}

	return null;
}

/**
 * Extract the pending authorization operation UUID from a raw Housecall Pro connector.
 *
 * @param mixed $connector Raw connector.
 * @return string|null Valid UUID or null.
 */
function brandagent_connectors_extract_pending_operation_id( $connector ) {
	if ( ! is_array( $connector ) ) {
		return null;
	}

	if ( isset( $connector['pendingAuthorizationOperationId'] ) ) {
		$operation_id = brandagent_connectors_validate_uuid( $connector['pendingAuthorizationOperationId'] );
		if ( null !== $operation_id ) {
			return $operation_id;
		}
	}

	if (
		isset( $connector['providerDetails'] )
		&& is_array( $connector['providerDetails'] )
		&& isset( $connector['providerDetails']['pendingAuthorizationOperationId'] )
	) {
		return brandagent_connectors_validate_uuid(
			$connector['providerDetails']['pendingAuthorizationOperationId']
		);
	}

	return null;
}

/**
 * Project actionDisabledCodes for a Housecall Pro connector.
 *
 * @param mixed $connector Raw connector.
 * @return array Action disabled code map.
 */
function brandagent_connectors_project_action_disabled_codes( $connector ) {
	$raw_codes = ( is_array( $connector ) && isset( $connector['actionDisabledCodes'] ) && is_array( $connector['actionDisabledCodes'] ) )
		? $connector['actionDisabledCodes']
		: array();
	$aliases   = array(
		'connect'             => array( 'connect' ),
		'reauthorize'         => array( 'reauthorize' ),
		'submit_api_key'      => array( 'submit_api_key', 'submitApiKey' ),
		'sync'                => array( 'sync', 'synchronize' ),
		'apply_configuration' => array( 'apply_configuration', 'applyConfiguration' ),
		'disconnect'          => array( 'disconnect' ),
	);
	$projected = array();
	foreach ( $aliases as $canonical_key => $candidate_keys ) {
		$code = null;
		foreach ( $candidate_keys as $candidate_key ) {
			if ( array_key_exists( $candidate_key, $raw_codes ) && null !== $raw_codes[ $candidate_key ] ) {
				$code = brandagent_connectors_sanitize_error_code( $raw_codes[ $candidate_key ] );
				if ( null !== $code ) {
					break;
				}
			}
		}
		$projected[ $canonical_key ] = $code;
	}

	return $projected;
}

/**
 * Resolve the safe disabled error code for a Housecall Pro action.
 *
 * @param mixed       $connector      Raw connector.
 * @param mixed       $provider       Raw provider.
 * @param array       $action_keys    Action keys to check in priority order.
 * @param string      $default_code   Fallback error code.
 * @return string Safe error code.
 */
function brandagent_connectors_resolve_hcp_disabled_code( $connector, $provider, $action_keys, $default_code = 'hcp_protocol_required' ) {
	$disabled_codes = brandagent_connectors_project_action_disabled_codes( $connector );
	foreach ( $action_keys as $action_key ) {
		if ( isset( $disabled_codes[ $action_key ] ) && null !== $disabled_codes[ $action_key ] ) {
			return $disabled_codes[ $action_key ];
		}
	}

	if ( is_array( $provider ) && isset( $provider['actionDisabledCode'] ) ) {
		$provider_code = brandagent_connectors_sanitize_error_code( $provider['actionDisabledCode'] );
		if ( null !== $provider_code ) {
			return $provider_code;
		}
	}

	return $default_code;
}

/**
 * Validate a browser-supplied service id.
 *
 * @param mixed $value Candidate service id.
 * @return string|null Valid id.
 */
function brandagent_connectors_validate_service_id( $value ) {
	if (
		! is_string( $value )
		|| '' === $value
		|| trim( $value ) !== $value
		|| strlen( $value ) > BRANDAGENT_CONNECTOR_MAXIMUM_SERVICE_ID_BYTES
		|| preg_match( '/[\x00-\x1F\x7F]/', $value )
	) {
		return null;
	}

	return $value;
}

/**
 * Check authorization independently of recoverable setup or profile-sync readiness.
 *
 * @param mixed $connector Connector state.
 * @return bool Whether the backend explicitly authorized the connector.
 */
function brandagent_connectors_is_authorized( $connector ) {
	return is_array( $connector )
		&& isset( $connector['authorizationStatus'] )
		&& is_string( $connector['authorizationStatus'] )
		&& 0 === strcasecmp( 'authorized', $connector['authorizationStatus'] );
}

/**
 * Project a v1 Housecall Pro operation envelope for the browser.
 *
 * @param mixed $envelope Raw operation envelope.
 * @return array Browser-safe operation envelope.
 */
function brandagent_connectors_project_operation_envelope_for_ui( $envelope ) {
	if ( ! is_array( $envelope ) ) {
		return array();
	}

	$projected = array();
	if ( isset( $envelope['operationId'] ) ) {
		$operation_id = brandagent_connectors_validate_uuid( $envelope['operationId'] );
		if ( null !== $operation_id ) {
			$projected['operationId'] = $operation_id;
		}
	}

	if ( isset( $envelope['kind'] ) && is_string( $envelope['kind'] ) ) {
		$kind = brandagent_connectors_sanitize_error_code( $envelope['kind'] );
		if ( null !== $kind ) {
			$projected['kind'] = $kind;
		}
	}

	if ( isset( $envelope['outcome'] ) && is_string( $envelope['outcome'] ) ) {
		$outcome = brandagent_connectors_sanitize_error_code( $envelope['outcome'] );
		if ( null !== $outcome ) {
			$projected['outcome'] = $outcome;
		}
	}

	if ( array_key_exists( 'authorizationCompleted', $envelope ) && is_bool( $envelope['authorizationCompleted'] ) ) {
		$projected['authorizationCompleted'] = $envelope['authorizationCompleted'];
	}

	if ( array_key_exists( 'profileSynchronizationStatus', $envelope ) ) {
		$projected['profileSynchronizationStatus'] = null === $envelope['profileSynchronizationStatus']
			? null
			: brandagent_connectors_sanitize_error_code( $envelope['profileSynchronizationStatus'] );
	}

	if ( array_key_exists( 'configurationApplied', $envelope ) && is_bool( $envelope['configurationApplied'] ) ) {
		$projected['configurationApplied'] = $envelope['configurationApplied'];
	}

	if ( array_key_exists( 'errorCode', $envelope ) ) {
		$projected['errorCode'] = null === $envelope['errorCode']
			? null
			: brandagent_connectors_sanitize_error_code( $envelope['errorCode'] );
	}

	if ( array_key_exists( 'resultingAuthorizationVersion', $envelope ) ) {
		$projected['resultingAuthorizationVersion'] = brandagent_connectors_parse_authorization_version(
			$envelope['resultingAuthorizationVersion']
		);
	}

	if ( array_key_exists( 'resultingConfigurationRevision', $envelope ) ) {
		$projected['resultingConfigurationRevision'] = brandagent_connectors_parse_authorization_version(
			$envelope['resultingConfigurationRevision']
		);
	}

	if ( array_key_exists( 'receiptExpiresAtUtc', $envelope ) ) {
		$projected['receiptExpiresAtUtc'] = is_string( $envelope['receiptExpiresAtUtc'] )
			? sanitize_text_field( $envelope['receiptExpiresAtUtc'] )
			: null;
	}

	if ( isset( $envelope['connector'] ) && is_array( $envelope['connector'] ) ) {
		$projected['connector'] = brandagent_connectors_project_connector_for_ui( $envelope['connector'] );
	}

	return $projected;
}

/**
 * Validate that an operation envelope matches the requested operation UUID and optional kind.
 *
 * @param mixed       $envelope      Raw decoded operation envelope.
 * @param string      $operation_id  Requested UUID operation id.
 * @param string|null $expected_kind Optional expected kind ('api_key' or 'configuration').
 * @return string|null Validated UUID when envelope matches, or null when invalid/mismatched.
 */
function brandagent_connectors_validate_operation_receipt( $envelope, $operation_id, $expected_kind = null ) {
	if ( ! is_array( $envelope ) || ! isset( $envelope['operationId'] ) ) {
		return null;
	}

	$envelope_operation_id = brandagent_connectors_validate_uuid( $envelope['operationId'] );
	if ( null === $envelope_operation_id || $envelope_operation_id !== $operation_id ) {
		return null;
	}

	if ( null !== $expected_kind ) {
		$kind = isset( $envelope['kind'] ) && is_string( $envelope['kind'] )
			? brandagent_connectors_sanitize_error_code( $envelope['kind'] )
			: null;
		if ( $expected_kind !== $kind ) {
			return null;
		}
	}

	return $envelope_operation_id;
}

/**
 * Determine whether an initial mutation response requires read-only operation status reconciliation.
 *
 * @param array|WP_Error $raw_response  Raw signed API response or error.
 * @param string|null    $operation_id  Expected UUID operation id.
 * @param string|null    $expected_kind Expected receipt kind ('api_key' or 'configuration').
 * @return bool True when operations:status should be queried.
 */
function brandagent_connectors_should_reconcile_operation_status( $raw_response, $operation_id = null, $expected_kind = null ) {
	if ( is_wp_error( $raw_response ) ) {
		$code = $raw_response->get_error_code();
		if ( in_array( $code, array( 'connector_transport_failed', 'invalid_connector_response' ), true ) ) {
			return true;
		}
		$data   = $raw_response->get_error_data();
		$status = ( is_array( $data ) && isset( $data['status'] ) ) ? (int) $data['status'] : 0;
		return 408 === $status || $status >= 500;
	}

	if ( ! is_array( $raw_response ) ) {
		return true;
	}

	$status  = isset( $raw_response['status'] ) ? (int) $raw_response['status'] : 200;
	$body    = isset( $raw_response['body'] ) && is_array( $raw_response['body'] ) ? $raw_response['body'] : array();
	if ( null !== $operation_id && null === brandagent_connectors_validate_operation_receipt( $body, $operation_id, $expected_kind ) ) {
		return true;
	}
	$outcome = isset( $body['outcome'] ) && is_string( $body['outcome'] ) ? strtolower( $body['outcome'] ) : null;

	return 202 === $status
		|| null === $outcome
		|| in_array( $outcome, array( 'processing', 'unknown', 'awaiting_input' ), true );
}

/**
 * Query read-only exact-operation status for a Housecall Pro connector operation.
 *
 * @param string      $provider_id   Provider id.
 * @param string      $operation_id  Validated UUID operation id.
 * @param string|null $connector_id  Optional raw connector id when already known.
 * @param string|null $expected_kind Optional expected receipt kind ('api_key' or 'configuration').
 * @return array|WP_Error Raw operation envelope or error.
 */
function brandagent_connectors_poll_housecall_pro_operation_status( $provider_id, $operation_id, $connector_id = null, $expected_kind = null ) {
	if ( empty( $connector_id ) || ! is_string( $connector_id ) ) {
		$status = brandagent_connectors_get_raw_status();
		if ( is_wp_error( $status ) ) {
			return new WP_Error(
				'operation_outcome_unknown',
				'Housecall Pro operation status could not be confirmed.',
				array(
					'status'      => 502,
					'operationId' => $operation_id,
				)
			);
		}

		$connector = brandagent_connectors_find_provider_item( $status['connectors'], $provider_id );
		if ( empty( $connector['connectorId'] ) || ! is_string( $connector['connectorId'] ) ) {
			return new WP_Error(
				'operation_outcome_unknown',
				'Housecall Pro operation status could not be confirmed.',
				array(
					'status'      => 502,
					'operationId' => $operation_id,
				)
			);
		}
		$connector_id = $connector['connectorId'];
	}

	$last_envelope = null;
	$last_error    = null;
	for ( $attempt = 0; $attempt < BRANDAGENT_CONNECTOR_MAXIMUM_OPERATION_POLL_ATTEMPTS; $attempt++ ) {
		$raw_response = brandagent_connectors_signed_api_request_raw(
			'POST',
			BRANDAGENT_CONNECTORS_PATH . '/' . rawurlencode( $connector_id ) . '/operations:status',
			array( 'operationId' => $operation_id )
		);
		if ( is_wp_error( $raw_response ) ) {
			$data                  = $raw_response->get_error_data();
			$data                  = is_array( $data ) ? $data : array();
			$data['operationId']   = $operation_id;
			$http_code             = isset( $data['status'] ) ? (int) $data['status'] : 0;
			$normalized_poll_error = new WP_Error(
				'operation_outcome_unknown',
				'Housecall Pro operation status could not be confirmed.',
				array_merge(
					$data,
					array(
						'status'      => ( $http_code >= 400 && $http_code < 600 ) ? $http_code : 502,
						'operationId' => $operation_id,
					)
				)
			);
			$last_error = $normalized_poll_error;
			if ( $http_code >= 400 && $http_code < 500 && 408 !== $http_code ) {
				return $normalized_poll_error;
			}
			continue;
		}

		$envelope = $raw_response['body'];

		// Ensure we only accept the exact-operation envelope (and expected kind) to avoid stale/mismatched receipts.
		$envelope_operation_id = ( is_array( $envelope ) && isset( $envelope['operationId'] ) )
			? brandagent_connectors_validate_uuid( $envelope['operationId'] )
			: null;

		if ( null === $envelope_operation_id ) {
			$last_error = new WP_Error(
				'invalid_connector_response',
				'AdsAgentServer returned an invalid connector response.',
				array(
					'status'      => 502,
					'operationId' => $operation_id,
				)
			);
			continue;
		}

		if ( null === brandagent_connectors_validate_operation_receipt( $envelope, $operation_id, $expected_kind ) ) {
			$last_error = new WP_Error(
				'operation_outcome_unknown',
				'Housecall Pro operation status could not be confirmed.',
				array(
					'status'      => 502,
					'operationId' => $operation_id,
				)
			);
			continue;
		}

		$last_envelope = $envelope;
		$outcome       = isset( $envelope['outcome'] ) && is_string( $envelope['outcome'] )
			? strtolower( $envelope['outcome'] )
			: null;
		if (
			202 !== (int) $raw_response['status']
			&& null !== $outcome
			&& ! in_array( $outcome, array( 'processing', 'unknown', 'awaiting_input' ), true )
		) {
			return $envelope;
		}
	}

	if ( is_array( $last_envelope ) ) {
		return $last_envelope;
	}

	return null !== $last_error
		? $last_error
		: new WP_Error(
			'operation_outcome_unknown',
			'Housecall Pro operation status could not be confirmed.',
			array(
				'status'      => 502,
				'operationId' => $operation_id,
			)
		);
}

/**
 * Execute read-only operation_status for the browser bridge.
 *
 * @param string $provider_id  Provider id.
 * @param string $operation_id Validated UUID operation id.
 * @return array|WP_Error Sanitized operation status payload.
 */
function brandagent_connectors_get_housecall_pro_operation_status( $provider_id, $operation_id ) {
	$status = brandagent_connectors_get_raw_status();
	if ( is_wp_error( $status ) ) {
		return $status;
	}

	$hcp_provider = brandagent_connectors_find_provider_item( $status['providers'], $provider_id );
	$connector    = brandagent_connectors_find_provider_item( $status['connectors'], $provider_id );
	if ( empty( $connector['connectorId'] ) || ! is_string( $connector['connectorId'] ) ) {
		return new WP_Error(
			'connector_not_found',
			'No connector exists for the requested provider.',
			array( 'status' => 404 )
		);
	}

	$provider_protocol  = is_array( $hcp_provider ) && isset( $hcp_provider['managementProtocolVersion'] )
		? $hcp_provider['managementProtocolVersion']
		: null;
	$connector_protocol = isset( $connector['managementProtocolVersion'] )
		? $connector['managementProtocolVersion']
		: null;
	if (
		BRANDAGENT_CONNECTOR_HCP_MANAGEMENT_PROTOCOL_VERSION !== $provider_protocol
		&& BRANDAGENT_CONNECTOR_HCP_MANAGEMENT_PROTOCOL_VERSION !== $connector_protocol
	) {
		$disabled_code = brandagent_connectors_resolve_hcp_disabled_code(
			$connector,
			$hcp_provider,
			array( 'submit_api_key', 'apply_configuration', 'reauthorize', 'connect' ),
			'hcp_protocol_required'
		);
		return new WP_Error(
			$disabled_code,
			'Housecall Pro requires the v1 connector management protocol.',
			array(
				'status'    => 409,
				'connector' => $connector,
			)
		);
	}

	$raw_response = brandagent_connectors_signed_api_request_raw(
		'POST',
		BRANDAGENT_CONNECTORS_PATH . '/' . rawurlencode( $connector['connectorId'] ) . '/operations:status',
		array( 'operationId' => $operation_id )
	);
	if ( is_wp_error( $raw_response ) ) {
		return $raw_response;
	}

	$envelope = $raw_response['body'];
	$envelope_operation_id = ( is_array( $envelope ) && isset( $envelope['operationId'] ) )
		? brandagent_connectors_validate_uuid( $envelope['operationId'] )
		: null;
	if ( null === $envelope_operation_id ) {
		return new WP_Error(
			'invalid_connector_response',
			'AdsAgentServer returned an invalid connector response.',
			array(
				'status'      => 502,
				'operationId' => $operation_id,
				'connector'   => $connector,
			)
		);
	}
	if ( $envelope_operation_id !== $operation_id ) {
		return new WP_Error(
			'operation_outcome_unknown',
			'Housecall Pro operation status could not be confirmed.',
			array(
				'status'      => 502,
				'operationId' => $operation_id,
				'connector'   => $connector,
			)
		);
	}

	$projected_operation = brandagent_connectors_project_operation_envelope_for_ui( $envelope );
	$raw_connector       = ( isset( $envelope['connector'] ) && is_array( $envelope['connector'] ) )
		? $envelope['connector']
		: $connector;
	$projected_connector = brandagent_connectors_project_connector_for_ui( $raw_connector );

	$result = $projected_operation;
	$result['operation'] = $projected_operation;
	$result['connector'] = $projected_connector;
	if ( isset( $projected_connector['services'] ) ) {
		$result['services'] = $projected_connector['services'];
	}

	return $result;
}

/**
 * Provision an API key via the state-bound v1 protocol and optionally apply service configuration.
 *
 * @param string     $provider_id   API-key provider id.
 * @param string     $api_key       Validated API key.
 * @param array|null $configuration Optional validated service configuration.
 * @param array      $options       Optional protocol arguments (replacePendingAuthorization, expectedAuthorizationVersion, operationId, authorizationState).
 * @return array|WP_Error Sanitized connection result.
 */
function brandagent_connectors_connect_api_key_provider(
	$provider_id,
	$api_key,
	$configuration = null,
	$options = array()
) {
	$options                        = is_array( $options ) ? $options : array();
	$replace_pending_authorization  = ! empty( $options['replacePendingAuthorization'] );
	$expected_authorization_version = isset( $options['expectedAuthorizationVersion'] )
		? $options['expectedAuthorizationVersion']
		: null;
	$operation_id                   = isset( $options['operationId'] ) ? $options['operationId'] : null;
	$authorization_state            = isset( $options['authorizationState'] ) ? $options['authorizationState'] : null;
	$connector_id                   = null;
	$existing_connector             = null;
	$hcp_provider                   = null;

	$status = brandagent_connectors_get_raw_status();
	if ( is_wp_error( $status ) ) {
		return $status;
	}

	$hcp_provider       = brandagent_connectors_find_provider_item( $status['providers'], $provider_id );
	$existing_connector = brandagent_connectors_find_provider_item( $status['connectors'], $provider_id );
	$provider_protocol  = is_array( $hcp_provider ) && isset( $hcp_provider['managementProtocolVersion'] )
		? $hcp_provider['managementProtocolVersion']
		: null;
	$connector_protocol = is_array( $existing_connector ) && isset( $existing_connector['managementProtocolVersion'] )
		? $existing_connector['managementProtocolVersion']
		: null;

	if (
		BRANDAGENT_CONNECTOR_HCP_MANAGEMENT_PROTOCOL_VERSION !== $provider_protocol
		&& BRANDAGENT_CONNECTOR_HCP_MANAGEMENT_PROTOCOL_VERSION !== $connector_protocol
	) {
		$disabled_code = brandagent_connectors_resolve_hcp_disabled_code(
			$existing_connector,
			$hcp_provider,
			array( 'submit_api_key', 'reauthorize', 'connect' ),
			'hcp_protocol_required'
		);
		$error_data = array( 'status' => 409 );
		if ( is_array( $existing_connector ) ) {
			$error_data['connector'] = $existing_connector;
		}
		return new WP_Error(
			$disabled_code,
			'Housecall Pro requires the v1 connector management protocol.',
			$error_data
		);
	}

	$has_existing_record = is_array( $existing_connector ) && ! empty( $existing_connector['connectorId'] );
	$auth_status         = $has_existing_record && isset( $existing_connector['authorizationStatus'] )
		? strtolower( (string) $existing_connector['authorizationStatus'] )
		: '';
	$pending_op_id       = $has_existing_record
		? brandagent_connectors_extract_pending_operation_id( $existing_connector )
		: null;

	if ( null !== $operation_id && null !== $authorization_state ) {
		if ( ! $has_existing_record ) {
			return new WP_Error(
				'connector_not_found',
				'No connector exists for the requested provider.',
				array( 'status' => 404 )
			);
		}

		$can_submit_existing = isset( $existing_connector['canSubmitApiKey'] )
			&& true === $existing_connector['canSubmitApiKey'];
		if (
			BRANDAGENT_CONNECTOR_HCP_MANAGEMENT_PROTOCOL_VERSION !== $connector_protocol
			|| ! $can_submit_existing
		) {
			$disabled_code = brandagent_connectors_resolve_hcp_disabled_code(
				$existing_connector,
				$hcp_provider,
				array( 'submit_api_key', 'reauthorize', 'connect' ),
				'hcp_protocol_required'
			);
			return new WP_Error(
				$disabled_code,
				'Housecall Pro API-key submission is not enabled for this authorization attempt.',
				array(
					'status'    => 409,
					'connector' => $existing_connector,
				)
			);
		}

		if ( null === $pending_op_id || $pending_op_id !== $operation_id ) {
			return new WP_Error(
				null !== $pending_op_id ? 'authorization_superseded' : 'state_invalid',
				null !== $pending_op_id
					? 'A newer Housecall Pro authorization attempt is pending. Review the updated connector status before retrying.'
					: 'The Housecall Pro authorization attempt is not active. Start a new authorization attempt.',
				array(
					'status'      => 409,
					'operationId' => $operation_id,
					'connector'   => $existing_connector,
				)
			);
		}

		$connector_id          = $existing_connector['connectorId'];
		$authorization_version = isset( $existing_connector['authorizationVersion'] )
			? brandagent_connectors_parse_authorization_version( $existing_connector['authorizationVersion'] )
			: null;
		if ( null === $authorization_version ) {
			return new WP_Error(
				'invalid_connector_response',
				'AdsAgentServer did not return a valid connector authorization attempt.',
				array( 'status' => 502 )
			);
		}
	} else {
		$is_disconnected     = 'disconnected' === $auth_status && null === $pending_op_id;
		$can_reauthorize     = $has_existing_record
			&& isset( $existing_connector['canReauthorize'] )
			&& is_bool( $existing_connector['canReauthorize'] )
			? $existing_connector['canReauthorize']
			: ( $has_existing_record && ! $is_disconnected );
		$can_connect         = is_array( $hcp_provider )
			&& isset( $hcp_provider['canConnect'] )
			&& is_bool( $hcp_provider['canConnect'] )
			? $hcp_provider['canConnect']
			: ( BRANDAGENT_CONNECTOR_HCP_MANAGEMENT_PROTOCOL_VERSION === $provider_protocol );

		$use_reauthorize = $has_existing_record && ( ! $is_disconnected || $can_reauthorize );

		if ( $use_reauthorize ) {
			if (
				BRANDAGENT_CONNECTOR_HCP_MANAGEMENT_PROTOCOL_VERSION !== $connector_protocol
				|| ! $can_reauthorize
			) {
				$disabled_code = brandagent_connectors_resolve_hcp_disabled_code(
					$existing_connector,
					$hcp_provider,
					array( 'reauthorize', 'submit_api_key', 'connect' ),
					'hcp_protocol_required'
				);
				return new WP_Error(
					$disabled_code,
					'Housecall Pro reauthorization is currently disabled.',
					array(
						'status'    => 409,
						'connector' => $existing_connector,
					)
				);
			}

			$has_pending_attempt = null !== $pending_op_id
				|| in_array( $auth_status, array( 'authorizing', 'authorization_expired', 'pending' ), true );

			if ( $has_pending_attempt && ! $replace_pending_authorization ) {
				return new WP_Error(
					'replace_pending_authorization_required',
					'A Housecall Pro authorization attempt is already pending. Confirm replacement with the observed authorization version.',
					array(
						'status'    => 409,
						'connector' => $existing_connector,
					)
				);
			}

			if ( $replace_pending_authorization ) {
				if ( null === $expected_authorization_version ) {
					return new WP_Error(
						'expected_authorization_version_required',
						'A positive expected authorization version is required to replace pending authorization.',
						array(
							'status'    => 400,
							'connector' => $existing_connector,
						)
					);
				}
				$current_auth_version = isset( $existing_connector['authorizationVersion'] )
					? brandagent_connectors_parse_authorization_version( $existing_connector['authorizationVersion'] )
					: null;
				if ( null !== $current_auth_version && $expected_authorization_version !== $current_auth_version ) {
					return new WP_Error(
						'authorization_version_mismatch',
						'The connector authorization changed. Refresh the connector status before trying again.',
						array(
							'status'    => 409,
							'connector' => $existing_connector,
						)
					);
				}
				$reauth_body = array(
					'replacePendingAuthorization'  => true,
					'expectedAuthorizationVersion' => $expected_authorization_version,
				);
			} else {
				$reauth_body = (object) array();
			}

			$authorization = brandagent_connectors_api_request(
				'POST',
				'/' . rawurlencode( $existing_connector['connectorId'] ) . ':reauthorize',
				$reauth_body
			);
		} else {
			if ( $replace_pending_authorization || null !== $expected_authorization_version ) {
				$error_data = array( 'status' => 409 );
				if ( is_array( $existing_connector ) ) {
					$error_data['connector'] = $existing_connector;
				}
				return new WP_Error(
					'authorization_version_mismatch',
					'No pending Housecall Pro authorization exists to replace.',
					$error_data
				);
			}

			if ( ! $can_connect ) {
				$disabled_code = brandagent_connectors_resolve_hcp_disabled_code(
					$existing_connector,
					$hcp_provider,
					array( 'connect', 'submit_api_key', 'reauthorize' ),
					'hcp_protocol_required'
				);
				$error_data = array( 'status' => 409 );
				if ( is_array( $existing_connector ) ) {
					$error_data['connector'] = $existing_connector;
				}
				return new WP_Error(
					$disabled_code,
					'Housecall Pro connection is currently disabled.',
					$error_data
				);
			}

			$authorization = brandagent_connectors_api_request(
				'POST',
				'',
				array( 'providerId' => $provider_id )
			);
		}

		if ( is_wp_error( $authorization ) ) {
			return $authorization;
		}

		$authorization_connector = ( is_array( $authorization ) && isset( $authorization['connector'] ) && is_array( $authorization['connector'] ) )
			? $authorization['connector']
			: array();
		$raw_state = is_array( $authorization ) && isset( $authorization['authorizationState'] )
			? $authorization['authorizationState']
			: ( is_array( $authorization ) && isset( $authorization['state'] ) ? $authorization['state'] : null );
		$authorization_state = brandagent_connectors_validate_authorization_state( $raw_state );
		if ( null === $authorization_state ) {
			return new WP_Error(
				'authorization_state_missing',
				'AdsAgentServer did not return a valid authorization state.',
				array( 'status' => 502 )
			);
		}

		$raw_op_id = is_array( $authorization ) && isset( $authorization['operationId'] )
			? $authorization['operationId']
			: brandagent_connectors_extract_pending_operation_id( $authorization_connector );
		$operation_id = brandagent_connectors_validate_uuid( $raw_op_id );
		$authorization_version = isset( $authorization_connector['authorizationVersion'] )
			? brandagent_connectors_parse_authorization_version( $authorization_connector['authorizationVersion'] )
			: null;
		if (
			null === $operation_id
			|| empty( $authorization_connector['connectorId'] )
			|| ! is_string( $authorization_connector['connectorId'] )
			|| null === $authorization_version
		) {
			return new WP_Error(
				'invalid_connector_response',
				'AdsAgentServer did not return a valid connector authorization attempt.',
				array( 'status' => 502 )
			);
		}

		$connector_id       = $authorization_connector['connectorId'];
		$existing_connector = $authorization_connector;

		$auth_connector_protocol = isset( $authorization_connector['managementProtocolVersion'] )
			? $authorization_connector['managementProtocolVersion']
			: null;
		$can_submit_api_key = isset( $authorization_connector['canSubmitApiKey'] )
			&& true === $authorization_connector['canSubmitApiKey'];
		if (
			BRANDAGENT_CONNECTOR_HCP_MANAGEMENT_PROTOCOL_VERSION !== $auth_connector_protocol
			|| ! $can_submit_api_key
		) {
			$disabled_code = brandagent_connectors_resolve_hcp_disabled_code(
				$authorization_connector,
				$hcp_provider,
				array( 'submit_api_key', 'reauthorize', 'connect' ),
				'hcp_protocol_required'
			);
			return new WP_Error(
				$disabled_code,
				'Housecall Pro API-key submission is not enabled for this authorization attempt.',
				array(
					'status'    => 409,
					'connector' => $authorization_connector,
				)
			);
		}
	}

	$submit_payload = array(
		'operationId'        => $operation_id,
		'authorizationState' => $authorization_state,
		'apiKey'             => $api_key,
	);
	$api_key             = null;
	$authorization_state = null;

	$raw_submit = brandagent_connectors_signed_api_request_raw(
		'POST',
		BRANDAGENT_HOUSECALL_PRO_SUBMIT_API_KEY_PATH,
		$submit_payload
	);
	unset( $submit_payload['apiKey'], $submit_payload['authorizationState'] );

	if ( brandagent_connectors_should_reconcile_operation_status( $raw_submit, $operation_id, 'api_key' ) ) {
		$envelope = brandagent_connectors_poll_housecall_pro_operation_status(
			$provider_id,
			$operation_id,
			$connector_id,
			'api_key'
		);
	} elseif ( is_wp_error( $raw_submit ) ) {
		return brandagent_connectors_normalize_api_key_submit_error( $raw_submit, $existing_connector, $operation_id );
	} else {
		$envelope = $raw_submit['body'];
	}

	if ( is_wp_error( $envelope ) ) {
		return brandagent_connectors_normalize_api_key_submit_error( $envelope, $existing_connector, $operation_id );
	}

	$outcome        = isset( $envelope['outcome'] ) && is_string( $envelope['outcome'] )
		? strtolower( $envelope['outcome'] )
		: null;
	$auth_completed = isset( $envelope['authorizationCompleted'] ) && true === $envelope['authorizationCompleted'];
	$raw_connector  = ( isset( $envelope['connector'] ) && is_array( $envelope['connector'] ) )
		? $envelope['connector']
		: $existing_connector;

	if (
		'succeeded' !== $outcome
		|| ! $auth_completed
		|| ! brandagent_connectors_is_authorized( $raw_connector )
	) {
		$error_code = isset( $envelope['errorCode'] )
			? brandagent_connectors_sanitize_error_code( $envelope['errorCode'] )
			: null;
		if ( null === $error_code ) {
			if ( 'superseded' === $outcome ) {
				$error_code = 'authorization_superseded';
			} elseif ( in_array( $outcome, array( 'processing', 'unknown', 'awaiting_input' ), true ) ) {
				$error_code = 'operation_outcome_unknown';
			} elseif ( is_array( $raw_connector ) && isset( $raw_connector['failureCode'] ) ) {
				$error_code = brandagent_connectors_sanitize_error_code( $raw_connector['failureCode'] );
			}
		}
		if ( null === $error_code ) {
			$error_code = 'api_key_submission_failed';
		}

		$http_status = in_array( $error_code, array( 'invalid_api_key', 'read_only_api_key' ), true )
			? 422
			: ( 'operation_outcome_unknown' === $error_code ? 502 : 409 );
		$message = 'invalid_api_key' === $error_code
			? 'Housecall Pro rejected this API key. Double-check it and try again.'
			: (
				'read_only_api_key' === $error_code
					? 'This Housecall Pro API key does not have write access.'
					: 'Housecall Pro authorization did not complete. Check the API key and try again.'
			);

		$error_data = array(
			'status'                 => $http_status,
			'operationId'            => $operation_id,
			'operation'              => brandagent_connectors_project_operation_envelope_for_ui( $envelope ),
			'authorizationCompleted' => false,
			'configurationApplied'   => false,
		);
		if ( is_array( $raw_connector ) ) {
			$error_data['connector'] = $raw_connector;
			$services                = brandagent_connectors_project_housecall_pro_services_for_ui( $raw_connector );
			if ( ! is_wp_error( $services ) ) {
				$error_data['services'] = $services;
			}
		}

		return new WP_Error( $error_code, $message, $error_data );
	}

	$returned_connector_id = is_array( $raw_connector ) && isset( $raw_connector['connectorId'] ) && is_string( $raw_connector['connectorId'] )
		? $raw_connector['connectorId']
		: null;
	$returned_auth_version = is_array( $raw_connector ) && isset( $raw_connector['authorizationVersion'] )
		? brandagent_connectors_parse_authorization_version( $raw_connector['authorizationVersion'] )
		: null;
	$receipt_auth_version  = isset( $envelope['resultingAuthorizationVersion'] )
		? brandagent_connectors_parse_authorization_version( $envelope['resultingAuthorizationVersion'] )
		: null;

	if (
		$returned_connector_id !== $connector_id
		|| null === $returned_auth_version
		|| ( null !== $receipt_auth_version && $receipt_auth_version !== $authorization_version )
		|| ( null === $receipt_auth_version && $returned_auth_version !== $authorization_version )
	) {
		$error_data = array(
			'status'                 => 409,
			'operationId'            => $operation_id,
			'operation'              => brandagent_connectors_project_operation_envelope_for_ui( $envelope ),
			'authorizationCompleted' => false,
			'configurationApplied'   => false,
		);
		if ( is_array( $raw_connector ) ) {
			$error_data['connector'] = $raw_connector;
			$services                = brandagent_connectors_project_housecall_pro_services_for_ui( $raw_connector );
			if ( ! is_wp_error( $services ) ) {
				$error_data['services'] = $services;
			}
		}
		return new WP_Error(
			'authorization_version_mismatch',
			'The connector authorization changed before configuration could be applied. Refresh the connector status before trying again.',
			$error_data
		);
	}

	$projected_connector = brandagent_connectors_project_connector_for_ui( $raw_connector );
	$projected_operation = brandagent_connectors_project_operation_envelope_for_ui( $envelope );
	$projected_services  = isset( $projected_connector['services'] ) ? $projected_connector['services'] : array();

	if ( null === $configuration ) {
		return array(
			'authorizationCompleted' => true,
			'configurationApplied'   => false,
			'connector'              => $projected_connector,
			'services'               => $projected_services,
			'operation'              => $projected_operation,
		);
	}

	if ( $returned_auth_version !== $authorization_version ) {
		$result = array(
			'authorizationCompleted' => true,
			'configurationApplied'   => false,
			'configurationErrorCode' => 'authorization_version_mismatch',
			'connector'              => $projected_connector,
			'services'               => $projected_services,
			'operation'              => $projected_operation,
		);
		if ( 'default' === $configuration['mode'] && isset( $configuration['durationMinutes'] ) ) {
			$result['durationMinutes'] = $configuration['durationMinutes'];
		}

		return $result;
	}

	$profile_sync_status = isset( $envelope['profileSynchronizationStatus'] ) && is_string( $envelope['profileSynchronizationStatus'] )
		? strtolower( $envelope['profileSynchronizationStatus'] )
		: 'succeeded';
	$can_apply_config    = isset( $raw_connector['canApplyConfiguration'] ) && true === $raw_connector['canApplyConfiguration'];
	$config_revision     = brandagent_connectors_extract_configuration_revision( $raw_connector );
	$catalog_version     = brandagent_connectors_extract_service_catalog_version( $raw_connector );
	$readiness_status    = isset( $raw_connector['readinessStatus'] ) && is_string( $raw_connector['readinessStatus'] )
		? strtolower( $raw_connector['readinessStatus'] )
		: '';

	if (
		'succeeded' !== $profile_sync_status
		|| 'profile_sync_failed' === $readiness_status
		|| ! $can_apply_config
		|| null === $config_revision
		|| null === $catalog_version
	) {
		$config_error_code = isset( $envelope['errorCode'] )
			? brandagent_connectors_sanitize_error_code( $envelope['errorCode'] )
			: null;
		if ( null === $config_error_code ) {
			$disabled_codes = brandagent_connectors_project_action_disabled_codes( $raw_connector );
			if ( isset( $disabled_codes['apply_configuration'] ) && null !== $disabled_codes['apply_configuration'] ) {
				$config_error_code = $disabled_codes['apply_configuration'];
			} elseif ( isset( $raw_connector['failureCode'] ) ) {
				$config_error_code = brandagent_connectors_sanitize_error_code( $raw_connector['failureCode'] );
			}
		}
		if ( null === $config_error_code ) {
			$config_error_code = 'profile_sync_failed';
		}

		$result = array(
			'authorizationCompleted' => true,
			'configurationApplied'   => false,
			'configurationErrorCode' => $config_error_code,
			'connector'              => $projected_connector,
			'services'               => $projected_services,
			'operation'              => $projected_operation,
		);
		if ( 'default' === $configuration['mode'] && isset( $configuration['durationMinutes'] ) ) {
			$result['durationMinutes'] = $configuration['durationMinutes'];
		}

		return $result;
	}

	$configured = brandagent_connectors_apply_housecall_pro_configuration(
		$provider_id,
		$configuration,
		$raw_connector,
		array(
			'provider'                     => $hcp_provider,
			'expectedAuthorizationVersion' => $authorization_version,
		)
	);

	$result = array(
		'authorizationCompleted' => true,
		'connector'              => $projected_connector,
		'services'               => $projected_services,
		'configurationApplied'   => ! is_wp_error( $configured ),
		'operation'              => $projected_operation,
	);
	if ( 'default' === $configuration['mode'] && isset( $configuration['durationMinutes'] ) ) {
		$result['durationMinutes'] = $configuration['durationMinutes'];
	}

	if ( is_wp_error( $configured ) ) {
		$result['configurationErrorCode'] = $configured->get_error_code();
		$error_data                       = $configured->get_error_data();
		if ( is_array( $error_data ) && isset( $error_data['connector'] ) && is_array( $error_data['connector'] ) ) {
			$result['connector']              = brandagent_connectors_project_connector_for_ui( $error_data['connector'] );
			$result['authorizationCompleted'] = brandagent_connectors_is_authorized( $error_data['connector'] );
		}
		if ( is_array( $error_data ) && isset( $error_data['services'] ) && is_array( $error_data['services'] ) ) {
			$result['services'] = $error_data['services'];
		} elseif ( isset( $result['connector']['services'] ) ) {
			$result['services'] = $result['connector']['services'];
		}
		if ( is_array( $error_data ) && isset( $error_data['operation'] ) && is_array( $error_data['operation'] ) ) {
			$result['operation'] = $error_data['operation'];
		}
		if ( is_array( $error_data ) && isset( $error_data['operationId'] ) && is_string( $error_data['operationId'] ) ) {
			$result['operationId'] = $error_data['operationId'];
		}
		return $result;
	}

	$result['connector']              = $configured['connector'];
	$result['services']               = isset( $configured['connector']['services'] ) ? $configured['connector']['services'] : array();
	$result['operation']              = $configured['operation'];
	$result['configuration']          = $configured['configuration'];
	$result['authorizationCompleted'] = brandagent_connectors_is_authorized( $configured['connector'] );
	return $result;
}

/**
 * Normalize a direct WP_Error from POST /housecallpro/api-key or operations:status.
 *
 * @param WP_Error   $error              Raw WP_Error.
 * @param array|null $fallback_connector Optional connector state from the attempt.
 * @param string     $operation_id       Operation UUID.
 * @return WP_Error Safe error with projected connector metadata.
 */
function brandagent_connectors_normalize_api_key_submit_error( $error, $fallback_connector, $operation_id ) {
	$error_code = brandagent_connectors_sanitize_error_code( $error->get_error_code(), 'api_key_submission_failed' );
	$error_data = $error->get_error_data();
	$error_data = is_array( $error_data ) ? $error_data : array();

	if ( ! isset( $error_data['connector'] ) && is_array( $fallback_connector ) ) {
		$error_data['connector'] = $fallback_connector;
	}
	if ( isset( $error_data['connector'] ) && is_array( $error_data['connector'] ) && ! isset( $error_data['services'] ) ) {
		$services = brandagent_connectors_project_housecall_pro_services_for_ui( $error_data['connector'] );
		if ( ! is_wp_error( $services ) ) {
			$error_data['services'] = $services;
		}
	}
	$error_data['operationId']            = $operation_id;
	$error_data['authorizationCompleted'] = false;
	$error_data['configurationApplied']   = false;

	if ( in_array( $error_code, array( 'invalid_api_key', 'read_only_api_key' ), true ) ) {
		$error_data['status'] = 422;
		$message = 'invalid_api_key' === $error_code
			? 'Housecall Pro rejected this API key. Double-check it and try again.'
			: 'This Housecall Pro API key does not have write access.';
		return new WP_Error( $error_code, $message, $error_data );
	}

	return new WP_Error( $error_code, $error->get_error_message(), $error_data );
}

/**
 * Apply a keyless Housecall Pro configuration to the existing authorized connector.
 *
 * @param string $provider_id   Provider id.
 * @param array  $configuration Validated configuration.
 * @param array  $options       Optional v1 preconditions (operationId, expectedAuthorizationVersion, expectedConfigurationRevision, serviceCatalogVersion).
 * @return array|WP_Error Safe result.
 */
function brandagent_connectors_apply_configuration_operation( $provider_id, $configuration, $options = array() ) {
	$status = brandagent_connectors_get_raw_status();
	if ( is_wp_error( $status ) ) {
		return $status;
	}

	$hcp_provider = brandagent_connectors_find_provider_item( $status['providers'], $provider_id );
	$connector    = brandagent_connectors_find_provider_item( $status['connectors'], $provider_id );
	if ( empty( $connector['connectorId'] ) ) {
		return new WP_Error(
			'connector_not_found',
			'No connector exists for the requested provider.',
			array( 'status' => 404 )
		);
	}

	$options            = is_array( $options ) ? $options : array();
	$options['provider'] = $hcp_provider;

	$configured = brandagent_connectors_apply_housecall_pro_configuration(
		$provider_id,
		$configuration,
		$connector,
		$options
	);
	$result = array(
		'authorizationCompleted' => brandagent_connectors_is_authorized( $connector ),
		'connector'              => brandagent_connectors_project_connector_for_ui( $connector ),
		'configurationApplied'   => ! is_wp_error( $configured ),
	);
	if ( isset( $result['connector']['services'] ) ) {
		$result['services'] = $result['connector']['services'];
	}
	if ( 'default' === $configuration['mode'] ) {
		$result['durationMinutes'] = $configuration['durationMinutes'];
	}
	if ( is_wp_error( $configured ) ) {
		$error_data = $configured->get_error_data();
		if ( is_array( $error_data ) && ! empty( $error_data['failClosed'] ) ) {
			return $configured;
		}
		$result['configurationErrorCode'] = $configured->get_error_code();
		if ( is_array( $error_data ) && isset( $error_data['services'] ) ) {
			$result['services'] = $error_data['services'];
		}
		if ( is_array( $error_data ) && isset( $error_data['connector'] ) ) {
			$result['connector'] = brandagent_connectors_project_connector_for_ui( $error_data['connector'] );
			if ( ! isset( $result['services'] ) && isset( $result['connector']['services'] ) ) {
				$result['services'] = $result['connector']['services'];
			}
		}
		if ( is_array( $error_data ) && isset( $error_data['operation'] ) ) {
			$result['operation'] = $error_data['operation'];
		}
		if ( is_array( $error_data ) && isset( $error_data['operationId'] ) ) {
			$result['operationId'] = $error_data['operationId'];
		}
		$result['authorizationCompleted'] = brandagent_connectors_is_authorized( $result['connector'] );
		return $result;
	}

	$result['connector']              = $configured['connector'];
	$result['services']               = isset( $configured['connector']['services'] ) ? $configured['connector']['services'] : array();
	$result['operation']              = $configured['operation'];
	$result['configuration']          = $configured['configuration'];
	$result['authorizationCompleted'] = brandagent_connectors_is_authorized( $result['connector'] );
	return $result;
}

/**
 * Apply revision-safe Housecall Pro service configuration via the v1 protocol.
 *
 * @param string $provider_id   Provider id.
 * @param array  $configuration Validated configuration.
 * @param array  $connector     Raw canonical connector.
 * @param array  $options       Optional v1 preconditions and provider metadata.
 * @return array|WP_Error Sanitized connector result.
 */
function brandagent_connectors_apply_housecall_pro_configuration(
	$provider_id,
	$configuration,
	$connector,
	$options = array()
) {
	$options      = is_array( $options ) ? $options : array();
	$hcp_provider = isset( $options['provider'] ) && is_array( $options['provider'] ) ? $options['provider'] : null;

	$connector_protocol = is_array( $connector ) && isset( $connector['managementProtocolVersion'] )
		? $connector['managementProtocolVersion']
		: null;
	if ( BRANDAGENT_CONNECTOR_HCP_MANAGEMENT_PROTOCOL_VERSION !== $connector_protocol ) {
		$disabled_code = brandagent_connectors_resolve_hcp_disabled_code(
			$connector,
			$hcp_provider,
			array( 'apply_configuration', 'submit_api_key', 'reauthorize', 'connect' ),
			'hcp_protocol_required'
		);
		return new WP_Error(
			$disabled_code,
			'Housecall Pro requires the v1 connector management protocol.',
			array(
				'status'                 => 409,
				'failClosed'             => true,
				'connector'              => $connector,
				'authorizationCompleted' => brandagent_connectors_is_authorized( $connector ),
				'configurationApplied'   => false,
				'configurationErrorCode' => $disabled_code,
			)
		);
	}

	if ( ! brandagent_connectors_is_authorized( $connector ) ) {
		return new WP_Error(
			'connection_not_connected',
			'Authorize Housecall Pro before applying configuration.',
			array(
				'status'    => 409,
				'connector' => $connector,
			)
		);
	}

	if ( ! isset( $connector['canApplyConfiguration'] ) || true !== $connector['canApplyConfiguration'] ) {
		$disabled_code = brandagent_connectors_resolve_hcp_disabled_code(
			$connector,
			$hcp_provider,
			array( 'apply_configuration' ),
			'configuration_not_supported'
		);
		return new WP_Error(
			$disabled_code,
			'Housecall Pro configuration is not currently available.',
			array(
				'status'                 => 409,
				'failClosed'             => true,
				'connector'              => $connector,
				'authorizationCompleted' => true,
				'configurationApplied'   => false,
				'configurationErrorCode' => $disabled_code,
			)
		);
	}

	$current_auth_version    = isset( $connector['authorizationVersion'] )
		? brandagent_connectors_parse_authorization_version( $connector['authorizationVersion'] )
		: null;
	$current_config_revision = brandagent_connectors_extract_configuration_revision( $connector );

	$catalog = brandagent_connectors_get_canonical_housecall_pro_catalog( $connector );
	if ( is_wp_error( $catalog ) ) {
		return $catalog;
	}

	$safe_services = brandagent_connectors_project_housecall_pro_services_for_ui( $connector );
	$safe_services = is_wp_error( $safe_services ) ? array() : $safe_services;

	if ( null === $current_auth_version || null === $current_config_revision ) {
		return new WP_Error(
			'configuration_not_supported',
			'Housecall Pro configuration revision metadata is unavailable.',
			array(
				'status'                 => 409,
				'failClosed'             => true,
				'connector'              => $connector,
				'services'               => $safe_services,
				'authorizationCompleted' => true,
				'configurationApplied'   => false,
				'configurationErrorCode' => 'configuration_not_supported',
			)
		);
	}

	$expected_auth_version    = isset( $options['expectedAuthorizationVersion'] ) ? $options['expectedAuthorizationVersion'] : null;
	$expected_config_revision = isset( $options['expectedConfigurationRevision'] ) ? $options['expectedConfigurationRevision'] : null;
	$expected_catalog_version = isset( $options['serviceCatalogVersion'] ) ? $options['serviceCatalogVersion'] : null;

	if ( null !== $expected_auth_version && $expected_auth_version !== $current_auth_version ) {
		return new WP_Error(
			'authorization_version_mismatch',
			'The connector authorization changed. Refresh the connector status before trying again.',
			array(
				'status'    => 409,
				'connector' => $connector,
				'services'  => $safe_services,
			)
		);
	}

	if ( null !== $expected_config_revision && $expected_config_revision !== $current_config_revision ) {
		return new WP_Error(
			'configuration_revision_mismatch',
			'The connector configuration revision changed. Refresh the connector status before trying again.',
			array(
				'status'    => 409,
				'connector' => $connector,
				'services'  => $safe_services,
			)
		);
	}

	if ( null !== $expected_catalog_version && $expected_catalog_version !== $catalog['serviceCatalogVersion'] ) {
		return new WP_Error(
			'stale_service_catalog',
			'Housecall Pro services changed. Review the refreshed service list and try again.',
			array(
				'status'    => 409,
				'connector' => $connector,
				'services'  => $safe_services,
			)
		);
	}

	$catalog_service_ids = array();
	foreach ( $catalog['services'] as $service ) {
		$catalog_service_ids[ $service['serviceId'] ] = true;
	}

	if ( 'default' === $configuration['mode'] ) {
		$configuration_payload = array(
			'mode'            => 'default',
			'durationMinutes' => $configuration['durationMinutes'],
		);
	} elseif ( 'per_service' === $configuration['mode'] ) {
		if ( count( $configuration['services'] ) !== count( $catalog_service_ids ) ) {
			return new WP_Error(
				'stale_service_catalog',
				'Housecall Pro services changed. Review the refreshed service list and try again.',
				array(
					'status'    => 409,
					'connector' => $connector,
					'services'  => $safe_services,
				)
			);
		}
		foreach ( $configuration['services'] as $submitted_service ) {
			if ( ! isset( $catalog_service_ids[ $submitted_service['serviceId'] ] ) ) {
				return new WP_Error(
					'stale_service_catalog',
					'Housecall Pro services changed. Review the refreshed service list and try again.',
					array(
						'status'    => 409,
						'connector' => $connector,
						'services'  => $safe_services,
					)
				);
			}
		}
		$configuration_payload = array(
			'mode'     => 'per_service',
			'services' => $configuration['services'],
		);
	} elseif ( 'display_names' === $configuration['mode'] ) {
		foreach ( $configuration['services'] as $submitted_service ) {
			if ( ! isset( $catalog_service_ids[ $submitted_service['serviceId'] ] ) ) {
				return new WP_Error(
					'stale_service_catalog',
					'Housecall Pro services changed. Review the refreshed service list and try again.',
					array(
						'status'    => 409,
						'connector' => $connector,
						'services'  => $safe_services,
					)
				);
			}
		}
		$configuration_payload = array(
			'mode'     => 'display_names',
			'services' => $configuration['services'],
		);
	} else {
		return new WP_Error(
			'invalid_configuration',
			'Enter a valid Housecall Pro service configuration.',
			array( 'status' => 400 )
		);
	}

	$operation_id = ( isset( $options['operationId'] ) && null !== $options['operationId'] )
		? $options['operationId']
		: brandagent_connectors_generate_uuid_v4();

	$patch_payload = array(
		'operationId'                   => $operation_id,
		'expectedAuthorizationVersion'  => $current_auth_version,
		'expectedConfigurationRevision' => $current_config_revision,
		'serviceCatalogVersion'         => $catalog['serviceCatalogVersion'],
		'configuration'                 => $configuration_payload,
	);

	$raw_patch = brandagent_connectors_signed_api_request_raw(
		'PATCH',
		BRANDAGENT_CONNECTORS_PATH . '/' . rawurlencode( $connector['connectorId'] ) . '/configuration',
		$patch_payload
	);

	if ( brandagent_connectors_should_reconcile_operation_status( $raw_patch, $operation_id, 'configuration' ) ) {
		$envelope = brandagent_connectors_poll_housecall_pro_operation_status(
			$provider_id,
			$operation_id,
			$connector['connectorId'],
			'configuration'
		);
	} elseif ( is_wp_error( $raw_patch ) ) {
		if ( 'stale_service_catalog' === $raw_patch->get_error_code() ) {
			return brandagent_connectors_refresh_stale_service_catalog( $provider_id );
		}
		return brandagent_connectors_normalize_configuration_patch_error(
			$raw_patch,
			$connector,
			$safe_services,
			$operation_id,
			false
		);
	} else {
		$envelope = $raw_patch['body'];
	}

	if ( is_wp_error( $envelope ) ) {
		if ( 'stale_service_catalog' === $envelope->get_error_code() ) {
			return brandagent_connectors_refresh_stale_service_catalog( $provider_id );
		}
		return brandagent_connectors_normalize_configuration_patch_error(
			$envelope,
			$connector,
			$safe_services,
			$operation_id,
			true
		);
	}

	$outcome               = isset( $envelope['outcome'] ) && is_string( $envelope['outcome'] )
		? strtolower( $envelope['outcome'] )
		: null;
	$configuration_applied = isset( $envelope['configurationApplied'] ) && true === $envelope['configurationApplied'];
	$updated_connector     = ( isset( $envelope['connector'] ) && is_array( $envelope['connector'] ) )
		? $envelope['connector']
		: $connector;

	if ( 'succeeded' !== $outcome || ! $configuration_applied ) {
		$error_code = isset( $envelope['errorCode'] )
			? brandagent_connectors_sanitize_error_code( $envelope['errorCode'] )
			: null;
		if ( null === $error_code ) {
			if ( 'superseded' === $outcome ) {
				$error_code = 'configuration_revision_mismatch';
			} elseif ( in_array( $outcome, array( 'processing', 'unknown', 'awaiting_input' ), true ) ) {
				$error_code = 'operation_outcome_unknown';
			} else {
				$error_code = 'invalid_configuration';
			}
		}

		if ( 'stale_service_catalog' === $error_code && ! isset( $envelope['connector'] ) ) {
			return brandagent_connectors_refresh_stale_service_catalog( $provider_id );
		}

		$updated_services = brandagent_connectors_project_housecall_pro_services_for_ui( $updated_connector );
		$error_data       = array(
			'status'      => 'operation_outcome_unknown' === $error_code ? 502 : 409,
			'operationId' => $operation_id,
			'operation'   => brandagent_connectors_project_operation_envelope_for_ui( $envelope ),
			'connector'   => $updated_connector,
		);
		if ( ! is_wp_error( $updated_services ) ) {
			$error_data['services'] = $updated_services;
		}

		return new WP_Error(
			$error_code,
			'Housecall Pro service configuration could not be applied.',
			$error_data
		);
	}

	return array(
		'connector'     => brandagent_connectors_project_connector_for_ui( $updated_connector ),
		'operation'     => brandagent_connectors_project_operation_envelope_for_ui( $envelope ),
		'configuration' => $configuration_payload,
	);
}

/**
 * Normalize an error from PATCH /configuration or its read-only reconciliation so the PATCH operationId and completed authorization are preserved.
 *
 * @param WP_Error $error              Raw error.
 * @param array    $fallback_connector Authorized connector state before PATCH.
 * @param array    $fallback_services  Safe projected services before PATCH.
 * @param string   $operation_id       PATCH operation UUID.
 * @param bool     $from_reconciliation Whether the error occurred during operations:status reconciliation.
 * @return WP_Error Normalized error with operationId, connector, and services.
 */
function brandagent_connectors_normalize_configuration_patch_error(
	$error,
	$fallback_connector,
	$fallback_services,
	$operation_id,
	$from_reconciliation = false
) {
	$error_code = $from_reconciliation
		? 'operation_outcome_unknown'
		: brandagent_connectors_sanitize_error_code( $error->get_error_code(), 'invalid_configuration' );
	$error_data = $error->get_error_data();
	$error_data = is_array( $error_data ) ? $error_data : array();

	if ( ! isset( $error_data['connector'] ) || ! is_array( $error_data['connector'] ) ) {
		$error_data['connector'] = $fallback_connector;
	}
	if ( ! isset( $error_data['services'] ) || ! is_array( $error_data['services'] ) ) {
		$projected_services = brandagent_connectors_project_housecall_pro_services_for_ui( $error_data['connector'] );
		$error_data['services'] = ! is_wp_error( $projected_services ) ? $projected_services : $fallback_services;
	}

	$error_data['operationId'] = $operation_id;
	if ( ! isset( $error_data['operation'] ) || ! is_array( $error_data['operation'] ) ) {
		$error_data['operation'] = array(
			'operationId' => $operation_id,
			'kind'        => 'configuration',
			'outcome'     => 'operation_outcome_unknown' === $error_code ? 'unknown' : 'failed',
		);
	}
	$error_data['status'] = 'operation_outcome_unknown' === $error_code
		? 502
		: ( isset( $error_data['status'] ) ? (int) $error_data['status'] : 409 );

	$message = 'operation_outcome_unknown' === $error_code
		? 'Housecall Pro configuration status could not be confirmed.'
		: $error->get_error_message();

	return new WP_Error( $error_code, $message, $error_data );
}

/**
 * Refresh safe recovery data after a backend catalog-version conflict.
 *
 * @param string $provider_id Provider id.
 * @return WP_Error Safe stale-catalog error.
 */
function brandagent_connectors_refresh_stale_service_catalog( $provider_id ) {
	$status = brandagent_connectors_get_raw_status();
	$data   = array( 'status' => 409 );
	if ( ! is_wp_error( $status ) ) {
		$connector = brandagent_connectors_find_provider_item( $status['connectors'], $provider_id );
		if ( is_array( $connector ) ) {
			$services = brandagent_connectors_project_housecall_pro_services_for_ui( $connector );
			if ( ! is_wp_error( $services ) ) {
				$data['services'] = $services;
			}
			$data['connector'] = $connector;
		}
	}

	return new WP_Error(
		'stale_service_catalog',
		'Housecall Pro services changed. Review the refreshed service list and try again.',
		$data
	);
}

/**
 * Validate canonical Housecall Pro catalog used to construct the configuration replacement.
 *
 * @param array $connector Raw connector.
 * @return array|WP_Error Canonical catalog.
 */
function brandagent_connectors_get_canonical_housecall_pro_catalog( $connector ) {
	if (
		! isset( $connector['providerDetails'] )
		|| ! is_array( $connector['providerDetails'] )
		|| ! array_key_exists( 'serviceCatalogVersion', $connector['providerDetails'] )
		|| ! array_key_exists( 'services', $connector['providerDetails'] )
		|| ! is_array( $connector['providerDetails']['services'] )
	) {
		return new WP_Error(
			'incomplete_service_catalog',
			'Housecall Pro returned an incomplete service catalog.',
			array( 'status' => 502 )
		);
	}

	$provider_details = $connector['providerDetails'];
	$services         = $provider_details['services'];
	$catalog_version  = brandagent_connectors_validate_service_catalog_version(
		$provider_details['serviceCatalogVersion']
	);
	if (
		null === $catalog_version
		|| empty( $services )
		|| count( $services ) > BRANDAGENT_CONNECTOR_MAXIMUM_SERVICE_COUNT
	) {
		return new WP_Error(
			'invalid_service_catalog',
			'Housecall Pro returned an invalid service catalog.',
			array( 'status' => 502 )
		);
	}

	$canonical   = array();
	$service_ids = array();
	foreach ( $services as $service ) {
		$service_id = is_array( $service ) && isset( $service['serviceId'] )
			? brandagent_connectors_validate_service_id( $service['serviceId'] )
			: null;
		$name       = is_array( $service ) && isset( $service['name'] )
			? brandagent_connectors_validate_service_name( $service['name'] )
			: null;
		$display_name = is_array( $service ) && isset( $service['displayName'] )
			? brandagent_connectors_validate_display_name( $service['displayName'] )
			: ( null !== $name ? brandagent_connectors_default_display_name( $name ) : null );
		if (
			null === $service_id
			|| null === $name
			|| null === $display_name
			|| isset( $service_ids[ $service_id ] )
		) {
			return new WP_Error(
				'invalid_service_catalog',
				'Housecall Pro returned an invalid service catalog.',
				array( 'status' => 502 )
			);
		}

		if (
			! array_key_exists( 'selected', $service )
			|| ! array_key_exists( 'durationMinutes', $service )
		) {
			return new WP_Error(
				'incomplete_service_catalog',
				'Housecall Pro returned an incomplete service catalog.',
				array( 'status' => 502 )
			);
		}

		$has_amount   = array_key_exists( 'amountMinorUnits', $service );
		$has_currency = array_key_exists( 'currency', $service );
		if (
			! is_bool( $service['selected'] )
			|| null === brandagent_connectors_parse_persisted_duration_minutes(
				$service['durationMinutes'],
				$service['selected']
			)
			|| ( $has_amount && ( ! is_int( $service['amountMinorUnits'] ) || $service['amountMinorUnits'] < 0 ) )
			|| (
				$has_currency
				&& null !== $service['currency']
				&& (
					! is_string( $service['currency'] )
					|| ! preg_match( '/^[A-Z]{3}$/', $service['currency'] )
				)
			)
		) {
			return new WP_Error(
				'invalid_service_catalog',
				'Housecall Pro returned an invalid service catalog.',
				array( 'status' => 502 )
			);
		}

		$service_ids[ $service_id ] = true;
		$canonical[]                = array(
			'serviceId'        => $service_id,
			'name'             => $name,
			'displayName'      => $display_name,
			'selected'         => $service['selected'],
			'durationMinutes'  => $service['durationMinutes'],
			'amountMinorUnits' => $has_amount ? $service['amountMinorUnits'] : 0,
			'currency'         => $has_currency ? $service['currency'] : null,
		);
	}

	return array(
		'serviceCatalogVersion' => $catalog_version,
		'services'              => $canonical,
	);
}

/**
 * Validate Housecall Pro access without storing credentials or creating a connector.
 *
 * @param string $api_key Validated API key.
 * @return array|WP_Error Browser-safe validation result.
 */
function brandagent_connectors_validate_housecall_pro_api_key( $api_key ) {
	$response = brandagent_connectors_signed_api_request(
		'POST',
		BRANDAGENT_HOUSECALL_PRO_API_KEY_VALIDATE_PATH,
		array( 'apiKey' => $api_key )
	);
	$api_key = null;
	if ( ! is_wp_error( $response ) ) {
		$services = brandagent_connectors_project_service_preview_catalog( $response );
		if ( is_wp_error( $services ) ) {
			return $services;
		}
		return array(
			'valid'    => true,
			'services' => $services,
		);
	}

	if ( in_array( $response->get_error_code(), array( 'invalid_api_key', 'read_only_api_key' ), true ) ) {
		$error_code = $response->get_error_code();
		return new WP_Error(
			$error_code,
			'invalid_api_key' === $error_code
				? 'Housecall Pro rejected this API key. Double-check it and try again.'
				: 'This Housecall Pro API key does not have write access.',
			array( 'status' => 422 )
		);
	}

	return new WP_Error(
		'api_key_validation_failed',
		'Housecall Pro API key could not be verified. Try again shortly.',
		array( 'status' => 502 )
	);
}

/**
 * Validate and project the provider service preview.
 *
 * @param mixed $response Raw validation response.
 * @return array|WP_Error Browser-safe service catalog.
 */
function brandagent_connectors_project_service_preview_catalog( $response ) {
	$encoded = wp_json_encode( $response );
	if (
		! is_array( $response )
		|| true !== ( isset( $response['valid'] ) ? $response['valid'] : false )
		|| ! isset( $response['services'] )
		|| ! is_array( $response['services'] )
		|| count( $response['services'] ) > BRANDAGENT_CONNECTOR_MAXIMUM_SERVICE_COUNT
		|| false === $encoded
		|| strlen( $encoded ) > BRANDAGENT_CONNECTOR_MAXIMUM_SERVICE_CATALOG_BYTES
	) {
		return new WP_Error(
			'invalid_service_catalog',
			'Housecall Pro returned an invalid service catalog.',
			array( 'status' => 502 )
		);
	}

	$services    = array();
	$service_ids = array();
	foreach ( $response['services'] as $service ) {
		$service_id = is_array( $service ) && isset( $service['serviceId'] )
			? brandagent_connectors_validate_service_id( $service['serviceId'] )
			: null;
		$name       = is_array( $service ) && isset( $service['name'] )
			? brandagent_connectors_validate_service_name( $service['name'] )
			: null;
		if ( null === $service_id || null === $name || isset( $service_ids[ $service_id ] ) ) {
			return new WP_Error(
				'invalid_service_catalog',
				'Housecall Pro returned an invalid service catalog.',
				array( 'status' => 502 )
			);
		}

		$service_ids[ $service_id ] = true;
		$services[]                 = array(
			'serviceId' => $service_id,
			'name'      => $name,
		);
	}

	return $services;
}

/**
 * Validate a provider-owned service name.
 *
 * @param mixed $value Candidate name.
 * @return string|null Valid name.
 */
function brandagent_connectors_validate_service_name( $value ) {
	if (
		! is_string( $value )
		|| '' === $value
		|| trim( $value ) !== $value
		|| strlen( $value ) > BRANDAGENT_CONNECTOR_MAXIMUM_SERVICE_NAME_BYTES
		|| preg_match( '/[\x00-\x1F\x7F]/', $value )
	) {
		return null;
	}

	return $value;
}

/**
 * Parse a positive AdsAgentServer authorization version.
 *
 * @param mixed $value Candidate version.
 * @return int|null Parsed version.
 */
function brandagent_connectors_parse_authorization_version( $value ) {
	if ( is_int( $value ) ) {
		return $value > 0 && $value <= 2147483647 ? $value : null;
	}

	if ( ! is_string( $value ) || ! preg_match( '/^[1-9][0-9]*$/', $value ) ) {
		return null;
	}

	$parsed = (int) $value;
	return $parsed > 0 && $parsed <= 2147483647 && (string) $parsed === $value
		? $parsed
		: null;
}

/**
 * Get browser-safe provider metadata and connector status.
 *
 * @return array|WP_Error Status payload.
 */
function brandagent_connectors_get_status() {
	$status = brandagent_connectors_get_raw_status();
	if ( is_wp_error( $status ) ) {
		return $status;
	}

	$hcp_provider  = brandagent_connectors_find_provider_item(
		$status['providers'],
		BRANDAGENT_CONNECTOR_HOUSECALL_PRO_PROVIDER_ID
	);
	$hcp_connector = brandagent_connectors_find_provider_item(
		$status['connectors'],
		BRANDAGENT_CONNECTOR_HOUSECALL_PRO_PROVIDER_ID
	);

	$provider_protocol  = is_array( $hcp_provider ) && isset( $hcp_provider['managementProtocolVersion'] )
		? $hcp_provider['managementProtocolVersion']
		: null;
	$connector_protocol = is_array( $hcp_connector ) && isset( $hcp_connector['managementProtocolVersion'] )
		? $hcp_connector['managementProtocolVersion']
		: null;
	$hcp_protocol_supported = (
		BRANDAGENT_CONNECTOR_HCP_MANAGEMENT_PROTOCOL_VERSION === $provider_protocol
		|| BRANDAGENT_CONNECTOR_HCP_MANAGEMENT_PROTOCOL_VERSION === $connector_protocol
	);
	$hcp_config_supported = $hcp_protocol_supported
		&& (
			! is_array( $hcp_provider )
			|| ! array_key_exists( 'supportsConfiguration', $hcp_provider )
			|| false !== $hcp_provider['supportsConfiguration']
		)
		&& (
			! is_array( $hcp_connector )
			|| ! array_key_exists( 'supportsConfiguration', $hcp_connector )
			|| false !== $hcp_connector['supportsConfiguration']
		);
	$supported_provider_ids = brandagent_connectors_get_available_provider_ids( $status['providers'] );

	return array(
		'providers'                           => array_map( 'brandagent_connectors_project_provider_for_ui', $status['providers'] ),
		'connectors'                          => array_map( 'brandagent_connectors_project_connector_for_ui', $status['connectors'] ),
		'supportedProviderIds'                => $supported_provider_ids,
		'apiKeyValidationProviderIds'         => $hcp_protocol_supported
			? array( BRANDAGENT_CONNECTOR_HOUSECALL_PRO_PROVIDER_ID )
			: array(),
		'apiKeyServicePreviewProviderIds'     => $hcp_protocol_supported
			? array( BRANDAGENT_CONNECTOR_HOUSECALL_PRO_PROVIDER_ID )
			: array(),
		'displayNameConfigurationProviderIds' => $hcp_config_supported
			? array( BRANDAGENT_CONNECTOR_HOUSECALL_PRO_PROVIDER_ID )
			: array(),
		// Derived from the same predicate as supportedProviderIds so compatibility is never advertised ahead of the provider contract.
		'emailInboxManagementVersion'         => in_array( BRANDAGENT_CONNECTOR_EMAIL_PROVIDER_ID, $supported_provider_ids, true ) ? 1 : null,
	);
}

/**
 * Get raw allowlisted provider and connector objects for server-side operations.
 *
 * @return array|WP_Error Raw status payload.
 */
function brandagent_connectors_get_raw_status() {
	$providers = brandagent_connectors_api_request( 'GET', '/providers' );
	if ( is_wp_error( $providers ) ) {
		return $providers;
	}

	$connectors = brandagent_connectors_api_request( 'GET' );
	if ( is_wp_error( $connectors ) ) {
		return $connectors;
	}

	return array(
		'providers'  => brandagent_connectors_only_supported_items( $providers ),
		'connectors' => brandagent_connectors_only_supported_items( $connectors ),
	);
}

/**
 * Get enabled provider ids from the allowlisted provider metadata returned by AdsAgentServer.
 *
 * @param mixed $providers Provider metadata list.
 * @return array
 */
function brandagent_connectors_get_available_provider_ids( $providers ) {
	$provider_ids = array();
	if ( ! is_array( $providers ) ) {
		return $provider_ids;
	}

	foreach ( $providers as $provider ) {
		if ( is_array( $provider ) && isset( $provider['providerId'] ) && is_string( $provider['providerId'] ) ) {
			$provider_id = strtolower( $provider['providerId'] );
			if ( BRANDAGENT_CONNECTOR_EMAIL_PROVIDER_ID === $provider_id
				&& ( 'verified_inbox' !== ( $provider['setupMode'] ?? null ) || 1 !== ( $provider['inboxManagementVersion'] ?? null ) ) ) {
				continue;
			}
			// Older Calendly backends advertised interactive configuration. Only expose the zero-config contract.
			if (
				BRANDAGENT_CONNECTOR_CALENDLY_PROVIDER_ID === $provider_id
				&& ( ! array_key_exists( 'supportsConfiguration', $provider ) || false !== $provider['supportsConfiguration'] )
			) {
				continue;
			}
			$provider_ids[] = $provider_id;
		}
	}

	return array_values( array_unique( $provider_ids ) );
}

/**
 * Check whether AdsAgentServer currently advertises the verified-inbox v1 contract.
 *
 * @return bool|WP_Error
 */
function brandagent_connectors_email_inbox_available() {
	$providers = brandagent_connectors_api_request( 'GET', '/providers' );
	if ( is_wp_error( $providers ) ) {
		return $providers;
	}
	return in_array(
		BRANDAGENT_CONNECTOR_EMAIL_PROVIDER_ID,
		brandagent_connectors_get_available_provider_ids( brandagent_connectors_only_supported_items( $providers ) ),
		true
	);
}

/**
 * Replace an inbox error with a fixed browser-safe message so backend text that may echo the
 * submitted address or code is never reflected.
 *
 * @param WP_Error $error Backend or local error.
 * @return WP_Error
 */
function brandagent_connectors_email_inbox_safe_error( $error ) {
	$messages = array(
		'email_address_invalid'           => 'Enter a valid business email address.',
		'email_verification_invalid'      => 'Invalid code. Check your email and try again.',
		'email_verification_rate_limited' => 'Wait before requesting another verification code.',
		'email_generation_mismatch'       => 'Email lead settings changed. Refresh and try again.',
		'email_mailbox_not_verified'      => 'Verify the email address before enabling email leads.',
		'email_setup_disabled'            => 'Email lead setup is unavailable.',
		'email_wordpress_required'        => 'Email lead setup requires a WordPress site.',
		'onboarding_not_ready'            => 'Finish Brand Agent onboarding before enabling email leads.',
		'connector_slot_occupied'         => 'Disconnect the current integration before adding email leads.',
		'connector_busy'                  => 'Another integration change is in progress. Try again.',
		'connection_disconnected'         => 'The email lead connection is disconnected.',
		'connector_not_found'             => 'The email lead connection was not found.',
		'verified_inbox_unavailable'      => 'Verified inbox management is unavailable.',
		'email_inbox_request_failed'      => 'Could not update email leads. Try again.',
	);
	$code = $error->get_error_code();
	if ( ! isset( $messages[ $code ] ) ) {
		$code = 'email_inbox_request_failed';
	}
	$data   = $error->get_error_data();
	$status = is_array( $data ) && isset( $data['status'] ) ? (int) $data['status'] : 502;
	if ( $status < 400 || $status > 599 ) {
		$status = 502;
	}
	return new WP_Error( $code, $messages[ $code ], array( 'status' => $status ) );
}

/**
 * Validate and proxy the versioned inbox contract without exposing verification codes or other secrets.
 *
 * @param string     $operation Allowlisted operation.
 * @param array|null $input     Operation-specific input.
 * @return array|WP_Error Safe inbox status.
 */
function brandagent_connectors_email_inbox_operation( $operation, $input ) {
	$methods = array(
		'email_inbox_status'  => array( 'GET', '' ),
		'email_inbox_begin'   => array( 'PUT', '' ),
		'email_inbox_verify'  => array( 'POST', '/verify' ),
		'email_inbox_confirm' => array( 'POST', '/confirm' ),
		'email_inbox_disable' => array( 'DELETE', '' ),
	);
	if ( ! isset( $methods[ $operation ] ) ) {
		return new WP_Error( 'invalid_operation', 'Unsupported inbox operation.', array( 'status' => 400 ) );
	}
	$payload = null;
	if ( 'email_inbox_status' === $operation ) {
		if ( null !== $input ) {
			return new WP_Error( 'invalid_request', 'Invalid inbox request.', array( 'status' => 400 ) );
		}
	} else {
		$allowed = array( 'generation' );
		if ( 'email_inbox_begin' === $operation ) {
			$allowed[] = 'email';
		} elseif ( 'email_inbox_verify' === $operation ) {
			$allowed[] = 'code';
		}
		if ( ! is_array( $input ) || array_diff( array_keys( $input ), $allowed )
			|| count( $input ) !== count( $allowed ) || ! isset( $input['generation'] )
			|| ! is_scalar( $input['generation'] ) || is_bool( $input['generation'] )
			|| ! preg_match( '/^(0|[1-9][0-9]{0,9})$/', (string) $input['generation'] )
			|| (float) $input['generation'] > 2147483647 ) {
			return new WP_Error( 'invalid_request', 'Invalid inbox request.', array( 'status' => 400 ) );
		}
		$payload = array( 'generation' => (int) $input['generation'] );
		if ( 'email_inbox_begin' === $operation ) {
			if ( ! is_string( $input['email'] ) || strlen( $input['email'] ) > 254
				|| preg_match( '/[\x00-\x20\x7f]/', $input['email'] )
				|| ! filter_var( $input['email'], FILTER_VALIDATE_EMAIL ) ) {
				return new WP_Error( 'email_address_invalid', 'Enter a valid business email address.', array( 'status' => 400 ) );
			}
			$payload = array( 'email' => $input['email'], 'expectedGeneration' => (int) $input['generation'] );
		} elseif ( 'email_inbox_verify' === $operation ) {
			$code = is_string( $input['code'] ) ? trim( $input['code'] ) : null;
			if ( null === $code || ! preg_match( '/^[0-9]{6}$/D', $code ) ) {
				return new WP_Error( 'email_verification_invalid', 'Enter the 6-digit verification code from your email.', array( 'status' => 400 ) );
			}
			$payload['code'] = $code;
		}
	}
	$inbox_available = brandagent_connectors_email_inbox_available();
	if ( is_wp_error( $inbox_available ) ) {
		return brandagent_connectors_email_inbox_safe_error( $inbox_available );
	}
	if ( ! $inbox_available ) {
		return brandagent_connectors_email_inbox_safe_error(
			new WP_Error( 'verified_inbox_unavailable', '', array( 'status' => 409 ) )
		);
	}
	$response = brandagent_connectors_api_request( $methods[ $operation ][0], '/email/inbox' . $methods[ $operation ][1], $payload );
	if ( is_wp_error( $response ) ) {
		return brandagent_connectors_email_inbox_safe_error( $response );
	}
	if ( ! isset( $response['generation'], $response['setupStatus'], $response['acceptanceEnabled'] )
		|| ! is_int( $response['generation'] ) || $response['generation'] < 0 || $response['generation'] > 2147483647
		|| ! in_array( $response['setupStatus'], array( 'not_configured', 'pending_verification', 'mailbox_verified', 'enabled', 'disabled' ), true )
		|| ! is_bool( $response['acceptanceEnabled'] )
		|| ( isset( $response['maskedEmail'] ) && ( ! is_string( $response['maskedEmail'] )
			|| strlen( $response['maskedEmail'] ) > 254 || ! preg_match( '/^[^@\s]\*{3}@[^@\s]+$/u', $response['maskedEmail'] ) ) )
		|| ( isset( $response['email'] ) && ( ! is_string( $response['email'] ) || strlen( $response['email'] ) > 254
			|| preg_match( '/[\x00-\x20\x7f]/', $response['email'] ) || ! filter_var( $response['email'], FILTER_VALIDATE_EMAIL ) ) ) ) {
		return new WP_Error( 'invalid_connector_response', 'Invalid inbox status response.', array( 'status' => 502 ) );
	}
	$status = brandagent_connectors_copy_allowed_fields( $response, array( 'generation', 'setupStatus', 'maskedEmail', 'acceptanceEnabled' ) );
	// The full address is shown only for an active inbox; disabled or unconfigured inboxes never echo it.
	$status['email'] = isset( $response['email'] )
		&& in_array( $response['setupStatus'], array( 'pending_verification', 'mailbox_verified', 'enabled' ), true )
		? $response['email']
		: null;
	return $status;
}

/**
 * Project provider metadata onto the fields required by the dashboard.
 *
 * @param mixed $provider Raw provider object.
 * @return array Browser-safe provider object.
 */
function brandagent_connectors_project_provider_for_ui( $provider ) {
	$projected = brandagent_connectors_copy_allowed_fields(
		$provider,
		array(
			'providerId',
			'displayName',
		)
	);

	if (
		is_array( $provider )
		&& isset( $provider['providerId'] )
		&& is_string( $provider['providerId'] )
		&& BRANDAGENT_CONNECTOR_HOUSECALL_PRO_PROVIDER_ID === strtolower( $provider['providerId'] )
	) {
		$protocol_version = (
			isset( $provider['managementProtocolVersion'] )
			&& BRANDAGENT_CONNECTOR_HCP_MANAGEMENT_PROTOCOL_VERSION === $provider['managementProtocolVersion']
		)
			? BRANDAGENT_CONNECTOR_HCP_MANAGEMENT_PROTOCOL_VERSION
			: null;
		$can_connect = isset( $provider['canConnect'] ) && is_bool( $provider['canConnect'] )
			? $provider['canConnect']
			: ( BRANDAGENT_CONNECTOR_HCP_MANAGEMENT_PROTOCOL_VERSION === $protocol_version );
		$disabled_code = isset( $provider['actionDisabledCode'] )
			? brandagent_connectors_sanitize_error_code( $provider['actionDisabledCode'] )
			: null;
		if ( ! $can_connect && null === $disabled_code ) {
			$disabled_code = 'hcp_protocol_required';
		}

		$projected['managementProtocolVersion'] = $protocol_version;
		$projected['canConnect']                = $can_connect;
		$projected['actionDisabledCode']        = $disabled_code;
	}

	return $projected;
}

/**
 * Project connector state without exposing its id or provider-specific account details.
 *
 * @param mixed $connector Raw connector object.
 * @return array Browser-safe connector object.
 */
function brandagent_connectors_project_connector_for_ui( $connector ) {
	$projected = brandagent_connectors_copy_allowed_fields(
		$connector,
		array(
			'providerId',
			'authorizationStatus',
			'authorizationVersion',
			'authorizationExpiresAtUtc',
			'readinessStatus',
			'failureCode',
			'lastSynchronizedAtUtc',
			'canReauthorize',
			'canSynchronize',
			'canDisconnect',
			'supportsConfiguration',
		)
	);

	if ( is_array( $connector ) && isset( $connector['capabilities'] ) && is_array( $connector['capabilities'] ) ) {
		$projected['capabilities'] = array_map(
			'brandagent_connectors_project_capability_for_ui',
			$connector['capabilities']
		);
	}

	if (
		is_array( $connector )
		&& isset( $connector['providerId'] )
		&& is_string( $connector['providerId'] )
		&& BRANDAGENT_CONNECTOR_SALESFORCE_PROVIDER_ID === strtolower( $connector['providerId'] )
		&& isset( $connector['providerDetails']['setupIssueCodes'] )
		&& is_array( $connector['providerDetails']['setupIssueCodes'] )
	) {
		$allowed_setup_issue_codes = array(
			'api_access_unavailable',
			'lead_access_unavailable',
			'lead_required_fields_unsupported',
			'task_access_unavailable',
			'task_required_fields_unsupported',
		);
		$setup_issue_codes = array();
		foreach ( $connector['providerDetails']['setupIssueCodes'] as $setup_issue_code ) {
			if ( in_array( $setup_issue_code, $allowed_setup_issue_codes, true ) ) {
				$setup_issue_codes[] = $setup_issue_code;
			}
		}
		$projected['providerDetails'] = array( 'setupIssueCodes' => $setup_issue_codes );
	}

	if (
		is_array( $connector )
		&& isset( $connector['providerId'] )
		&& BRANDAGENT_CONNECTOR_HOUSECALL_PRO_PROVIDER_ID === strtolower( (string) $connector['providerId'] )
	) {
		$protocol_version = (
			isset( $connector['managementProtocolVersion'] )
			&& BRANDAGENT_CONNECTOR_HCP_MANAGEMENT_PROTOCOL_VERSION === $connector['managementProtocolVersion']
		)
			? BRANDAGENT_CONNECTOR_HCP_MANAGEMENT_PROTOCOL_VERSION
			: null;
		$projected['managementProtocolVersion']       = $protocol_version;
		$projected['configurationRevision']           = brandagent_connectors_extract_configuration_revision( $connector );
		$projected['serviceCatalogVersion']           = brandagent_connectors_extract_service_catalog_version( $connector );
		$projected['pendingAuthorizationOperationId'] = brandagent_connectors_extract_pending_operation_id( $connector );
		$projected['canSubmitApiKey']                 = isset( $connector['canSubmitApiKey'] ) && is_bool( $connector['canSubmitApiKey'] )
			? $connector['canSubmitApiKey']
			: false;
		$projected['canApplyConfiguration']           = isset( $connector['canApplyConfiguration'] ) && is_bool( $connector['canApplyConfiguration'] )
			? $connector['canApplyConfiguration']
			: false;
		$projected['actionDisabledCodes']             = brandagent_connectors_project_action_disabled_codes( $connector );

		$services = brandagent_connectors_project_housecall_pro_services_for_ui( $connector );
		if ( ! is_wp_error( $services ) ) {
			$projected['services'] = $services;

			if ( brandagent_connectors_is_authorized( $connector ) ) {
				$selected_count    = 0;
				$has_zero_selected = false;
				foreach ( $services as $service ) {
					if ( ! empty( $service['selected'] ) ) {
						$selected_count++;
						if ( 0 === $service['durationMinutes'] ) {
							$has_zero_selected = true;
						}
					}
				}

				if ( 0 === $selected_count || $has_zero_selected ) {
					$raw_readiness = isset( $projected['readinessStatus'] ) && is_string( $projected['readinessStatus'] )
						? strtolower( $projected['readinessStatus'] )
						: '';
					if ( 'profile_sync_failed' !== $raw_readiness ) {
						$projected['readinessStatus'] = 'setup_required';
					}
					if ( isset( $projected['capabilities'] ) && is_array( $projected['capabilities'] ) ) {
						foreach ( $projected['capabilities'] as $cap_index => $capability ) {
							if ( is_array( $capability ) && array_key_exists( 'isReady', $capability ) ) {
								$projected['capabilities'][ $cap_index ]['isReady'] = false;
							}
						}
					}
				}
			}
		}
	}

	return $projected;
}

/**
 * Project canonical Housecall Pro service configuration without exposing provider details.
 *
 * @param mixed $connector Raw connector.
 * @return array|WP_Error Browser-safe service configuration.
 */
function brandagent_connectors_project_housecall_pro_services_for_ui( $connector ) {
	$services = is_array( $connector )
		&& isset( $connector['providerDetails'] )
		&& is_array( $connector['providerDetails'] )
		&& isset( $connector['providerDetails']['services'] )
		? $connector['providerDetails']['services']
		: (
			is_array( $connector ) && isset( $connector['services'] ) && is_array( $connector['services'] )
				? $connector['services']
				: array()
		);
	if ( ! is_array( $services ) || count( $services ) > BRANDAGENT_CONNECTOR_MAXIMUM_SERVICE_COUNT ) {
		return new WP_Error(
			'invalid_service_catalog',
			'Housecall Pro returned an invalid service catalog.',
			array( 'status' => 502 )
		);
	}

	$projected   = array();
	$service_ids = array();
	foreach ( $services as $service ) {
		$service_id = is_array( $service ) && isset( $service['serviceId'] )
			? brandagent_connectors_validate_service_id( $service['serviceId'] )
			: null;
		$name       = is_array( $service ) && isset( $service['name'] )
			? brandagent_connectors_validate_service_name( $service['name'] )
			: null;
		$display_name = is_array( $service ) && isset( $service['displayName'] )
			? brandagent_connectors_validate_display_name( $service['displayName'] )
			: ( null !== $name ? brandagent_connectors_default_display_name( $name ) : null );
		$duration   = is_array( $service ) && isset( $service['durationMinutes'] ) && isset( $service['selected'] )
			? brandagent_connectors_parse_persisted_duration_minutes(
				$service['durationMinutes'],
				$service['selected']
			)
			: null;
		if (
			null === $service_id
			|| null === $name
			|| null === $display_name
			|| null === $duration
			|| ! isset( $service['selected'] )
			|| ! is_bool( $service['selected'] )
			|| isset( $service_ids[ $service_id ] )
		) {
			return new WP_Error(
				'invalid_service_catalog',
				'Housecall Pro returned an invalid service catalog.',
				array( 'status' => 502 )
			);
		}

		$service_ids[ $service_id ] = true;
		$projected[]                = array(
			'serviceId'       => $service_id,
			'name'            => $name,
			'displayName'     => $display_name,
			'selected'        => $service['selected'],
			'durationMinutes' => $duration,
		);
	}

	return $projected;
}

/**
 * Project one connector capability.
 *
 * @param mixed $capability Raw capability object.
 * @return array Browser-safe capability object.
 */
function brandagent_connectors_project_capability_for_ui( $capability ) {
	return brandagent_connectors_copy_allowed_fields( $capability, array( 'name', 'isReady' ) );
}

/**
 * Project a synchronization result and its nested connector state.
 *
 * @param mixed $response Raw synchronization response.
 * @return array Browser-safe synchronization response.
 */
function brandagent_connectors_project_sync_response_for_ui( $response ) {
	$projected = brandagent_connectors_copy_allowed_fields(
		$response,
		array(
			'synchronizationStatus',
			'failureCode',
		)
	);

	if ( is_array( $response ) && isset( $response['connector'] ) && is_array( $response['connector'] ) ) {
		$projected['connector'] = brandagent_connectors_project_connector_for_ui( $response['connector'] );
	}

	return $projected;
}

/**
 * Copy only explicitly allowlisted fields from an API object.
 *
 * @param mixed $item   API object.
 * @param array $fields Allowed field names.
 * @return array
 */
function brandagent_connectors_copy_allowed_fields( $item, $fields ) {
	$projected = array();
	if ( ! is_array( $item ) ) {
		return $projected;
	}

	foreach ( $fields as $field ) {
		if ( array_key_exists( $field, $item ) ) {
			$projected[ $field ] = $item[ $field ];
		}
	}

	return $projected;
}

/**
 * Keep only explicitly supported entries from a connector/provider list.
 *
 * @param mixed $items API list.
 * @return array
 */
function brandagent_connectors_only_supported_items( $items ) {
	$supported = array();
	if ( ! is_array( $items ) ) {
		return $supported;
	}

	foreach ( $items as $item ) {
		if (
			is_array( $item )
			&& isset( $item['providerId'] )
			&& is_string( $item['providerId'] )
			&& in_array( strtolower( $item['providerId'] ), brandagent_connectors_supported_provider_ids(), true )
		) {
			$supported[] = $item;
		}
	}

	return array_values( $supported );
}

/**
 * Find a provider-owned item in an API list.
 *
 * @param mixed  $items       API response.
 * @param string $provider_id Provider id.
 * @return array|null Matching item.
 */
function brandagent_connectors_find_provider_item( $items, $provider_id ) {
	if ( ! is_array( $items ) ) {
		return null;
	}

	$disconnected_item = null;
	foreach ( $items as $item ) {
		if (
			is_array( $item )
			&& isset( $item['providerId'] )
			&& is_string( $item['providerId'] )
			&& 0 === strcasecmp( $item['providerId'], $provider_id )
		) {
			if (
				! isset( $item['authorizationStatus'] )
				|| 'disconnected' !== strtolower( (string) $item['authorizationStatus'] )
			) {
				return $item;
			}
			if ( null === $disconnected_item ) {
				$disconnected_item = $item;
			}
		}
	}

	return $disconnected_item;
}

/**
 * Validate that an authorization response contains a safe OAuth URL.
 *
 * @param mixed $response API response.
 * @return array|WP_Error Valid response.
 */
function brandagent_connectors_validate_authorization_response( $response ) {
	$url = is_array( $response ) && isset( $response['authorizationUrl'] )
		? $response['authorizationUrl']
		: '';

	if ( ! wp_http_validate_url( $url ) || 'https' !== wp_parse_url( $url, PHP_URL_SCHEME ) ) {
		return new WP_Error(
			'invalid_authorization_url',
			'AdsAgentServer did not return a valid HTTPS authorization URL.',
			array( 'status' => 502 )
		);
	}

	$projected = array( 'authorizationUrl' => $url );
	if ( isset( $response['connector'] ) && is_array( $response['connector'] ) ) {
		$projected['connector'] = brandagent_connectors_project_connector_for_ui( $response['connector'] );
	}
	return $projected;
}

/**
 * Call the advertiser-scoped connector facade with the site's WordPress HMAC credential.
 *
 * @param string     $method  HTTP method.
 * @param string     $suffix  Path suffix.
 * @param array|null $payload Optional JSON payload.
 * @return array|WP_Error Decoded response.
 */
function brandagent_connectors_api_request( $method, $suffix = '', $payload = null ) {
	return brandagent_connectors_signed_api_request(
		$method,
		BRANDAGENT_CONNECTORS_PATH . $suffix,
		$payload
	);
}

/**
 * Resolve the configured AdsAgentServer base URL.
 *
 * @return string|WP_Error Base URL or configuration error.
 */
function brandagent_connectors_get_backend_base_url() {
	if ( ! class_exists( 'BrandAgent_Config' ) || ! method_exists( 'BrandAgent_Config', 'get_backend_base_url' ) ) {
		return new WP_Error(
			'backend_unavailable',
			'Brand Agent backend URL is unavailable.',
			array( 'status' => 503 )
		);
	}

	$backend = BrandAgent_Config::get_backend_base_url();
	if ( empty( $backend ) || ! wp_http_validate_url( $backend ) ) {
		return new WP_Error(
			'backend_unavailable',
			'Brand Agent backend URL is unavailable.',
			array( 'status' => 503 )
		);
	}

	return $backend;
}

/**
 * Send and decode one WordPress-HMAC request to AdsAgentServer.
 *
 * @param string            $method  HTTP method.
 * @param string            $path    Absolute backend path including any query.
 * @param array|object|null $payload Optional JSON payload.
 * @return array|WP_Error Decoded response.
 */
function brandagent_connectors_signed_api_request( $method, $path, $payload = null ) {
	$raw_response = brandagent_connectors_signed_api_request_raw( $method, $path, $payload );
	if ( is_wp_error( $raw_response ) ) {
		return $raw_response;
	}

	return $raw_response['body'];
}

/**
 * Send and decode one WordPress-HMAC request to AdsAgentServer, preserving HTTP status code.
 *
 * @param string            $method  HTTP method.
 * @param string            $path    Absolute backend path including any query.
 * @param array|object|null $payload Optional JSON payload.
 * @return array|WP_Error Array with status and decoded body, or WP_Error.
 */
function brandagent_connectors_signed_api_request_raw( $method, $path, $payload = null ) {
	$backend = brandagent_connectors_get_backend_base_url();
	if ( is_wp_error( $backend ) ) {
		return $backend;
	}

	$url  = rtrim( $backend, '/' ) . $path;
	$body = null === $payload ? '' : wp_json_encode( $payload );
	unset( $payload );
	if ( false === $body ) {
		return new WP_Error(
			'request_encoding_failed',
			'Could not encode the connector request.',
			array( 'status' => 500 )
		);
	}

	$response = brandagent_wordpress_sign_outbound_request( $url, $path, $body, $method );
	$body     = '';
	if ( is_wp_error( $response ) ) {
		return new WP_Error(
			'connector_transport_failed',
			$response->get_error_message(),
			array( 'status' => 502 )
		);
	}

	$status = (int) wp_remote_retrieve_response_code( $response );
	if ( 204 === $status ) {
		return array(
			'status' => 204,
			'body'   => array(),
		);
	}

	$raw     = wp_remote_retrieve_body( $response );
	$decoded = json_decode( $raw, true );
	if ( $status < 200 || $status >= 300 ) {
		$code = 'connector_request_failed';
		if ( is_array( $decoded ) && ! empty( $decoded['errorCode'] ) ) {
			$code = brandagent_connectors_sanitize_error_code( $decoded['errorCode'], 'connector_request_failed' );
		} elseif ( is_array( $decoded ) && ! empty( $decoded['code'] ) ) {
			$code = brandagent_connectors_sanitize_error_code( $decoded['code'], 'connector_request_failed' );
		} elseif ( is_array( $decoded ) && ! empty( $decoded['error'] ) ) {
			$code = brandagent_connectors_sanitize_error_code( $decoded['error'], 'connector_request_failed' );
		}

		$message = '';
		foreach ( array( 'detail', 'title', 'message', 'error' ) as $message_key ) {
			if ( is_array( $decoded ) && ! empty( $decoded[ $message_key ] ) && is_string( $decoded[ $message_key ] ) ) {
				$message = sanitize_text_field( $decoded[ $message_key ] );
				break;
			}
		}
		if ( '' === $message ) {
			$message = sprintf(
				'AdsAgentServer rejected the connector request (HTTP %d).',
				$status
			);
		}
		$error_data = array( 'status' => $status );
		if ( is_array( $decoded ) && isset( $decoded['connector'] ) ) {
			$error_data['connector'] = brandagent_connectors_project_connector_for_ui( $decoded['connector'] );
		}
		if ( is_array( $decoded ) && isset( $decoded['operationId'] ) ) {
			$op_id = brandagent_connectors_validate_uuid( $decoded['operationId'] );
			if ( null !== $op_id ) {
				$error_data['operationId'] = $op_id;
			}
		}
		if ( is_array( $decoded ) && isset( $decoded['outcome'] ) ) {
			$error_data['operation'] = brandagent_connectors_project_operation_envelope_for_ui( $decoded );
		}
		return new WP_Error( $code, $message, $error_data );
	}

	if ( ! is_array( $decoded ) ) {
		return new WP_Error(
			'invalid_connector_response',
			'AdsAgentServer returned an invalid connector response.',
			array( 'status' => 502 )
		);
	}

	return array(
		'status' => $status,
		'body'   => $decoded,
	);
}
