<?php

/*******************************************************************************
* File with Clarity page
*******************************************************************************/

// Handle Brand Agent remove from waitlist success callback - use add_action to ensure WordPress is loaded
add_action( 'init', 'brandagent_handle_remove_from_waitlist_success_callback', 1 );
function brandagent_handle_remove_from_waitlist_success_callback() {
    if ( isset( $_GET['brandagent_remove_from_waitlist_success'] ) && $_GET['brandagent_remove_from_waitlist_success'] == '1' ) {
        brandagent_log( 'BrandAgent: Received remove from waitlist success callback' );

        // Verify HMAC signature from request headers
        $client_id = isset( $_SERVER['HTTP_X_WOOCOMMERCE_CLIENT_ID'] ) 
            ? sanitize_text_field( $_SERVER['HTTP_X_WOOCOMMERCE_CLIENT_ID'] ) 
            : '';
        $timestamp = isset( $_SERVER['HTTP_X_WOOCOMMERCE_TIMESTAMP'] ) 
            ? sanitize_text_field( $_SERVER['HTTP_X_WOOCOMMERCE_TIMESTAMP'] ) 
            : '';
        $signature = isset( $_SERVER['HTTP_X_WOOCOMMERCE_SIGNATURE'] ) 
            ? sanitize_text_field( $_SERVER['HTTP_X_WOOCOMMERCE_SIGNATURE'] ) 
            : '';

        // Validate required headers are present
        if ( empty( $client_id ) || empty( $timestamp ) || empty( $signature ) ) {
            brandagent_log( 'BrandAgent: Remove from waitlist callback missing required HMAC headers' );
            header( 'Content-Type: application/json' );
            http_response_code( 401 );
            echo json_encode( array( 'success' => false, 'error' => 'Missing authentication headers' ) );
            exit;
        }

        // Validate timestamp (5-minute window for replay attack prevention)
        $time_difference = abs( time() - intval( $timestamp ) );
        if ( $time_difference > 300 ) {
            brandagent_log( 'BrandAgent: Remove from waitlist callback timestamp too old: ' . $time_difference . ' seconds' );
            header( 'Content-Type: application/json' );
            http_response_code( 401 );
            echo json_encode( array( 'success' => false, 'error' => 'Request timestamp expired' ) );
            exit;
        }

        // Get the stored HMAC secret and verify signature
        $secret_key = brandagent_get_hmac_secret();
        if ( ! $secret_key ) {
            brandagent_log( 'BrandAgent: Remove from waitlist callback - no HMAC secret stored' );
            header( 'Content-Type: application/json' );
            http_response_code( 401 );
            echo json_encode( array( 'success' => false, 'error' => 'HMAC secret not found' ) );
            exit;
        }

        // Compute expected signature: message = clientId + timestamp
        $expected_signature = brandagent_generate_hmac_signature( $client_id, $timestamp, $secret_key );

        // Constant-time comparison to prevent timing attacks
        if ( ! hash_equals( $expected_signature, $signature ) ) {
            brandagent_log( 'BrandAgent: Remove from waitlist callback HMAC signature verification failed' );
            header( 'Content-Type: application/json' );
            http_response_code( 401 );
            echo json_encode( array( 'success' => false, 'error' => 'Invalid signature' ) );
            exit;
        }

        brandagent_log( 'BrandAgent: Remove from waitlist callback HMAC signature verified successfully' );

        delete_option( 'BAOauthSuccess' );
        delete_option( 'BAInjectFrontendScript' );
        delete_option( 'BAOauthRepairDone' );
        delete_option( 'BAWebhooksCreated' );
        delete_option( 'BAWebhooksBackfillDone' );
        delete_option( 'BACollectionWebhooksMigrationDone' );
        delete_option( 'clarity_ba_eligible_triggered' );
        delete_option( 'brandagent_wp_connect_optin' );
        delete_option( 'brandagent_wp_connect_attempts' );
        delete_transient( 'brandagent_wp_connect_throttle' );
        brandagent_delete_hmac_secret();

        // Try to delete webhooks immediately if WooCommerce is available
        $deleted_immediately = false;
        if ( class_exists( 'WooCommerce' ) && class_exists( 'BrandAgent_Webhooks' ) ) {
            $deleted_count = BrandAgent_Webhooks::delete_all_brandagent_webhooks();
            brandagent_log( 'BrandAgent: Deleted ' . $deleted_count . ' webhook(s) immediately' );
            $deleted_immediately = true;
        }

        // If WooCommerce not loaded, set transient for later deletion
        if ( ! $deleted_immediately ) {
            set_transient( 'brandagent_pending_webhook_deletion', true, 3600 );
            brandagent_log( 'BrandAgent: Set pending webhook deletion transient (WooCommerce not loaded)' );
        }

        header( 'Content-Type: application/json' );
        echo json_encode( array( 'success' => true ) );
        exit;
    }
}

// Handle WooCommerce OAuth return URL (browser redirect after user authorizes).
// Deferred to 'init' so that wp_remote_post() and the HTTP API are fully loaded.
add_action( 'init', 'brandagent_handle_oauth_callback', 1 );
function brandagent_handle_oauth_callback() {
    if ( ! isset($_GET['brandagent_callback']) || $_GET['brandagent_callback'] != '1' ) {
        return;
    }

    $oauth_token = isset($_GET['oauth_token']) ? sanitize_text_field($_GET['oauth_token']) : '';

    // WooCommerce adds success=1 to the return URL when the callback was successful
    $wc_success = isset($_GET['success']) && $_GET['success'] == '1';
    $success = false;
    brandagent_log( 'BrandAgent OAuth: Callback received', array(
        'wc_success' => $wc_success,
        'oauth_present' => ! empty( $oauth_token ),
    ) );

    if ($wc_success && !empty($oauth_token)) {
        $oauth_store_url = brandagent_get_woocommerce_oauth_callback_url();
        if ( is_wp_error( $oauth_store_url ) ) {
            brandagent_log( 'BrandAgent OAuth: ERROR - missing or conflicting confirmed/pending store URL for callback' );
        } else {
            // Pull the HMAC secret from Clarity server (server-to-server, secret in response body)
            if ( ! class_exists( 'BrandAgent_Config' ) ) {
                $config_path = plugin_dir_path( __FILE__ ) . 'includes/brandagent-config.php';
                if ( file_exists( $config_path ) ) {
                    require_once $config_path;
                } else {
                    brandagent_log( 'BrandAgent OAuth: ERROR - Config file not found at ' . $config_path );
                }
            }

            $clarity_server_url = BrandAgent_Config::get_clarity_server_url();
            $fetch_url = $clarity_server_url . '/woocommerce/fetch-secret';
            $request_body = wp_json_encode( array( 'oauth_token' => $oauth_token ) );
            $response = wp_remote_post( $fetch_url, array(
                'timeout' => 15,
                'headers' => array( 'Content-Type' => 'application/json' ),
                'body'    => $request_body,
            ) );

            if ( is_wp_error( $response ) ) {
                brandagent_log( 'BrandAgent OAuth: ERROR - wp_remote_post failed: ' . $response->get_error_message() );
            } else {
                $status_code = wp_remote_retrieve_response_code( $response );
                $response_body = wp_remote_retrieve_body( $response );

                if ( $status_code === 200 ) {
                    $body = json_decode( $response_body, true );
                    if ( json_last_error() !== JSON_ERROR_NONE ) {
                        brandagent_log( 'BrandAgent OAuth: ERROR - JSON parse failed: ' . json_last_error_msg() );
                    } elseif ( ! isset( $body['store_url'] ) || brandagent_canonicalize_connected_store_url( $body['store_url'] ) !== $oauth_store_url ) {
                        // The dashboard binds the credential to a URL. Never save a token issued
                        // for another identity (including origin-only tokens from cached launchers).
                        brandagent_log( 'BrandAgent OAuth: ERROR - Credential URL does not match the prepared store URL' );
                    } elseif ( isset( $body['success'] ) && $body['success'] === true && ! empty( $body['hmac_secret'] ) ) {
                        $migrating_from_wordpress = 'wordpress' === brandagent_get_hmac_platform();
                        // Confirm the exact URL sent in the dashboard handoff rather than letting this
                        // callback's request context silently rebind the site.
                        $hmac_secret_stored = brandagent_store_hmac_secret( $body['hmac_secret'], 'woocommerce', $oauth_store_url );
                        if ( $hmac_secret_stored && $migrating_from_wordpress ) {
                            update_option( 'BAInjectFrontendScript', 'false' );
                            delete_option( 'BAWebhooksCreated' );
                        }
                        if ( $hmac_secret_stored ) {
                            update_option( 'BAOauthSuccess', true );
                            delete_transient( 'brandagent_woocommerce_oauth_store_url' );
                            $success = true;
                            brandagent_log( 'BrandAgent OAuth: SUCCESS - HMAC secret handled, BAOauthSuccess set.' );
                        } else {
                            brandagent_log( 'BrandAgent OAuth: ERROR - HMAC secret failed to persist' );
                        }
                    } else {
                        brandagent_log( 'BrandAgent OAuth: ERROR - Unexpected response from fetch-secret', array(
                            'status_code' => $status_code,
                            'success_present' => isset( $body['success'] ),
                            'hmac_present' => isset( $body['hmac_secret'] ) && ! empty( $body['hmac_secret'] ),
                        ) );
                    }
                } else {
                    brandagent_log( 'BrandAgent OAuth: ERROR - fetch-secret returned non-success status', array( 'status_code' => $status_code ) );
                }
            }
        }
    } else {
        brandagent_log( 'BrandAgent OAuth: SKIPPED - WooCommerce success or OAuth token missing', array(
            'wc_success' => $wc_success,
            'oauth_present' => ! empty( $oauth_token ),
        ) );
    }

    ?>
    <!DOCTYPE html>
    <html>
        <body>
            <script>
                if (window.opener) {
                    <?php if ($success): ?>
                        window.opener.postMessage({
                            type: 'WOOCOMMERCE_OAUTH_SUCCESS'
                        }, '*');
                    <?php else: ?>
                        window.opener.postMessage({
                            type: 'WOOCOMMERCE_OAUTH_FAILURE'
                        }, '*');
                    <?php endif; ?>

                    setTimeout(function() {
                        window.close();
                    }, 100);
                }
            </script>
        </body>
    </html>
    <?php
    exit;
}

// Handle Brand Agent refresh credentials callback
add_action( 'init', 'brandagent_handle_refresh_credentials_callback', 1 );
function brandagent_handle_refresh_credentials_callback() {
    if ( ! isset( $_GET['brandagent_refresh_credentials'] ) || $_GET['brandagent_refresh_credentials'] != '1' ) {
        return;
    }

    $oauth_token = isset( $_GET['oauth_token'] ) ? sanitize_text_field( $_GET['oauth_token'] ) : '';
    brandagent_log( 'BrandAgent Refresh: Callback received', array( 'oauth_present' => ! empty( $oauth_token ) ) );
    $success = ! empty( $oauth_token ) && brandagent_refresh_woocommerce_credentials( $oauth_token );

    header( 'Content-Type: application/json' );
    if ( $success ) {
        echo json_encode( array( 'success' => true ) );
    } else {
        http_response_code( 500 );
        echo json_encode( array( 'success' => false, 'error' => 'Failed to refresh credentials' ) );
    }
    exit;
}

/**
 * Refresh an existing WooCommerce credential using the dashboard's token-bound URL.
 *
 * @param string $oauth_token Single-use credential token.
 * @return bool Whether the credential and connection identity were verified after storage.
 */
function brandagent_refresh_woocommerce_credentials( $oauth_token ) {
    $connect_lock = function_exists( 'brandagent_wordpress_acquire_connect_lock' )
        ? brandagent_wordpress_acquire_connect_lock()
        : false;
    if ( false === $connect_lock ) {
        brandagent_log( 'BrandAgent Refresh: Connection is busy; retry with a new refresh request' );
        return false;
    }

    try {
        // Read durable connection state while excluding Connect and legacy callback migration.
        wp_cache_delete( 'brandagent_connected_store_url', 'options' );
        wp_cache_delete( 'brandagent_hmac_platform', 'options' );
        wp_cache_delete( 'alloptions', 'options' );
        wp_cache_delete( 'notoptions', 'options' );
        $connected_url = brandagent_canonicalize_connected_store_url( get_option( 'brandagent_connected_store_url', '' ) );
        $pending_key = 'brandagent_woocommerce_oauth_store_url';
        if ( wp_using_ext_object_cache() ) {
            $pending_url = wp_cache_get( $pending_key, 'transient', true );
        } else {
            wp_cache_delete( '_transient_' . $pending_key, 'options' );
            wp_cache_delete( '_transient_timeout_' . $pending_key, 'options' );
            $pending_url = get_transient( $pending_key );
        }
        $pending_url = brandagent_canonicalize_connected_store_url( $pending_url );
        if ( ( $connected_url !== '' && $pending_url !== '' && $connected_url !== $pending_url )
            || get_option( 'brandagent_hmac_platform', '' ) === 'wordpress' ) {
            brandagent_log( 'BrandAgent Refresh: Conflicting connection state' );
            return false;
        }

        $clarity_server_url = BrandAgent_Config::get_clarity_server_url();
        $fetch_url = $clarity_server_url . '/woocommerce/fetch-secret';
        $request_body = wp_json_encode( array( 'oauth_token' => $oauth_token ) );
        $response = wp_remote_post( $fetch_url, array(
            'timeout' => 15,
            'headers' => array( 'Content-Type' => 'application/json' ),
            'body'    => $request_body,
        ) );

        if ( is_wp_error( $response ) ) {
            brandagent_log( 'BrandAgent Refresh: ERROR - wp_remote_post failed: ' . $response->get_error_message() );
            return false;
        }

        $body = json_decode( wp_remote_retrieve_body( $response ), true );
        if ( wp_remote_retrieve_response_code( $response ) !== 200 || ! is_array( $body )
            || ( $body['success'] ?? false ) !== true || ! isset( $body['hmac_secret'] ) || ! is_string( $body['hmac_secret'] ) ) {
            brandagent_log( 'BrandAgent Refresh: Invalid fetch-secret response' );
            return false;
        }

        // Only older dashboard results may omit the URL, and only an already-confirmed site
        // can accept those. A refresh never establishes an identity from home_url() or pending state.
        $store_url = array_key_exists( 'store_url', $body )
            ? brandagent_canonicalize_connected_store_url( $body['store_url'] )
            : $connected_url;
        if ( $store_url === '' || ( $connected_url !== '' && $store_url !== $connected_url )
            || ( $pending_url !== '' && $store_url !== $pending_url ) ) {
            brandagent_log( 'BrandAgent Refresh: Credential URL does not match the existing connection' );
            return false;
        }

        $secret_key = 'brandagent_secret_key_' . brandagent_normalize_store_url( $store_url );
        wp_cache_delete( $secret_key, 'options' );
        if ( $connected_url === '' && ! brandagent_get_hmac_secret_for_store_url( $store_url ) ) {
            brandagent_log( 'BrandAgent Refresh: No readable legacy credential for the token-bound URL' );
            return false;
        }

        $expected_secret = str_replace( array( "\r", "\n", " " ), '', trim( $body['hmac_secret'] ) );
        if ( $expected_secret === '' ) {
            return false;
        }
        $stored = brandagent_store_hmac_secret( $body['hmac_secret'], 'woocommerce', $store_url );
        $readback = $stored ? brandagent_get_hmac_secret_for_store_url( $store_url ) : false;
        $success = $stored && is_string( $readback ) && hash_equals( $expected_secret, $readback );
        if ( $success ) {
            delete_transient( $pending_key );
        }
        brandagent_log( $success
            ? 'BrandAgent Refresh: SUCCESS - New HMAC secret handled.'
            : 'BrandAgent Refresh: ERROR - HMAC secret failed to persist' );
        return $success;
    } finally {
        brandagent_wordpress_release_connect_lock( $connect_lock );
    }
}

function generate_wordpress_id_option_if_empty()
{
    $clarity_wp_site = get_option('clarity_wordpress_site_id');
    if (empty($clarity_wp_site)) {
        update_option('clarity_wordpress_site_id', wp_generate_uuid4());
    };
}

/**
* generate a guid identifier for this wordpress site
* runs in the callback of register_activation_hook, rerunning here for existing plugin which updated 
**/
function refresh_wordpress_id_option()
{
    update_option('clarity_wordpress_site_id', wp_generate_uuid4());
}

/**
* Detects whether this site is hosted on WordPress.com.
**/
function clarity_is_wordpress_com_hosted()
{
    return defined('IS_WPCOM') && IS_WPCOM;
}

/**
* Displays the embedded iframe in Clarity settings
**/
function clarity_section_iframe_callback()
{
    $nonce = wp_create_nonce('wp_ajax_edit_clarity_project_id');

    $clarity_project_id_option = get_option(
        'clarity_project_id', /* option */
        clarity_project_id_default_value() /* default */
    );
    $clarity_wp_site = get_option(
        'clarity_wordpress_site_id' /* option */
        /* default */
    );

    $is_woocommerce = class_exists('woocommerce');
    $can_manage_options = current_user_can('manage_options');
    // Page viewers may read an existing identity; only administrators may reserve an OAuth URL.
    $site_url = $is_woocommerce
        ? ( $can_manage_options ? brandagent_prepare_woocommerce_oauth_url() : brandagent_get_woocommerce_oauth_callback_url() )
        : brandagent_get_connected_store_url();
    if ( $is_woocommerce && is_wp_error( $site_url ) && 'brandagent_invalid_frontend_routing' === $site_url->get_error_code() ) {
        // BA routing restrictions must not prevent ordinary Clarity viewing.
        $display_url = brandagent_get_connected_store_url();
        if ( false !== brandagent_get_safe_installation_path_from_url( $display_url ) ) {
            $site_url = $display_url;
        }
    }
    if ( $is_woocommerce && ! $can_manage_options && is_wp_error( $site_url )
        && in_array( $site_url->get_error_code(), array( 'brandagent_oauth_url_missing', 'brandagent_oauth_url_conflict' ), true ) ) {
        // Ordinary Clarity viewing needs a display URL, not a reserved OAuth identity.
        $site_url = brandagent_get_connected_store_url();
    }
    if ( is_wp_error( $site_url ) ) {
        echo '<div class="notice notice-error"><p>'
            . esc_html__( 'Brand Agent setup could not be prepared. Please refresh this page and try again.', 'microsoft-clarity' )
            . '</p></div>';
        return;
    }
    $hosting_type = clarity_is_wordpress_com_hosted() ? 'wpcom' : 'selfhosted';

    $clarity_domain = clarity_get_embed_base_url();

    $encoded_site_url = rawurlencode( $site_url );
    $query_params = "?nonce=$nonce&integration=Wordpress&wpsite=$clarity_wp_site&siteurl=$encoded_site_url&hostingtype=$hosting_type";

    // set a QP if user is admin
    if ($can_manage_options) {
        $query_params = $query_params . "&WPAdmin=1";
    }

    // set a QP if user is WooCommerce plugin is active
    if ($is_woocommerce) {
        $query_params = $query_params . "&WooCommerce=1";
        if ($can_manage_options && brandagent_ucp_settings_is_eligible()) {
            $query_params = $query_params . "&WooCommerceUcpSettingsSupported=1";
            if (brandagent_ai_connection_link_is_eligible()) {
                $query_params = $query_params . "&WooCommerceAiConnectionLinkSupported=1";
            }
        }
        // Older dashboards ignore this marker; release the matching dashboard contract first.
        $query_params = $query_params . "&WooCommercePathIdentitySupported=1";
    }

    // set a QP if permalink structure is plain (required for Brand Agent rewrite rules)
    if (get_option('permalink_structure') === '') {
        $query_params = $query_params . "&PlainPermalink=1";
    }

    // Add flag to indicate Brand Agent integration is supported (0.10.21+)
    // If this flag is missing, iframe knows user is on an older version
    $query_params = $query_params . "&BrandAgentSupported=1";

    // Plain WordPress Brand Agent requires the 0.10.28+ connect bridge, WordPress HMAC
    // runtime proxying, and content sync contract. Keep this separate from the legacy
    // BrandAgentSupported marker, which is also emitted by WooCommerce-capable 0.10.27.
    $query_params = $query_params . "&WordPressBrandAgentSupported=1";

    // Additive connector-bridge marker. Older plugins omit it so the dashboard hides
    // connector UI; older dashboards ignore unknown query params.
    $query_params = $query_params . "&WordPressBrandAgentConnectorsSupported=1";

    // 0.10.32+ acknowledges project-id persistence. The dashboard waits only when this marker is
    // present, so older plugin versions retain their historical fire-and-forget behavior.
    $query_params = $query_params . "&WordPressProjectPersistenceAckSupported=1";

    // initially set iframe src to the new users path
    $iframe_src = $clarity_domain . $query_params;

    // clarity project exist
    if (!empty($clarity_project_id_option)) {
        $iframe_src = $iframe_src . "&project=" . $clarity_project_id_option;
    }

    // Support deep-linking to specific pages in the embedded Clarity dashboard
    if (isset($_GET['iframeRedirect']) && !empty($_GET['iframeRedirect'])) {
        $iframe_redirect = sanitize_text_field($_GET['iframeRedirect']);
        $iframe_src = $iframe_src . "&iframeRedirect=" . rawurlencode($iframe_redirect);
    }

?>
    <div style="width:100%;height:100vh;padding-right:15px;margin-top:0px;box-sizing:border-box;">
        <iframe id="clarity-embed-iframe" sandbox="allow-modals allow-forms allow-scripts allow-same-origin allow-popups allow-popups-to-escape-sandbox allow-storage-access-by-user-activation" src="<?php echo $iframe_src ?>" width="100%" height="100%" title="Microsoft Clarity" />
    </div>
<?php
}

/**
* clarity project id default value is empty string
**/
function clarity_project_id_default_value()
{
    return '';
}

/**
* Generates a menu page
**/

add_action('admin_menu', 'clarity_page_generation');
function clarity_page_generation()
{
    add_menu_page(
        'microsoft-clarity', /* $page_title */
        'Clarity', /* menu_title */
        'edit_posts', /* capability */
        'microsoft-clarity', /* menu_slug */
        'clarity_section_iframe_callback', /* callback */
        'https://claritystatic.blob.core.windows.net/images/logo.svg', /* icon_url */
        99 /* position */
    );
}

/**
* Register Plugin settings
* clarity_project_id: option for currently integrated Clarity project id
**/
add_action('admin_init', 'clarity_register_settings');
function clarity_register_settings()
{
    register_setting(
        'clarity_settings_fields', /* $option_group */
        'clarity_project_id' /* option_name */
        /* args */
    );
}

/** 
* Notice for when wordpress admins did not finish intalling Clarity
* did not integrate a project
*/
add_action('admin_notices', 'setup_clarity_notice__info');
function setup_clarity_notice__info()
{
    global $pagenow;
    $url = get_admin_url() . 'admin.php?page=microsoft-clarity';

    $learnMoreUrl = 'https://wordpress.org/plugins/microsoft-clarity/';

    $clarity_project_id_option = get_option(
        'clarity_project_id', /* option */
        clarity_project_id_default_value() /* default */
    );
    $pageQPExists = isset($_GET['page']);
    if ($pageQPExists) {
        $pageQP =  $_GET['page'];
    } else {
        $pageQP = "";
    }


    if (empty($clarity_project_id_option) && $pageQP !== "microsoft-clarity" && current_user_can("manage_options")) {
        echo
        '<div class="notice notice-info is-dismissible">
            <p style="font-weight:700">
                Unlock User Insights with Microsoft Clarity!
            </p>
            <p style="font-weight:500">
                Almost there! Start tracking user behavior on your site with Microsoft Clarity. See exactly where on your site users click, scroll, and get stuck. It takes just a few moments to set up.
            </p>
            <p>
                <a class="button-primary" href="' . $url . '">
                    Setup Clarity
                </a>
                <a class="button-primary" style="margin-left:10px" href="' . $learnMoreUrl . '">
                    Learn more
                </a>
            </p>
        </div>';
    }
}

/**
* Add js function to listen to message on all admin pages
* These message contain changes to integrated Clarity project
* remove - change - add new
*/
add_action('admin_enqueue_scripts', 'add_event_listeners');
function add_event_listeners($hook)
{
    $pageQPExists = isset($_GET['page']);
    if ($pageQPExists) {
        $pageQP =  $_GET['page'];
    } else {
        $pageQP = "";
    }

    if ($pageQP !== "microsoft-clarity") {
        return;
    }

    if (!current_user_can("edit_posts")) {
        return;
    }

    wp_register_script(
        'window_listeners_js', /* handle */
        plugins_url('js/add_window_listeners.js', __FILE__), /* src */
        array('jquery'), /* deps  */
        get_installed_plugin_version(), /* ver  */
        false /* in_footer */
    );
    wp_enqueue_script(
        'window_listeners_js' /* handle */
        /* src */
        /* deps  */
        /* ver  */
        /* in_footer */
    );

    // Inject the trusted Clarity dashboard origin (derived from the embed iframe URL) so the
    // postMessage listeners accept and reply to the actual iframe origin in every environment
    // (local dev host during testing, https://clarity.microsoft.com in production).
    $embed_origin = clarity_get_embed_origin();
    if (!empty($embed_origin)) {
        wp_localize_script(
            'window_listeners_js',
            'clarityBrandAgentConfig',
            array(
                'trustedOrigin'  => $embed_origin,
                'connectorNonce' => wp_create_nonce('wp_ajax_brandagent_connectors'),
                'ucpNonce'       => current_user_can('manage_options') && brandagent_ucp_settings_is_eligible()
                    ? wp_create_nonce('wp_ajax_brandagent_ucp_settings')
                    : '',
                'aiConnectionLinkNonce' => current_user_can('manage_options') && brandagent_ai_connection_link_is_eligible()
                    ? wp_create_nonce('wp_ajax_brandagent_ai_connection_link')
                    : '',
                'projectId' => (string) get_option('clarity_project_id', ''),
            )
        );
    }
}

/**
 * Base URL (origin + "/embed" path) of the embedded Clarity dashboard.
 *
 * Single source of truth for the wp-admin iframe src and the postMessage origin allow-list so
 * they never drift apart across environments.
 *
 * @return string Embed base URL.
 */
function clarity_get_embed_base_url()
{
    // Local/dev override: define CLARITY_EMBED_BASE_URL in wp-config.php to point the admin iframe
    // at a local dashboard build. The shipped default must stay production - this single value
    // feeds both the iframe src and, via clarity_get_embed_origin() -> wp_localize_script(), the
    // TRUSTED_CLARITY_ORIGIN postMessage allow-list in js/add_window_listeners.js, so a dev host
    // baked in here would break the iframe and stop the listeners trusting clarity.microsoft.com
    // on every merchant site.
    if (defined('CLARITY_EMBED_BASE_URL') && CLARITY_EMBED_BASE_URL) {
        return untrailingslashit(CLARITY_EMBED_BASE_URL);
    }

    return "https://clarity.microsoft.com/embed";
}

/**
 * Origin (scheme://host[:port]) of the embedded Clarity dashboard, derived from the embed base URL.
 *
 * @return string Embed origin, or empty string if it cannot be parsed.
 */
function clarity_get_embed_origin()
{
    $parts = wp_parse_url(clarity_get_embed_base_url());
    if (empty($parts['scheme']) || empty($parts['host'])) {
        return "";
    }
    $origin = $parts['scheme'] . '://' . $parts['host'];
    if (!empty($parts['port'])) {
        $origin .= ':' . $parts['port'];
    }
    return $origin;
}

/**
* Add callback triggered when a new message is received
* Edits the clarity project id option respectively
*/
add_action('wp_ajax_edit_clarity_project_id', "edit_clarity_project_id");
function edit_clarity_project_id()
{
    $new_value = $_POST['new_value'];
    $nonce = $_POST['nonce'];
    if (!wp_verify_nonce($nonce, "wp_ajax_edit_clarity_project_id")) {
        die(json_encode(
                array(
                    'success' => false,
                    'message' => 'Invalid nonce.',
                )
            ));
    }
    // only admins are allowed to edit the Clarity project id
    if (!current_user_can('manage_options')) {
        die(json_encode(
                array(
                    'success' => false,
                    'message' => 'User must be WordPress admin.'
                )
            ));
    } else {
        $project_result = brandagent_wordpress_update_project_id($new_value);
        if (empty($project_result['success'])) {
            die(json_encode(
                    array(
                        'success' => false,
                        'message' => $project_result['error'],
                        'error_code' => $project_result['error_code']
                    )
                ));
        }
        die(json_encode(
                array(
                    'success' => true,
                    'message' => 'Clarity project updated successfully.'
                )
            ));
    }
}

/**
* Add callback triggered when a new message is received
* Edits the agent enabled status option respectively
*/
add_action('wp_ajax_edit_agent_enabled_status', "edit_agent_enabled_status");
function edit_agent_enabled_status()
{
    $new_value = $_POST['new_value'];
    $nonce = $_POST['nonce'];
    if (!wp_verify_nonce($nonce, "wp_ajax_edit_clarity_project_id")) {
        die(json_encode(
                array(
                    'success' => false,
                    'message' => 'Invalid nonce.',
                )
            ));
    }
    // only admins are allowed to edit the Clarity project id
    if (!current_user_can('manage_options')) {
        die(json_encode(
                array(
                    'success' => false,
                    'message' => 'User must be WordPress admin.'
                )
            ));
    } else {
        update_option(
            'BAOauthSuccess', /* option */
            $new_value /* value */
            /* autoload */
        );
        die(json_encode(
                array(
                    'success' => true,
                    'message' => 'Agent enabled status updated successfully.'
                )
            ));
    }
}

/**
* Displays an admin notice if the plugin version installed is not the latest
*/
add_action('admin_notices', 'plugin_update_notice');
function plugin_update_notice()
{
    // Only show the notice to users who can update plugins
    if (! current_user_can('update_plugins')) {
        return;
    }

    $is_latest_version = get_transient('clarity_is_latest_plugin_version');
    if ($is_latest_version !== '0') {
        return;
    }

    $plugin_slug = 'microsoft-clarity/clarity.php';

    // Suppress the banner if it was already dismissed for this exact version.
    $updates = get_site_transient('update_plugins');
    $new_version = isset($updates->response[$plugin_slug]->new_version) ? $updates->response[$plugin_slug]->new_version : '';
    if ($new_version !== '' && $new_version === get_option('clarity_dismissed_update_version')) {
        return;
    }

    $update_url = wp_nonce_url(
        add_query_arg(
            array(
                'action'       => 'trigger_plugin_update',
                'plugin'       => urlencode($plugin_slug),
            ),
            admin_url('admin.php')
        ),
        'plugin_update_nonce'
    );
    $dismiss_nonce = wp_create_nonce('clarity_dismiss_update_notice');

?>
    <div class="notice notice-warning is-dismissible clarity-update-notice">
        <p style="font-weight:700">
            <?php _e('A new version of Microsoft Clarity is available.', 'text-domain'); ?>
        </p>
        <p>
            <a href="<?php echo esc_url($update_url); ?>" class="button button-primary">
                <?php _e('Update Now', 'text-domain'); ?>
            </a>
        </p>
    </div>
    <script>
        // Persist the dismissal so the banner stays hidden for this version on future page loads.
        document.addEventListener('click', function (e) {
            if (e.target.classList.contains('notice-dismiss') && e.target.closest('.clarity-update-notice')) {
                fetch(ajaxurl, {
                    method: 'POST',
                    credentials: 'same-origin',
                    body: new URLSearchParams({ action: 'clarity_dismiss_update_notice', nonce: '<?php echo esc_js($dismiss_nonce); ?>' })
                });
            }
        });
    </script>
<?php
}

/**
* Updates the plugin to the latest version programmatically
* The upgrade function deactives the plugin by default before the upgrade, hence the need to reactivate it
*/
add_action('admin_action_trigger_plugin_update', 'plugin_perform_update');
function plugin_perform_update()
{
    if (! current_user_can('update_plugins')) {
        wp_die(__('You do not have sufficient permissions to update plugins.', 'text-domain'));
    }

    if (! isset($_GET['plugin']) || ! isset($_GET['_wpnonce'])) {
        return;
    }

    $plugin_slug = sanitize_text_field(urldecode($_GET['plugin']));

    if (! wp_verify_nonce($_GET['_wpnonce'], 'plugin_update_nonce')) {
        wp_die(__('Nonce verification failed.', 'text-domain'));
    }

    include_once(ABSPATH . 'wp-admin/includes/class-wp-upgrader.php');
    include_once(ABSPATH . 'wp-admin/includes/plugin.php');

    // Refresh core's update data so Plugin_Upgrader has a real package to download.
    wp_clean_plugins_cache(true);
    wp_update_plugins();

    $update_plugins = get_site_transient('update_plugins');
    $has_pending_update = isset($update_plugins->response[$plugin_slug]);

    if (! $has_pending_update) {
        // Already on the latest version: clear the stale flag and report success, not failure.
        set_transient('clarity_is_latest_plugin_version', '1', 24 * 60 * 60);
        $redirect_url = add_query_arg('plugin_updated', '1', admin_url('admin.php?page=microsoft-clarity'));
        wp_redirect(esc_url($redirect_url));
        exit;
    }

    // Create a custom skin to handle output and redirection
    $upgrader_skin = new Automatic_Upgrader_Skin();
    $upgrader      = new Plugin_Upgrader($upgrader_skin);

    // Perform the update
    $updated = $upgrader->upgrade($plugin_slug);

    if (is_wp_error($updated) || ! $updated) {
        // Handle error: redirect back to admin page with an error notice 
        $redirect_url = add_query_arg('plugin_update_error', '1', admin_url('plugins.php'));
        wp_redirect(esc_url($redirect_url));
        exit;
    } else {
        // Success: redirect back to the plugin page with a success notice
        activate_plugin($plugin_slug);
        $redirect_url = add_query_arg('plugin_updated', '1', admin_url('admin.php?page=microsoft-clarity'));
        wp_redirect(esc_url($redirect_url));
        exit;
    }
}

/**
* Persist dismissal of the update banner site-wide for the currently available version
*/
add_action('wp_ajax_clarity_dismiss_update_notice', 'clarity_dismiss_update_notice');
function clarity_dismiss_update_notice()
{
    if (! current_user_can('update_plugins') || ! isset($_POST['nonce']) || ! wp_verify_nonce($_POST['nonce'], 'clarity_dismiss_update_notice')) {
        wp_die('', '', array('response' => 403));
    }

    $plugin_slug = 'microsoft-clarity/clarity.php';
    $updates = get_site_transient('update_plugins');
    $new_version = isset($updates->response[$plugin_slug]->new_version) ? $updates->response[$plugin_slug]->new_version : '';
    if ($new_version !== '') {
        update_option('clarity_dismissed_update_version', $new_version);
    }
    wp_die();
}

/**
* Display an admin notice with the status of the plugin update
*/
add_action('admin_notices', 'plugin_admin_notices');
function plugin_admin_notices()
{
    if (isset($_GET['plugin_updated']) && '1' === $_GET['plugin_updated']) {
        echo
        '<div class="notice notice-success is-dismissible">
            <p><strong>Microsoft Clarity plugin has been updated successfully.</strong></p>
        </div>';
    } else if (isset($_GET['plugin_update_error']) && '1' === $_GET['plugin_update_error']) {
        echo
        '<div class="notice notice-error is-dismissible">
            <p><strong>Microsoft Clarity plugin update failed.</strong></p>
        </div>';
    }
}
