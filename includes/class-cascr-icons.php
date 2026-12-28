<?php
/**
 * Line icons for areas, checks and actions.
 *
 * @package CmsAdmins\SecurityCheck
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * One path per icon on a 24 pixel grid, drawn with a 1.75 stroke.
 *
 * Only the picture lives here. Which checks exist is decided by CASCR_Registry
 * alone; a check added through the cascr_registry filter falls back to the
 * icon of its area.
 */
class CASCR_Icons {

	/**
	 * SVG path data keyed by check ID, by "category:<slug>" and by action name.
	 */
	const PATHS = array(
		// Areas.
		'category:core'                  => 'M12 3L21 8L12 13L3 8Z M3 12.5L12 17.5L21 12.5 M3 17L12 22L21 17',
		'category:configuration'         => 'M4 6H13 M19 6H20 M14 6a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0 -5 0 M4 12H6 M12 12H20 M6 12a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0 -5 0 M4 18H13 M19 18H20 M14 18a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0 -5 0',
		'category:files'                 => 'M3 6.5V18a1 1 0 0 0 1 1H20a1 1 0 0 0 1-1V9a1 1 0 0 0 -1-1H11.5L9.5 5.5H4a1 1 0 0 0 -1 1Z M10 13.5h4v3.5h-4Z M10.8 13.5v-1a1.2 1.2 0 0 1 2.4 0v1',
		'category:accounts'              => 'M12 12a4 4 0 1 0 0-8a4 4 0 1 0 0 8 M4 21c0-4 3.5-6.5 8-6.5s8 2.5 8 6.5',
		'category:network'               => 'M3 12a9 9 0 1 0 18 0a9 9 0 1 0 -18 0 M3 12H21 M12 3c2.5 2.5 3.8 5.5 3.8 9s-1.3 6.5-3.8 9c-2.5-2.5-3.8-5.5-3.8-9s1.3-6.5 3.8-9',
		'category:transparency'          => 'M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z M9 12a3 3 0 1 0 6 0a3 3 0 1 0 -6 0',

		// Actions.
		'shield'                         => 'M12 3L19.5 6v5.5c0 4.5-3 8-7.5 9.5-4.5-1.5-7.5-5-7.5-9.5V6Z M9 12l2.2 2.2L15.5 10',
		'prompt'                         => 'M4 4.5h16a1 1 0 0 1 1 1v10a1 1 0 0 1 -1 1H10l-4.5 3.5V16.5H4a1 1 0 0 1 -1-1v-10a1 1 0 0 1 1-1Z M12 7l1.1 2.4L15.5 10.5l-2.4 1.1L12 14l-1.1-2.4L8.5 10.5l2.4-1.1Z',
		'copy'                           => 'M8 8h12v12H8Z M4 16V4h12',
		'check'                          => 'M5 12.5l4.5 4.5L19 7.5',

		// Core, plugins and themes.
		'wordpress_version'              => 'M3 12a9 9 0 1 0 18 0a9 9 0 1 0 -18 0 M7.5 9L9.5 15.5L12 10L14.5 15.5L16.5 9',
		'php_version'                    => 'M8 7L3 12L8 17 M16 7L21 12L16 17 M13.5 5L10.5 19',
		'php2shell'                      => 'M3 5h18v14H3Z M7 9l3 3-3 3 M13 15h4',
		'nginx2root'                     => 'M12 2.5L20.5 7.25V16.75L12 21.5L3.5 16.75V7.25Z M9 15.5V8.5L15 15.5V8.5',
		'automatic_core_updates'         => 'M20 12a8 8 0 0 1 -14 5.3 M4 12a8 8 0 0 1 14 -5.3 M18 3V6.7H14.3 M6 21V17.3H9.7',
		'core_file_integrity'            => 'M6 3H14L19 8V21H6Z M14 3V8H19 M9 14.5L11.2 16.7L15.5 12.3',
		'unknown_core_files'             => 'M6 3H14L19 8V21H6Z M14 3V8H19 M10.2 12.6a1.9 1.9 0 1 1 2.6 1.8c-.6.3-.8.7-.8 1.3 M12 18.2v.01',
		'outdated_plugins'               => 'M9 3V7 M15 3V7 M6.5 7H17.5V11a5.5 5.5 0 0 1 -11 0Z M12 16.5V21',
		'outdated_themes'                => 'M3 5h18v14H3Z M3 9h18 M9 9v10',
		'plugin_hygiene'                 => 'M4 7h16 M9 7V4h6v3 M6 7l1 13h10l1-13 M10 11v6 M14 11v6',
		'plugin_abandonment'             => 'M6 3h12 M6 21h12 M7 3c0 4 5 5 5 9s-5 5-5 9 M17 3c0 4-5 5-5 9s5 5 5 9',
		'plugin_removed_from_repo'       => 'M12 3L20 7.5V16.5L12 21L4 16.5V7.5Z M9.5 9.5L14.5 14.5 M14.5 9.5L9.5 14.5',
		'plugin_ownership_change'        => 'M4 8H18 M15 5L18 8L15 11 M20 16H6 M9 13L6 16L9 19',
		'mu_plugins_and_dropins'         => 'M12 3C12 3 5.5 10 5.5 14.5a6.5 6.5 0 0 0 13 0C18.5 10 12 3 12 3Z',
		'other_wp_installs'              => 'M8 8h12v12H8Z M4 16V4h12',

		// Configuration.
		'wp_debug'                       => 'M8 9a4 4 0 0 1 8 0v5a4 4 0 0 1 -8 0Z M12 9v9 M4 10l4 1.5 M20 10l-4 1.5 M4 17l4-1.5 M20 17l-4-1.5 M9.5 5.5L8 3.5 M14.5 5.5L16 3.5',
		'debug_log_exposure'             => 'M6 3h12v18H6Z M9 8h6 M9 12h6 M9 16h3',
		'file_edit'                      => 'M4 20L4.8 16.2L15.5 5.5a2.1 2.1 0 0 1 3 3L7.8 19.2Z M13.5 7.5L16.5 10.5',
		'disallow_file_mods'             => 'M12 4V14 M8 10L12 14L16 10 M4 16V20H20V16',
		'security_keys_salts'            => 'M3.5 15a4.5 4.5 0 1 0 9 0a4.5 4.5 0 1 0 -9 0 M11.2 11.8L20 3 M16.5 6.5L19 9 M14 9L16.5 11.5',
		'db_prefix'                      => 'M5 6a7 2.5 0 1 0 14 0a7 2.5 0 1 0 -14 0 M5 6V18a7 2.5 0 0 0 14 0V6 M5 12a7 2.5 0 0 0 14 0',
		'database_user_privileges'       => 'M4 6a6 2.2 0 1 0 12 0a6 2.2 0 1 0 -12 0 M4 6V16a6 2.2 0 0 0 8 2 M16 6V10 M18 12l3 1.2v2.3c0 2-1.3 3.3-3 4-1.7-.7-3-2-3-4v-2.3Z',
		'wp_cron_health'                 => 'M3 12a9 9 0 1 0 18 0a9 9 0 1 0 -18 0 M12 7V12L15.5 14',
		'autoload_options_size'          => 'M3.5 17a8.5 8.5 0 0 1 17 0 M12 17L15.5 10.5 M3.5 20.5h17',
		'suspicious_options'             => 'M14 4L20 10 M17 7L8.5 15.5H5.5V12.5L14 4 M5.5 15.5L3 18 M10 9.5l1.5 1.5 M8 11.5l1.5 1.5',
		'backup'                         => 'M3 4h18v4H3Z M5 8v12h14V8 M10 12h4',
		'security_plugins'               => 'M12 3L19.5 6v5.5c0 4.5-3 8-7.5 9.5-4.5-1.5-7.5-5-7.5-9.5V6Z M9 12l2.2 2.2L15.5 10',
		'maintenance'                    => 'M15 4.5a4.5 4.5 0 0 0 -5.4 5.9L4 16a2.1 2.1 0 0 0 3 3l5.6-5.6a4.5 4.5 0 0 0 5.9-5.4l-2.8 2.8-2.5-.6-.6-2.5Z',
		'brute_force'                    => 'M14 4h5v16h-5 M3 12h11 M10 8l4 4-4 4',
		'password_policy'                => 'M3 7h18v10H3Z M7.5 10.5v3 M6.2 11.2l2.6 1.6 M6.2 12.8l2.6-1.6 M12 10.5v3 M10.7 11.2l2.6 1.6 M10.7 12.8l2.6-1.6 M16 13.5h3',

		// Files and permissions.
		'wp_config_permissions'          => 'M6 3H14L19 8V21H6Z M14 3V8H19 M9.5 15h5v4h-5Z M10.5 15v-1.5a1.5 1.5 0 0 1 3 0V15',
		'uploads_permissions'            => 'M12 15V4 M8 8l4-4 4 4 M4 15v5h16v-5',
		'directory_permissions'          => 'M3 6.5V18a1 1 0 0 0 1 1H20a1 1 0 0 0 1-1V9a1 1 0 0 0 -1-1H11.5L9.5 5.5H4a1 1 0 0 0 -1 1Z M10 13.5h4v3.5h-4Z M10.8 13.5v-1a1.2 1.2 0 0 1 2.4 0v1',
		'world_writable_paths'           => 'M3 12a7 7 0 1 0 14 0a7 7 0 1 0 -14 0 M3 12h14 M10 5c1.8 2 2.6 4.3 2.6 7s-.8 5-2.6 7c-1.8-2-2.6-4.3-2.6-7s.8-5 2.6-7 M16 21l.5-2.5 4-4 2 2-4 4Z',
		'unallowed_files'                => 'M6 3H14L19 8V21H6Z M14 3V8H19 M9.5 13l-2 2 2 2 M14.5 13l2 2-2 2',
		'php_execution'                  => 'M6 3H14L19 8V21H6Z M14 3V8H19 M10 12.5v5l4-2.5Z',
		'exposed_config_files'           => 'M6 3H14L19 8V21H6Z M14 3V8H19 M7.5 15.5s1.8-3 4.5-3 4.5 3 4.5 3-1.8 3-4.5 3-4.5-3-4.5-3Z',
		'exposed_repo_dirs'              => 'M4 5a2 2 0 1 0 4 0a2 2 0 1 0 -4 0 M4 19a2 2 0 1 0 4 0a2 2 0 1 0 -4 0 M16 7a2 2 0 1 0 4 0a2 2 0 1 0 -4 0 M6 7v10 M18 9c0 4-6 4-12 8',
		'exposed_db_dumps'               => 'M4 6a6 2.2 0 1 0 12 0a6 2.2 0 1 0 -12 0 M4 6V16a6 2.2 0 0 0 9 1.8 M16 6V11 M18 14v7 M15 18l3 3 3-3',
		'unwanted_files_root'            => 'M14 3L10 11 M6 11h8l2 9H4Z M8 15l-.5 5 M12 15l.5 5',
		'upgrade_leftovers'              => 'M4 8L12 4L20 8V16L12 20L4 16Z M4 8L12 12L20 8 M12 12V20',
		'directory_listing'              => 'M8 6h13 M8 12h13 M8 18h13 M3.5 6h.01 M3.5 12h.01 M3.5 18h.01',
		'htaccess'                       => 'M4 4h16v6H4Z M4 14h16v6H4Z M8 7h.01 M8 17h.01',

		// Accounts and access.
		'weak_password_users'            => 'M6 11h12v10H6Z M8.5 11V8a3.5 3.5 0 0 1 6.8-1.2 M12 15v2',
		'admin_username'                 => 'M3 5h18v14H3Z M6.5 10a2 2 0 1 0 4 0a2 2 0 1 0 -4 0 M5.5 16c.4-1.6 1.6-2.5 3-2.5s2.6.9 3 2.5 M14 10h4 M14 14h4',
		'admin_account_hygiene'          => 'M5.5 7.5a3.5 3.5 0 1 0 7 0a3.5 3.5 0 1 0 -7 0 M2.5 20c0-3.5 2.9-5.5 6.5-5.5s6.5 2 6.5 5.5 M16 4.5a3.5 3.5 0 0 1 0 6.5 M18 14.8c2.1.6 3.5 2.4 3.5 5.2',
		'role_capability_drift'          => 'M12 3L19.5 6v5.5c0 4.5-3 8-7.5 9.5-4.5-1.5-7.5-5-7.5-9.5V6Z M12 16V9 M9 12l3-3 3 3',
		'open_registration'              => 'M6 7a4 4 0 1 0 8 0a4 4 0 1 0 -8 0 M3 21c0-4 3-6.5 7-6.5 M18 14v6 M15 17h6',
		'two_factor_coverage'            => 'M7 3h10v18H7Z M11 18h2 M9.5 10.5l1.8 1.8 3.2-3.3',
		'application_password_inventory' => 'M4 4h6v6H4Z M14 4h6v6h-6Z M4 14h6v6H4Z M14 17a3 3 0 1 0 6 0a3 3 0 1 0 -6 0',

		// Network and transport.
		'ssl'                            => 'M6 11h12v10H6Z M8.5 11V8a3.5 3.5 0 0 1 7 0v3 M12 15v2',
		'tls_certificate'                => 'M11 17H4V4h16v8 M8 8h8 M8 11h4 M13.5 15a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0 -5 0 M14.5 17.2V21l1.5-1 1.5 1v-3.8',
		'security_headers'               => 'M3 4h18v16H3Z M3 9h18 M6 6.5h.01 M9 6.5h.01 M7 13h10 M7 16h6',
		'hsts_quality'                   => 'M3 12h9 M9 9l3 3-3 3 M14 10h7v9h-7Z M15.5 10V8a2 2 0 0 1 4 0v2',
		'csp_quality'                    => 'M3 4h18l-7 8.5V19l-4 2v-8.5Z',
		'cookie_flags'                   => 'M21 12a9 9 0 1 1 -9 -9a3 3 0 0 0 3 3a3 3 0 0 0 3 3a3 3 0 0 0 3 3Z M8.5 9.5h.01 M9 15h.01 M14 15.5h.01 M12.5 11.5h.01',
		'cors_configuration'             => 'M3 12a4 4 0 1 0 8 0a4 4 0 1 0 -8 0 M13 12a4 4 0 1 0 8 0a4 4 0 1 0 -8 0 M11 12h2',
		'php_version_in_headers'         => 'M3 3h8l10 10-8 8L3 11Z M7.5 7.5h.01',
		'legacy_meta_exposure'           => 'M9 8l-5 4 5 4 M15 8l5 4-5 4',
		'security_txt'                   => 'M6 3h8l4 4v14H6Z M14 3v4h4 M9 12h6 M9 16h4',
		'xmlrpc'                         => 'M5 8.5a10 10 0 0 1 14 0 M8 11.5a5.5 5.5 0 0 1 8 0 M12 15v.01 M12 15v6',
		'user_enumeration'               => 'M4 10.5a6.5 6.5 0 1 0 13 0a6.5 6.5 0 1 0 -13 0 M15.5 15.5L21 21 M8.7 8.2a1.8 1.8 0 1 0 3.6 0a1.8 1.8 0 1 0 -3.6 0 M7.5 14c.6-1.4 1.7-2 3-2s2.4.6 3 2',
		'rest_open_routes'               => 'M12 21v-8 M12 13L6 6 M12 13l6-7 M6 10V6h4 M18 10V6h-4',
		'proxy_ip_configuration'         => 'M10 3h4v4h-4Z M3 17h4v4H3Z M17 17h4v4h-4Z M12 7v5 M5 17v-5h14v5',
		'ip_reputation'                  => 'M12 21s7-6.2 7-11a7 7 0 0 0 -14 0c0 4.8 7 11 7 11Z M12 6.5v4 M12 13.2v.01',

		// Transparency.
		'ai_content_disclosure'          => 'M12 3l1.8 4.7L18.5 9.5l-4.7 1.8L12 16l-1.8-4.7L5.5 9.5l4.7-1.8Z M18 15l.8 2.2 2.2.8-2.2.8L18 21l-.8-2.2-2.2-.8 2.2-.8Z',
	);

	/**
	 * Path data for a check, an area or an action.
	 *
	 * @param string $name Check ID, "category:<slug>" or action name.
	 * @return string
	 */
	public static function path( $name ) {
		if ( isset( self::PATHS[ $name ] ) ) {
			return self::PATHS[ $name ];
		}

		// A check from the cascr_registry filter borrows the icon of its area.
		$test = CASCR_Registry::get( $name );
		if ( $test && isset( self::PATHS[ 'category:' . $test['category'] ] ) ) {
			return self::PATHS[ 'category:' . $test['category'] ];
		}

		return self::PATHS['shield'];
	}

	/**
	 * Path data for every area, keyed by category slug.
	 *
	 * @return array
	 */
	public static function categories() {
		$out = array();

		foreach ( array_keys( CASCR_Registry::categories() ) as $category ) {
			$out[ $category ] = self::path( 'category:' . $category );
		}

		return $out;
	}

	/**
	 * The icon as inline SVG. Decorative: the label next to it carries the meaning.
	 *
	 * @param string $name Check ID, "category:<slug>" or action name.
	 * @param int    $size Width and height in pixels.
	 * @return string
	 */
	public static function svg( $name, $size = 20 ) {
		return sprintf(
			'<svg class="cascr-icon" viewBox="0 0 24 24" width="%1$d" height="%1$d" aria-hidden="true" focusable="false"><path d="%2$s"/></svg>',
			(int) $size,
			esc_attr( self::path( $name ) )
		);
	}

	/**
	 * Prints the icon.
	 *
	 * @param string $name Check ID, "category:<slug>" or action name.
	 * @param int    $size Width and height in pixels.
	 */
	public static function render( $name, $size = 20 ) {
		echo wp_kses(
			self::svg( $name, $size ),
			array(
				'svg'  => array(
					'class'       => true,
					'viewbox'     => true,
					'width'       => true,
					'height'      => true,
					'aria-hidden' => true,
					'focusable'   => true,
				),
				'path' => array( 'd' => true ),
			)
		);
	}
}
