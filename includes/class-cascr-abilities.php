<?php
/**
 * The stored report as a WordPress ability.
 *
 * @package CmsAdmins\SecurityCheck
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Lets AI clients and other tools work with the plugin through the Abilities
 * API that ships with WordPress 7.0, and through the WordPress MCP adapter.
 *
 * Reading the report never starts a scan, the same rule Site Health follows.
 * Running all checks and re-checking one are separate abilities, so a client
 * that only asks for the grade cannot set a scan off by accident. The report
 * leaves out the items of every finding: those are user names, paths and
 * plugin names, and a tool asking for the grade has no need to see who the
 * dormant administrators are. The fix prompt keeps paths and plugin names,
 * because an assistant cannot fix a file it does not know about.
 */
class CASCR_Abilities {

	/**
	 * Category slug, shared with the ability name.
	 */
	const CATEGORY = 'security-check-report';

	/**
	 * Full name of the reading ability.
	 */
	const GET_REPORT = 'security-check-report/get-report';

	/**
	 * Full name of the ability returning the fix prompt.
	 */
	const GET_FIX_PROMPT = 'security-check-report/get-fix-prompt';

	/**
	 * Full name of the ability running every check.
	 */
	const RUN_CHECKS = 'security-check-report/run-checks';

	/**
	 * Full name of the ability re-checking one finding.
	 */
	const RECHECK = 'security-check-report/recheck';

	/**
	 * Hangs the registration on the Abilities API hooks.
	 */
	public static function register() {
		add_action( 'wp_abilities_api_categories_init', array( __CLASS__, 'register_category' ) );
		add_action( 'wp_abilities_api_init', array( __CLASS__, 'register_abilities' ) );
	}

	/**
	 * Registers the category the ability belongs to.
	 */
	public static function register_category() {
		if ( ! function_exists( 'wp_register_ability_category' ) ) {
			return;
		}

		wp_register_ability_category(
			self::CATEGORY,
			array(
				'label'       => __( 'Security Check Report', 'security-check-report' ),
				'description' => __( 'Run the security check, read its results and get a prompt for fixing them.', 'security-check-report' ),
			)
		);
	}

	/**
	 * Registers the abilities.
	 */
	public static function register_abilities() {
		if ( ! function_exists( 'wp_register_ability' ) ) {
			return;
		}

		$finding = array(
			'type'       => 'object',
			'properties' => array(
				'id'       => array( 'type' => 'string' ),
				'label'    => array( 'type' => 'string' ),
				'severity' => array( 'type' => 'string' ),
				'status'   => array( 'type' => 'string' ),
				'summary'  => array( 'type' => 'string' ),
				'fix'      => array( 'type' => 'string' ),
			),
		);

		$report = array(
			'type'       => 'object',
			'properties' => array(
				'run' => array(
					'type'       => array( 'object', 'null' ),
					'properties' => array(
						'generated'   => array( 'type' => 'string' ),
						'version'     => array( 'type' => 'string' ),
						'grade'       => array( 'type' => 'string' ),
						'grade_label' => array( 'type' => 'string' ),
						'risk'        => array( 'type' => 'number' ),
						'counts'      => array( 'type' => 'object' ),
						'tasks'       => array(
							'type'  => 'array',
							'items' => $finding,
						),
						'open'        => array(
							'type'  => 'array',
							'items' => $finding,
						),
					),
				),
			),
		);

		wp_register_ability(
			self::GET_REPORT,
			array(
				'label'               => __( 'Get the security report', 'security-check-report' ),
				'description'         => __( 'Returns the grade of the last full security check, how many checks passed, warned or failed, the five tasks worth doing first and every open finding. Starts no scan and leaves out user names, paths and other raw findings.', 'security-check-report' ),
				'category'            => self::CATEGORY,
				'output_schema'       => $report,
				'execute_callback'    => array( __CLASS__, 'get_report' ),
				'permission_callback' => array( __CLASS__, 'can_read' ),
				'meta'                => self::meta( true, true ),
			)
		);

		wp_register_ability(
			self::GET_FIX_PROMPT,
			array(
				'label'               => __( 'Get the fix prompt', 'security-check-report' ),
				'description'         => __( 'Returns instructions for an AI coding assistant to fix the open findings of the last full security check, the most important first, with paths and plugin names but without user names. Starts no scan. Empty before the first run.', 'security-check-report' ),
				'category'            => self::CATEGORY,
				'output_schema'       => array(
					'type'       => 'object',
					'properties' => array(
						'prompt' => array( 'type' => 'string' ),
					),
				),
				'execute_callback'    => array( __CLASS__, 'get_fix_prompt' ),
				'permission_callback' => array( __CLASS__, 'can_read' ),
				'meta'                => self::meta( true, true ),
			)
		);

		wp_register_ability(
			self::RUN_CHECKS,
			array(
				'label'               => __( 'Run all security checks', 'security-check-report' ),
				'description'         => __( 'Runs every check, stores the run and returns the same report as get-report. Changes nothing on the site. Takes up to a minute and needs the one-time agreement given on the plugin screen.', 'security-check-report' ),
				'category'            => self::CATEGORY,
				'output_schema'       => $report,
				'execute_callback'    => array( __CLASS__, 'run_checks' ),
				'permission_callback' => array( __CLASS__, 'can_read' ),
				'meta'                => self::meta( false, false ),
			)
		);

		wp_register_ability(
			self::RECHECK,
			array(
				'label'               => __( 'Re-check one finding', 'security-check-report' ),
				'description'         => __( 'Runs a single check again after a fix, updates it in the stored run and returns its new result and the grade. Use the check ID from get-report or the fix prompt.', 'security-check-report' ),
				'category'            => self::CATEGORY,
				'input_schema'        => array(
					'type'                 => 'object',
					'properties'           => array(
						'id' => array(
							'type'        => 'string',
							'description' => __( 'ID of the check, for example wp_debug.', 'security-check-report' ),
							'enum'        => CASCR_Registry::ids(),
						),
					),
					'required'             => array( 'id' ),
					'additionalProperties' => false,
				),
				'output_schema'       => array(
					'type'       => 'object',
					'properties' => array(
						'check'       => $finding,
						'grade'       => array( 'type' => 'string' ),
						'grade_label' => array( 'type' => 'string' ),
						'counts'      => array( 'type' => 'object' ),
					),
				),
				'execute_callback'    => array( __CLASS__, 'recheck' ),
				'permission_callback' => array( __CLASS__, 'can_read' ),
				'meta'                => self::meta( false, true ),
			)
		);
	}

	/**
	 * Annotations shared by every ability. All of them are offered to the
	 * default server of the WordPress MCP adapter, which hides abilities that
	 * do not ask for it.
	 *
	 * @param bool $reads_only Whether the ability only reads.
	 * @param bool $idempotent Whether calling it twice changes nothing more.
	 * @return array
	 */
	private static function meta( $reads_only, $idempotent ) {
		return array(
			'annotations'  => array(
				'readonly'    => $reads_only,
				'destructive' => false,
				'idempotent'  => $idempotent,
			),
			'show_in_rest' => true,
			'mcp'          => array(
				'public' => true,
			),
		);
	}

	/**
	 * Same rule as the plugin screen and the REST routes.
	 *
	 * @return bool
	 */
	public static function can_read() {
		return current_user_can( 'manage_options' );
	}

	/**
	 * The last stored run without its raw findings.
	 *
	 * @return array Key 'run', null before the first full run.
	 */
	public static function get_report() {
		$run = CASCR_Store::last_run();

		if ( empty( $run ) ) {
			return array( 'run' => null );
		}

		$tasks = array();
		foreach ( CASCR_Scoring::priorities( $run['tests'] ) as $task ) {
			$tasks[] = self::finding( $task['id'], $task );
		}

		$open = array();
		foreach ( $run['tests'] as $id => $test ) {
			if ( empty( $test['ignored'] ) && in_array( $test['status'], array( CASCR_Result::STATUS_FAIL, CASCR_Result::STATUS_WARN ), true ) ) {
				$open[] = self::finding( $id, $test );
			}
		}

		return array(
			'run' => array(
				'generated'   => gmdate( 'c', (int) $run['generated'] ),
				'version'     => (string) $run['version'],
				'grade'       => (string) $run['grade'],
				'grade_label' => CASCR_Scoring::grade_label( $run['grade'] ),
				'risk'        => $run['risk'],
				'counts'      => $run['counts'],
				'tasks'       => $tasks,
				'open'        => $open,
			),
		);
	}

	/**
	 * The fix prompt for the last stored run.
	 *
	 * @return array Key 'prompt', empty before the first full run.
	 */
	public static function get_fix_prompt() {
		return array( 'prompt' => CASCR_Prompt::build() );
	}

	/**
	 * Runs every check, the same pass as `wp security-check run`.
	 *
	 * @return array|WP_Error The new report, or an error without the agreement.
	 */
	public static function run_checks() {
		if ( ! CASCR_Store::consent() ) {
			return new WP_Error(
				'cascr_no_consent',
				__( 'The checks have not been agreed to yet. Run them once on the plugin screen first.', 'security-check-report' )
			);
		}

		CASCR_Runner::scan();

		return self::get_report();
	}

	/**
	 * Re-checks one finding through the same code path as the REST route.
	 *
	 * @param array $input Ability input with the key 'id'.
	 * @return array|WP_Error
	 */
	public static function recheck( $input ) {
		$request = new WP_REST_Request();
		$request->set_param( 'id', isset( $input['id'] ) ? (string) $input['id'] : '' );

		$response = CASCR_REST::recheck_test( $request );

		if ( is_wp_error( $response ) ) {
			return $response;
		}

		$data = $response->get_data();

		return array(
			'check'       => self::finding( $data['id'], $data['result'] ),
			'grade'       => $data['summary']['grade'],
			'grade_label' => $data['summary']['label'],
			'counts'      => $data['summary']['counts'],
		);
	}

	/**
	 * One finding in the shape the schema promises, items deliberately absent.
	 *
	 * @param string $id     Test identifier.
	 * @param array  $result Stored test or priority entry.
	 * @return array
	 */
	public static function finding( $id, $result ) {
		$test = CASCR_Registry::get( $id );

		return array(
			'id'       => $id,
			'label'    => $test ? $test['label'] : $id,
			'severity' => $test ? $test['severity'] : '',
			'status'   => $result['status'],
			'summary'  => $result['summary'],
			'fix'      => isset( $result['fix'] ) ? (string) $result['fix'] : '',
		);
	}
}
