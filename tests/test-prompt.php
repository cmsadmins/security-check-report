<?php
/**
 * The report as a prompt for an AI coding assistant.
 *
 * @package CmsAdmins\SecurityCheck
 */

class Test_CASCR_Prompt extends WP_UnitTestCase {

	public function tear_down() {
		foreach ( CASCR_Store::option_names() as $option ) {
			delete_option( $option );
		}

		parent::tear_down();
	}

	private function store_run() {
		$results = array();
		foreach ( CASCR_Registry::ids() as $id ) {
			$results[ $id ] = CASCR_Result::pass( 'ok' );
		}
		$results['wp_debug']       = CASCR_Result::fail( 'debug is on', 8, array( 'wp-content/debug.log' ), 'Set WP_DEBUG to false.' );
		$results['admin_username'] = CASCR_Result::fail( 'an account is called admin', 8, array( 'secret-admin' ), 'Rename it.' );

		CASCR_Runner::finish( $results );
	}

	public function test_the_server_address_stays_out() {
		$this->assertSame( array(), CASCR_Prompt::items( 'ip_reputation', CASCR_Result::fail( 'listed', 7, array( '8.8.4.4' ) ) ) );
	}

	public function test_before_the_first_run_there_is_no_prompt() {
		$this->assertSame( '', CASCR_Prompt::build() );
	}

	public function test_the_prompt_carries_findings_fixes_and_paths() {
		$this->store_run();

		$prompt = CASCR_Prompt::build();

		$this->assertStringContainsString( CASCR_Store::last_run()['grade'], $prompt );
		$this->assertStringContainsString( '[wp_debug]', $prompt );
		$this->assertStringContainsString( 'Set WP_DEBUG to false.', $prompt );
		$this->assertStringContainsString( 'wp-content/debug.log', $prompt );
		$this->assertStringContainsString( '[admin_username]', $prompt );
		$this->assertStringContainsString( CASCR_Prompt::MAINTENANCE_URL, $prompt );
	}

	public function test_user_names_stay_out_of_the_prompt() {
		$this->store_run();

		$this->assertStringNotContainsString( 'secret-admin', CASCR_Prompt::build() );
	}

	public function test_a_muted_finding_is_not_in_the_prompt() {
		$this->store_run();
		$run = CASCR_Store::last_run();

		$run['tests']['wp_debug']['ignored'] = true;

		$this->assertStringNotContainsString( '[wp_debug]', CASCR_Prompt::build( $run ) );
	}
}
