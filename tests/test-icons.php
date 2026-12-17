<?php
/**
 * One icon per area and per check.
 *
 * @package CmsAdmins\SecurityCheck
 */

class Test_CASCR_Icons extends WP_UnitTestCase {

	public function tear_down() {
		remove_all_filters( 'cascr_registry' );
		CASCR_Registry::reset();
		parent::tear_down();
	}

	public function test_every_check_has_its_own_icon() {
		foreach ( CASCR_Registry::ids() as $id ) {
			$this->assertArrayHasKey( $id, CASCR_Icons::PATHS, $id );
		}
	}

	public function test_every_area_has_its_own_icon() {
		foreach ( array_keys( CASCR_Registry::categories() ) as $category ) {
			$this->assertArrayHasKey( 'category:' . $category, CASCR_Icons::PATHS, $category );
		}
	}

	public function test_a_check_added_by_filter_borrows_the_icon_of_its_area() {
		add_filter(
			'cascr_registry',
			function ( $tests ) {
				$tests['my_check'] = array(
					'label'    => 'Mine',
					'category' => CASCR_Registry::CATEGORY_NETWORK,
					'severity' => CASCR_Registry::SEVERITY_LOW,
					'weight'   => 1,
					'callback' => '__return_empty_array',
				);
				return $tests;
			}
		);
		CASCR_Registry::reset();

		$this->assertSame( CASCR_Icons::PATHS['category:network'], CASCR_Icons::path( 'my_check' ) );
	}

	public function test_the_printed_icon_is_decorative_svg_only() {
		ob_start();
		CASCR_Icons::render( 'wp_debug', 18 );
		$html = ob_get_clean();

		// wp_kses lowercases viewBox and newer WordPress sorts the attributes.
		$this->assertStringStartsWith( '<svg ', strtolower( $html ) );
		$this->assertStringContainsString( 'class="cascr-icon"', $html );
		$this->assertStringContainsString( 'viewbox="0 0 24 24"', strtolower( $html ) );
		$this->assertStringContainsString( 'aria-hidden="true"', $html );
		$this->assertStringContainsString( 'd="' . CASCR_Icons::PATHS['wp_debug'] . '"', $html );
	}

	public function test_the_client_gets_the_icon_of_every_check() {
		foreach ( CASCR_Registry::for_client() as $id => $test ) {
			$this->assertSame( CASCR_Icons::path( $id ), $test['icon'] );
		}
	}
}
