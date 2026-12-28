<?php
/**
 * The admin screen.
 *
 * @package CmsAdmins\SecurityCheck
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Menu entry, assets and markup for the report page.
 */
class CASCR_Admin {

	const SLUG      = 'security-check-report';
	const SCREEN_ID = 'toplevel_page_security-check-report';

	/**
	 * Registers the top level menu entry.
	 */
	public static function register_menu() {
		$title = CASCR_Nudges::menu_title( __( 'Security Check', 'security-check-report' ) );

		add_menu_page(
			__( 'Security Check Report', 'security-check-report' ),
			$title,
			'manage_options',
			self::SLUG,
			array( __CLASS__, 'render' ),
			'dashicons-shield',
			100
		);
	}

	/**
	 * Loads the stylesheet and the script on our screen only.
	 *
	 * @param string $hook Current admin page hook.
	 */
	public static function enqueue( $hook ) {
		if ( self::SCREEN_ID !== $hook ) {
			return;
		}

		wp_enqueue_script(
			'cascr-admin',
			CASCR_URL . 'assets/js/admin.js',
			array( 'wp-a11y' ),
			CASCR_VERSION,
			true
		);

		wp_enqueue_style(
			'cascr-admin',
			CASCR_URL . 'assets/css/admin.css',
			array(),
			CASCR_VERSION
		);

		wp_localize_script( 'cascr-admin', 'cascr', self::script_data() );
	}

	/**
	 * Everything the script needs, including every string it renders.
	 *
	 * The page itself is rendered in PHP, and every action that changes
	 * something reloads it. What is left here is the progress of a run and the
	 * three exports, which are built from the stored run in the browser.
	 *
	 * @return array
	 */
	private static function script_data() {
		$run = CASCR_Store::last_run();

		return array(
			'root'          => esc_url_raw( rest_url( CASCR_REST::NAMESPACE_V1 ) ),
			'nonce'         => wp_create_nonce( 'wp_rest' ),
			'concurrency'   => 3,
			'siteName'      => wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ),
			'siteUrl'       => home_url( '/' ),
			'tests'         => CASCR_Registry::for_client(),
			'categories'    => CASCR_Registry::categories(),
			// The exports read the run itself over the REST route, but the
			// to-do list is scored in PHP, so it travels with the page.
			'priorities'    => empty( $run['tests'] ) ? array() : CASCR_Scoring::priorities( $run['tests'] ),
			'grades'        => array(
				'A' => CASCR_Scoring::grade_label( 'A' ),
				'B' => CASCR_Scoring::grade_label( 'B' ),
				'C' => CASCR_Scoring::grade_label( 'C' ),
				'D' => CASCR_Scoring::grade_label( 'D' ),
				'F' => CASCR_Scoring::grade_label( 'F' ),
			),
			'severities'    => array(
				CASCR_Registry::SEVERITY_CRITICAL => self::severity_label( CASCR_Registry::SEVERITY_CRITICAL ),
				CASCR_Registry::SEVERITY_HIGH     => self::severity_label( CASCR_Registry::SEVERITY_HIGH ),
				CASCR_Registry::SEVERITY_MEDIUM   => self::severity_label( CASCR_Registry::SEVERITY_MEDIUM ),
				CASCR_Registry::SEVERITY_LOW      => self::severity_label( CASCR_Registry::SEVERITY_LOW ),
			),
			'i18n'          => array(
				/* translators: 1: number of the check being run, 2: total number of checks. */
				'progress'       => __( 'Check %1$d of %2$d', 'security-check-report' ),
				'error'          => __( 'This check could not be completed.', 'security-check-report' ),
				'statusPass'     => __( 'Passed', 'security-check-report' ),
				'statusWarn'     => __( 'Warning', 'security-check-report' ),
				'statusFail'     => __( 'Failed', 'security-check-report' ),
				'statusUnknown'  => __( 'Not determined', 'security-check-report' ),
				// Every export has to say so when a finding was sent away.
				// Without it a muted failure reads as an open one in the file
				// and the numbers above it stop adding up.
				'statusMuted'    => __( 'Muted', 'security-check-report' ),
				'riskScore'      => __( 'Risk score', 'security-check-report' ),
				'nextActions'    => __( 'Your to-do list', 'security-check-report' ),
				'recommendation' => __( 'What to do', 'security-check-report' ),
				'copied'         => __( 'The report was copied to the clipboard.', 'security-check-report' ),
				'copyFailed'     => __( 'The report could not be copied.', 'security-check-report' ),
				'promptCopied'   => __( 'The prompt was copied. Paste it into your AI assistant.', 'security-check-report' ),
				'promptFailed'   => __( 'The prompt could not be copied. Open it below and copy it by hand.', 'security-check-report' ),
				'reportTitle'    => __( 'Security Check Report', 'security-check-report' ),
				'generatedOn'    => __( 'Generated', 'security-check-report' ),
				'grade'          => __( 'Grade', 'security-check-report' ),
				'summary'        => __( 'Summary', 'security-check-report' ),
				'checks'         => __( 'Checks', 'security-check-report' ),
				// Kept as separate strings rather than one comma separated line,
				// so a comma in a translation cannot corrupt the CSV.
				'csvColumns'     => array(
					__( 'Check', 'security-check-report' ),
					__( 'Category', 'security-check-report' ),
					__( 'Severity', 'security-check-report' ),
					__( 'Status', 'security-check-report' ),
					__( 'Score', 'security-check-report' ),
					__( 'Result', 'security-check-report' ),
				),
				'taskChecking'   => __( 'Checking again', 'security-check-report' ),
				'scanWaiting'    => __( 'waiting', 'security-check-report' ),
				'scanDone'       => __( 'done', 'security-check-report' ),
				'scanSaving'     => __( 'All checks done. Saving the report.', 'security-check-report' ),
				'scanReady'      => __( 'Getting ready', 'security-check-report' ),
				/* translators: 1: number of checks, 2: number of areas. */
				'scanLoaded'     => __( '%1$d checks in %2$d areas loaded', 'security-check-report' ),
				'scanReadOnly'   => __( 'Read only, nothing on the site is changed', 'security-check-report' ),
				'scanGo'         => __( 'Starting with the core', 'security-check-report' ),
				'scanGrade'      => __( 'Your grade', 'security-check-report' ),
				/* translators: 1: checks of this area finished, 2: checks in this area. */
				'scanArea'       => __( '%1$d of %2$d', 'security-check-report' ),
			),
			'categoryIcons' => CASCR_Icons::categories(),
			'icons'         => array(
				'done'  => CASCR_Icons::path( 'shield' ),
				'check' => CASCR_Icons::path( 'check' ),
			),
		);
	}

	/**
	 * Renders the page.
	 *
	 * One screen, two views. Without a stored run there is nothing to show but
	 * the way in; with one the checklist takes over.
	 */
	public static function render() {
		$run = CASCR_Store::last_run();
		?>
		<div class="wrap cascr" id="cascr-app">

			<header class="cascr-header">
				<span class="cascr-header__logo"><?php CASCR_Icons::render( 'shield', 26 ); ?></span>
				<div class="cascr-header__text">
					<h1><?php esc_html_e( 'Security Check Report', 'security-check-report' ); ?></h1>
					<p class="cascr-header__subtitle">
						<?php
						printf(
							/* translators: %d: number of checks the plugin runs. */
							esc_html( _n( '%d check across your WordPress installation.', '%d checks across your WordPress installation.', count( CASCR_Registry::ids() ), 'security-check-report' ) ),
							count( CASCR_Registry::ids() )
						);
						?>
					</p>
				</div>
				<?php if ( ! empty( $run['tests'] ) ) : ?>
					<nav class="cascr-nav" aria-label="<?php esc_attr_e( 'Sections of the report', 'security-check-report' ); ?>">
						<a class="cascr-nav__link" href="#cascr-summary"><?php esc_html_e( 'Overview', 'security-check-report' ); ?></a>
						<a class="cascr-nav__link" href="#cascr-tasks"><?php esc_html_e( 'Tasks', 'security-check-report' ); ?></a>
						<a class="cascr-nav__link" href="#cascr-results"><?php esc_html_e( 'All checks', 'security-check-report' ); ?></a>
						<a class="cascr-nav__link" href="#cascr-docs"><?php esc_html_e( 'Documentation', 'security-check-report' ); ?></a>
					</nav>
				<?php endif; ?>
			</header>
			<?php // Admin notices land here instead of inside the header next to the logo. ?>
			<hr class="wp-header-end">

			<?php
			if ( empty( $run['tests'] ) ) {
				self::render_onboarding();
			} else {
				CASCR_Admin_Dashboard::render( $run );
			}
			?>

			<section class="cascr-docs" id="cascr-docs">
				<div class="cascr-docs__header">
					<h2><?php esc_html_e( 'What each check looks at', 'security-check-report' ); ?></h2>
				</div>

				<div class="cascr-search">
					<label class="screen-reader-text" for="cascr-doc-search"><?php esc_html_e( 'Search the checks', 'security-check-report' ); ?></label>
					<input
						type="search"
						id="cascr-doc-search"
						class="cascr-search__input"
						placeholder="<?php esc_attr_e( 'Search the checks', 'security-check-report' ); ?>"
						autocomplete="off"
					/>
					<span class="cascr-search__count" id="cascr-doc-count"><?php echo esc_html( (string) count( CASCR_Registry::ids() ) ); ?></span>
				</div>

				<p class="cascr-docs__empty" id="cascr-doc-empty" hidden><?php esc_html_e( 'No check matches that search.', 'security-check-report' ); ?></p>

				<?php self::render_documentation(); ?>
			</section>

			<footer class="cascr-footer">
				<a class="cascr-footer__brand" href="https://www.cms-admins.de/" target="_blank" rel="noopener noreferrer">CMS ADMINS</a>
				<span class="cascr-footer__sep">&middot;</span>
				<a href="https://www.cms-admins.de/wordpress-sicherheit/" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'WordPress security', 'security-check-report' ); ?></a>
				<span class="cascr-footer__sep">&middot;</span>
				<a href="https://www.cms-admins.de/docs/" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Documentation', 'security-check-report' ); ?></a>
				<span class="cascr-footer__sep">&middot;</span>
				<a href="https://github.com/cmsadmins/security-check-report/issues" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Report a false positive', 'security-check-report' ); ?></a>
				<span class="cascr-footer__sep">&middot;</span>
				<a href="https://wordpress.org/support/plugin/security-check-report/" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Support', 'security-check-report' ); ?></a>
				<span class="cascr-footer__sep">&middot;</span>
				<a href="https://wordpress.org/support/plugin/security-check-report/reviews/" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Write a review', 'security-check-report' ); ?></a>
			</footer>
		</div>
		<?php
	}

	/**
	 * The three steps somebody sees before their first run.
	 */
	private static function render_onboarding() {
		?>
		<ol class="cascr-steps">

			<li class="cascr-step is-current" id="cascr-step-1">
				<div class="cascr-step__head">
					<span class="cascr-step__num" aria-hidden="true">1</span>
					<div>
						<h2 class="cascr-step__title">
							<span class="screen-reader-text"><?php esc_html_e( 'Step 1:', 'security-check-report' ); ?></span>
							<?php esc_html_e( 'Start the check', 'security-check-report' ); ?>
						</h2>
						<p class="cascr-step__lead">
							<?php
							printf(
								/* translators: %d: number of checks the plugin runs. */
								esc_html__( '%d checks, about a minute. Nothing on your site is changed.', 'security-check-report' ),
								count( CASCR_Registry::ids() )
							);
							?>
						</p>
					</div>
				</div>

				<div class="cascr-step__body">
					<?php
					self::render_consent();
					self::render_launch( __( 'Start the security check', 'security-check-report' ) );
					self::render_progress();
					?>
				</div>
			</li>

			<li class="cascr-step is-upcoming" id="cascr-step-2">
				<div class="cascr-step__head">
					<span class="cascr-step__num" aria-hidden="true">2</span>
					<div>
						<h2 class="cascr-step__title">
							<span class="screen-reader-text"><?php esc_html_e( 'Step 2:', 'security-check-report' ); ?></span>
							<?php esc_html_e( 'Your result', 'security-check-report' ); ?>
						</h2>
						<p class="cascr-step__lead"><?php esc_html_e( 'A grade, what it means, and the short list to work through.', 'security-check-report' ); ?></p>
					</div>
				</div>

				<div class="cascr-step__body">
					<p class="cascr-waiting"><?php esc_html_e( 'Appears once the check has run.', 'security-check-report' ); ?></p>
				</div>
			</li>

			<li class="cascr-step is-upcoming" id="cascr-step-3">
				<div class="cascr-step__head">
					<span class="cascr-step__num" aria-hidden="true">3</span>
					<div>
						<h2 class="cascr-step__title">
							<span class="screen-reader-text"><?php esc_html_e( 'Step 3:', 'security-check-report' ); ?></span>
							<?php esc_html_e( 'Go through everything else', 'security-check-report' ); ?>
						</h2>
						<p class="cascr-step__lead"><?php esc_html_e( 'Every check with its detail, filterable, and the report to take away.', 'security-check-report' ); ?></p>
					</div>
				</div>

				<div class="cascr-step__body">
					<p class="cascr-waiting"><?php esc_html_e( 'Appears once the check has run.', 'security-check-report' ); ?></p>
				</div>
			</li>

		</ol>
		<?php
	}

	/**
	 * What the checks do to the site, asked once and said every time.
	 *
	 * The sentence stays on the page after the agreement has been given. Only
	 * the checkbox goes away, because asking the same question on every visit
	 * is not consent, it is a toll gate.
	 */
	public static function render_consent() {
		$text = __( 'These checks read the site, write one temporary file to the uploads folder and delete it again. The result is an assessment rather than a guarantee.', 'security-check-report' );

		if ( CASCR_Store::consent() ) {
			?>
			<p class="cascr-consent-note"><?php echo esc_html( $text ); ?></p>
			<?php
			return;
		}
		?>
		<label class="cascr-consent" for="cascr-consent">
			<input type="checkbox" id="cascr-consent" />
			<span><?php echo esc_html( $text ); ?> <?php esc_html_e( 'I understand.', 'security-check-report' ); ?></span>
		</label>
		<?php
	}

	/**
	 * The button that starts a full pass.
	 *
	 * @param string $label Button caption.
	 */
	public static function render_launch( $label ) {
		$ready = CASCR_Store::consent();
		?>
		<div class="cascr-launch">
			<button type="button" id="cascr-run" class="button button-primary button-hero cascr-launch__button" <?php disabled( ! $ready ); ?>>
				<?php echo esc_html( $label ); ?>
			</button>
			<p class="cascr-launch__hint" id="cascr-launch-hint" <?php echo $ready ? 'hidden' : ''; ?>>
				<?php esc_html_e( 'Tick the box above to start.', 'security-check-report' ); ?>
			</p>
		</div>
		<?php
	}

	/**
	 * What the run shows while it works.
	 *
	 * The label and the bar carry the progress for screen readers. Everything
	 * else is the picture of the same thing: the icon of the check that just
	 * ran, the areas, the last results and a tile per check. The browser fills
	 * it from the run, the markup only holds the frame.
	 */
	public static function render_progress() {
		?>
		<div class="cascr-progress" id="cascr-progress" hidden>
			<div class="cascr-scan" aria-hidden="true">
				<ol class="cascr-scan__areas" id="cascr-scan-areas">
					<?php foreach ( CASCR_Registry::categories() as $category => $label ) : ?>
						<li class="cascr-scan__area" data-cascr-area="<?php echo esc_attr( $category ); ?>">
							<span class="cascr-scan__area-icon"><?php CASCR_Icons::render( 'category:' . $category, 18 ); ?></span>
							<span class="cascr-scan__area-text">
								<span class="cascr-scan__area-label"><?php echo esc_html( $label ); ?></span>
								<span class="cascr-scan__area-state"></span>
							</span>
						</li>
					<?php endforeach; ?>
				</ol>

				<div class="cascr-scan__body">
					<div class="cascr-scan__stage">
						<span class="cascr-scan__disc" id="cascr-scan-disc"><?php CASCR_Icons::render( 'shield', 52 ); ?></span>
						<span class="cascr-scan__area-name" id="cascr-scan-area"></span>
						<span class="cascr-scan__test" id="cascr-scan-test"></span>
						<ul class="cascr-scan__warmup" id="cascr-scan-warmup" hidden></ul>
					</div>
					<ul class="cascr-scan__feed" id="cascr-scan-feed"></ul>
				</div>

				<div class="cascr-scan__strip" id="cascr-scan-strip"></div>
			</div>

			<div class="cascr-progress__row">
				<span class="cascr-progress__spinner" aria-hidden="true"></span>
				<span class="cascr-progress__label" id="cascr-progress-label" aria-live="polite"></span>
			</div>
			<div class="cascr-progress__track" role="progressbar" aria-labelledby="cascr-progress-label" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0">
				<div class="cascr-progress__bar" id="cascr-progress-bar"></div>
			</div>
		</div>
		<?php
	}

	/**
	 * Every check of the stored run, grouped and filterable.
	 *
	 * @param array $run The stored run.
	 */
	public static function render_results( $run ) {
		$tests      = CASCR_Registry::all();
		$categories = CASCR_Registry::categories();
		$counts     = array(
			'all'          => 0,
			'fail'         => 0,
			'warn'         => 0,
			'pass'         => 0,
			'inconclusive' => 0,
			'ignored'      => 0,
		);

		foreach ( $run['tests'] as $id => $test ) {
			if ( ! isset( $tests[ $id ] ) ) {
				continue;
			}

			++$counts['all'];

			$key = empty( $test['ignored'] ) ? $test['status'] : 'ignored';

			if ( isset( $counts[ $key ] ) ) {
				++$counts[ $key ];
			}
		}

		$filters = array(
			'all'          => __( 'All', 'security-check-report' ),
			'fail'         => __( 'Failed', 'security-check-report' ),
			'warn'         => __( 'Warning', 'security-check-report' ),
			'pass'         => __( 'Passed', 'security-check-report' ),
			'inconclusive' => __( 'Not determined', 'security-check-report' ),
			'ignored'      => __( 'Muted', 'security-check-report' ),
		);
		?>
		<section class="cascr-results" id="cascr-results">
			<h2 class="cascr-section__title"><?php esc_html_e( 'All checks', 'security-check-report' ); ?></h2>

			<div class="cascr-filters" id="cascr-filters">
				<?php
				// Empty chips stay in the document rather than being left out:
				// muting a finding has to be able to reveal one without the
				// browser rebuilding the bar.
				foreach ( $filters as $value => $label ) {
					?>
					<button
						type="button"
						class="cascr-filter<?php echo 'all' === $value ? ' is-active' : ''; ?>"
						data-cascr-filter="<?php echo esc_attr( $value ); ?>"
						aria-pressed="<?php echo 'all' === $value ? 'true' : 'false'; ?>"
						<?php echo 'all' !== $value && 0 === $counts[ $value ] ? 'hidden' : ''; ?>
					><?php echo esc_html( sprintf( '%1$s (%2$d)', $label, $counts[ $value ] ) ); ?></button>
					<?php
				}
				?>
			</div>

			<div class="cascr-results__list">
				<?php
				foreach ( $categories as $category => $title ) {
					$ids = array();

					foreach ( $run['tests'] as $id => $test ) {
						if ( isset( $tests[ $id ] ) && $tests[ $id ]['category'] === $category ) {
							$ids[] = $id;
						}
					}

					if ( empty( $ids ) ) {
						continue;
					}
					?>
					<div class="cascr-results__group" data-cascr-group="<?php echo esc_attr( $category ); ?>">
						<h3 class="cascr-results__group-title"><?php echo esc_html( $title ); ?></h3>
						<?php
						foreach ( $ids as $id ) {
							self::render_result_row( $id, $tests[ $id ], $run['tests'][ $id ] );
						}
						?>
					</div>
					<?php
				}
				?>
			</div>

			<p class="cascr-empty" id="cascr-results-empty" hidden><?php esc_html_e( 'No check matches that filter.', 'security-check-report' ); ?></p>
		</section>
		<?php
	}

	/**
	 * One row of the full list.
	 *
	 * @param string $id   Test identifier.
	 * @param array  $test Registry entry.
	 * @param array  $data Stored result.
	 */
	private static function render_result_row( $id, $test, $data ) {
		$muted  = ! empty( $data['ignored'] );
		$status = $muted ? 'ignored' : $data['status'];
		$items  = isset( $data['items'] ) && is_array( $data['items'] ) ? $data['items'] : array();
		$fix    = isset( $data['fix'] ) ? $data['fix'] : '';
		$link   = isset( $data['link'] ) && ! empty( $data['link']['url'] ) ? $data['link'] : array();
		?>
		<details
			class="cascr-result cascr-result--<?php echo esc_attr( $status ); ?>"
			id="cascr-result-<?php echo esc_attr( $id ); ?>"
			data-cascr-row="<?php echo esc_attr( $id ); ?>"
			data-cascr-status="<?php echo esc_attr( $status ); ?>"
		>
			<summary class="cascr-result__summary">
				<span class="cascr-status cascr-status--<?php echo esc_attr( $status ); ?>">
					<?php
					echo esc_html(
						$muted
							/* translators: %s: status the muted check had, for example Failed. */
							? sprintf( __( 'Muted, was %s', 'security-check-report' ), self::status_label( $data['status'] ) )
							: self::status_label( $data['status'] )
					);
					?>
				</span>
				<span class="cascr-result__icon"><?php CASCR_Icons::render( $id, 18 ); ?></span>
				<span class="cascr-result__label" id="cascr-label-<?php echo esc_attr( $id ); ?>"><?php echo esc_html( $test['label'] ); ?></span>
				<span class="cascr-result__text"><?php echo esc_html( $data['summary'] ); ?></span>
			</summary>

			<div class="cascr-result__body">
				<?php if ( ! empty( $items ) ) : ?>
					<h4 class="cascr-result__heading"><?php esc_html_e( 'Details', 'security-check-report' ); ?></h4>
					<ul class="cascr-result__items">
						<?php foreach ( $items as $item ) : ?>
							<li><?php echo esc_html( $item ); ?></li>
						<?php endforeach; ?>
					</ul>
				<?php endif; ?>

				<?php if ( '' !== $fix ) : ?>
					<h4 class="cascr-result__heading"><?php esc_html_e( 'What to do', 'security-check-report' ); ?></h4>
					<p class="cascr-result__fix"><?php echo esc_html( $fix ); ?></p>
				<?php endif; ?>

				<?php if ( ! empty( $link ) ) : ?>
					<a class="cascr-result__helper" href="<?php echo esc_url( $link['url'] ); ?>" target="_blank" rel="noopener noreferrer">
						<?php echo esc_html( $link['label'] ); ?>
					</a>
				<?php endif; ?>

				<?php if ( 'ip_reputation' === $id ) : ?>
					<?php self::render_lookup_consent(); ?>
				<?php endif; ?>

				<div class="cascr-result__actions">
					<a class="cascr-result__link" href="#cascr-doc-<?php echo esc_attr( $id ); ?>" data-cascr-doc="<?php echo esc_attr( $id ); ?>" aria-describedby="cascr-label-<?php echo esc_attr( $id ); ?>">
						<?php esc_html_e( 'Read more about this check', 'security-check-report' ); ?>
					</a>
					<?php if ( $muted ) : ?>
						<button type="button" class="button button-link cascr-result__mute" data-cascr-mute="<?php echo esc_attr( $id ); ?>" aria-describedby="cascr-label-<?php echo esc_attr( $id ); ?>">
							<?php esc_html_e( 'Unmute', 'security-check-report' ); ?>
						</button>
						<span class="cascr-result__muted-note"><?php echo esc_html( self::mute_note( $id ) ); ?></span>
					<?php else : ?>
						<details class="cascr-result__mute">
							<summary aria-describedby="cascr-label-<?php echo esc_attr( $id ); ?>"><?php esc_html_e( 'Mute this finding', 'security-check-report' ); ?></summary>
							<div class="cascr-result__mute-form">
								<label>
									<?php esc_html_e( 'Until', 'security-check-report' ); ?>
									<select data-cascr-mute-days>
										<option value="0"><?php esc_html_e( 'the finding changes', 'security-check-report' ); ?></option>
										<option value="30"><?php esc_html_e( 'it changes, 30 days at most', 'security-check-report' ); ?></option>
										<option value="90"><?php esc_html_e( 'it changes, 90 days at most', 'security-check-report' ); ?></option>
									</select>
								</label>
								<label>
									<?php esc_html_e( 'Reason (optional)', 'security-check-report' ); ?>
									<input type="text" maxlength="200" data-cascr-mute-reason>
								</label>
								<button type="button" class="button" data-cascr-mute="<?php echo esc_attr( $id ); ?>" aria-describedby="cascr-label-<?php echo esc_attr( $id ); ?>">
									<?php esc_html_e( 'Mute', 'security-check-report' ); ?>
								</button>
							</div>
						</details>
					<?php endif; ?>
				</div>
			</div>
		</details>
		<?php
	}

	/**
	 * The permission for the one check that asks a service outside WordPress.org.
	 */
	private static function render_lookup_consent() {
		$allowed = CASCR_Store::lookup_consent();
		?>
		<div class="cascr-result__lookup">
			<p id="cascr-lookup-note">
				<?php
				echo $allowed
					? esc_html__( 'You allowed this. Every run sends the IP address of this server, the web address of your site and the version of the plugin to reportedip.com, our own service.', 'security-check-report' )
					: esc_html__( 'If you allow this, every run sends the IP address of this server, the web address of your site and the version of the plugin to reportedip.com, our own service.', 'security-check-report' );
				?>
				<a href="https://reportedip.com/datenschutzerklaerung/" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Privacy policy', 'security-check-report' ); ?></a>,
				<a href="https://reportedip.com/nutzungsbedingungen/" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Terms of use', 'security-check-report' ); ?></a>
			</p>
			<button type="button" class="button" data-cascr-lookup="<?php echo $allowed ? '0' : '1'; ?>" aria-describedby="cascr-lookup-note">
				<?php $allowed ? esc_html_e( 'Withdraw permission', 'security-check-report' ) : esc_html_e( 'Allow and check now', 'security-check-report' ); ?>
			</button>
		</div>
		<?php
	}

	/**
	 * How long a muted finding stays quiet, and why it was muted.
	 *
	 * @param string $id Test identifier.
	 * @return string
	 */
	private static function mute_note( $id ) {
		$ignored = CASCR_Store::ignored();
		$entry   = isset( $ignored[ $id ] ) ? $ignored[ $id ] : array();

		$note = empty( $entry['until'] )
			? __( 'Muted until the finding changes.', 'security-check-report' )
			: sprintf(
				/* translators: %s: date. */
				__( 'Muted until the finding changes, but no longer than %s.', 'security-check-report' ),
				wp_date( get_option( 'date_format' ), $entry['until'] )
			);

		if ( ! empty( $entry['reason'] ) ) {
			/* translators: %s: reason the site owner entered. */
			$note .= ' ' . sprintf( __( 'Reason: %s', 'security-check-report' ), $entry['reason'] );
		}

		return $note;
	}

	/**
	 * The buttons that take the report off the screen.
	 */
	public static function render_export() {
		$buttons = array(
			'text' => __( 'Download as text', 'security-check-report' ),
			'json' => __( 'Download as JSON', 'security-check-report' ),
			'csv'  => __( 'Download as CSV', 'security-check-report' ),
			'copy' => __( 'Copy report', 'security-check-report' ),
		);
		?>
		<section class="cascr-export-section" id="cascr-export">
			<h2 class="cascr-section__title"><?php esc_html_e( 'Take the report with you', 'security-check-report' ); ?></h2>
			<div class="cascr-export__row">
				<?php foreach ( $buttons as $format => $label ) : ?>
					<button type="button" class="button" data-cascr-export="<?php echo esc_attr( $format ); ?>">
						<?php echo esc_html( $label ); ?>
					</button>
				<?php endforeach; ?>
			</div>
		</section>
		<?php
	}

	/**
	 * Renders the documentation, grouped the same way the results are.
	 */
	private static function render_documentation() {
		$tests      = CASCR_Registry::all();
		$categories = CASCR_Registry::categories();

		foreach ( $categories as $category => $title ) {
			$in_category = array_filter(
				$tests,
				function ( $test ) use ( $category ) {
					return $test['category'] === $category;
				}
			);

			if ( empty( $in_category ) ) {
				continue;
			}
			?>
			<div class="cascr-docs__group" data-category="<?php echo esc_attr( $category ); ?>">
				<h3 class="cascr-docs__group-title"><?php CASCR_Icons::render( 'category:' . $category, 18 ); ?><?php echo esc_html( $title ); ?></h3>
				<?php foreach ( $in_category as $id => $test ) : ?>
					<details class="cascr-doc" id="cascr-doc-<?php echo esc_attr( $id ); ?>"
						data-search="<?php echo esc_attr( strtolower( $test['label'] . ' ' . wp_strip_all_tags( CASCR_Registry::doc( $id ) ) ) ); ?>">
						<summary class="cascr-doc__summary">
							<span class="cascr-doc__icon"><?php CASCR_Icons::render( $id, 18 ); ?></span>
							<span class="cascr-doc__title"><?php echo esc_html( $test['label'] ); ?></span>
							<span class="cascr-badge cascr-badge--<?php echo esc_attr( $test['severity'] ); ?>">
								<?php echo esc_html( self::severity_label( $test['severity'] ) ); ?>
							</span>
						</summary>
						<div class="cascr-doc__body"><?php echo wp_kses_post( CASCR_Registry::doc( $id ) ); ?></div>
					</details>
				<?php endforeach; ?>
			</div>
			<?php
		}
	}

	/**
	 * Translated label for a severity level.
	 *
	 * @param string $severity Severity slug.
	 * @return string
	 */
	public static function severity_label( $severity ) {
		$labels = array(
			CASCR_Registry::SEVERITY_CRITICAL => __( 'Critical', 'security-check-report' ),
			CASCR_Registry::SEVERITY_HIGH     => __( 'High', 'security-check-report' ),
			CASCR_Registry::SEVERITY_MEDIUM   => __( 'Medium', 'security-check-report' ),
			CASCR_Registry::SEVERITY_LOW      => __( 'Low', 'security-check-report' ),
		);

		return isset( $labels[ $severity ] ) ? $labels[ $severity ] : $severity;
	}

	/**
	 * Translated label for a result status.
	 *
	 * @param string $status One of the CASCR_Result STATUS_* values.
	 * @return string
	 */
	public static function status_label( $status ) {
		$labels = array(
			CASCR_Result::STATUS_PASS         => __( 'Passed', 'security-check-report' ),
			CASCR_Result::STATUS_WARN         => __( 'Warning', 'security-check-report' ),
			CASCR_Result::STATUS_FAIL         => __( 'Failed', 'security-check-report' ),
			CASCR_Result::STATUS_INCONCLUSIVE => __( 'Not determined', 'security-check-report' ),
		);

		return isset( $labels[ $status ] ) ? $labels[ $status ] : $status;
	}
}
