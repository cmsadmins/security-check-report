# CMS ADMINS Security Check Report

Read-only security audit for WordPress: 66 checks, a weighted A to F grade, a short list of what to fix first, and a prompt that hands the findings to your AI coding assistant.

- WordPress.org: https://wordpress.org/plugins/security-check-report/
- Author: [CMS ADMINS](https://www.cms-admins.de/), WordPress maintenance, hosting and security from Munich
- Security services: https://www.cms-admins.de/wordpress-sicherheit/
- WordPress maintenance: https://www.cms-admins.de/wordpress-wartung/
- Documentation: https://www.cms-admins.de/docs/

[![Security Check Report: a run in progress, watch the video](.github/media/video-preview.gif)](https://www.youtube.com/watch?v=yNK1Y0D8HBc)

[Watch the 74 second video on YouTube](https://www.youtube.com/watch?v=yNK1Y0D8HBc): a full run, the prompt for vibe coding and a walk through the report.

## What it does

- 66 checks across core and extensions, configuration, files and permissions, accounts, network and transport, and transparency, each with its own icon
- Weighted grading where one failing critical check cannot be hidden by passing minor ones
- A priority list of at most five items, derived deterministically from urgency and score
- A comparison with the previous run: newly failing, resolved, changed
- Muting with a content fingerprint, so an accepted finding returns as soon as it changes
- `inconclusive` as a real outcome, so a blocked request never becomes a finding
- Exports as text, JSON and CSV, plus `wp security-check run` and `wp security-check reportedip <allow|deny|status>`

One check, IP address reputation, asks ReportedIP (our own service) about the address of the server. It is off until it is allowed in the report or over WP-CLI and sends the IP address of the server and, in the user agent, the site address and the plugin version.

It changes nothing. The only write is a temporary file in the uploads folder for the PHP execution check, removed in the same request.

## Built with vibe coding?

Many sites are now built with an AI assistant such as Claude Code, Codex or Cursor. After a run the overview has a "Copy prompt" button next to the grade. The prompt carries every open finding with its fix, the most important first, and rules for working safely: back up first, fix the cause where it belongs, never edit core files, never mute a finding to improve the grade, check every fix again. Paths and plugin names are included so the assistant knows where to look. User names and the server address are left out, because the prompt leaves the site.

![The prompt for an AI coding assistant](.wordpress-org/screenshot-8.png)

### Abilities and MCP

The plugin registers four abilities for the Abilities API in WordPress 6.9 and newer. All of them are offered to the default server of the [WordPress MCP adapter](https://github.com/WordPress/mcp-adapter) (`meta.mcp.public`), so an assistant connected over MCP can drive the plugin on its own:

| Ability | What it does |
|---|---|
| `security-check-report/get-report` | Grade, counts, the five tasks and every open finding of the last full run. No raw items. Starts no scan. |
| `security-check-report/get-fix-prompt` | The same prompt as the button on the overview. |
| `security-check-report/run-checks` | Runs every check like `wp security-check run` and returns the new report. Needs the one-time agreement given on the plugin screen. |
| `security-check-report/recheck` | Runs one check again after a fix and returns its result and the grade. |

No ability can mute a finding. Every ability requires `manage_options`.

## Requirements

- WordPress 6.4 or newer (the abilities need 6.9)
- PHP 7.4 through 8.6

## Architecture

`security-check-report.php` is a bootstrap. Everything else lives in `includes/`:

| File | Responsibility |
|---|---|
| `class-cascr-registry.php` | The single source of truth for a check: id, label, category, severity, weight, callback |
| `class-cascr-icons.php` | One line icon per check and area; a check added by filter borrows the icon of its area |
| `class-cascr-result.php` | The four possible outcomes; checks never build the array themselves |
| `class-cascr-scoring.php` | Weighting, grade, deterministic prioritisation |
| `class-cascr-store.php` | Stored runs, diff, muting, drift baselines |
| `class-cascr-http.php` | Cached outbound requests, one fetch per URL per run |
| `class-cascr-runner.php` | Executes a check and applies the filters |
| `class-cascr-rest.php` | REST routes under `cascr/v1` |
| `class-cascr-prompt.php` | The fix prompt for AI coding assistants, without user names |
| `class-cascr-abilities.php` | The four abilities for the Abilities API and the MCP adapter |
| `class-cascr-admin.php`, `class-cascr-admin-dashboard.php` | Menu, assets, markup |
| `class-cascr-cli.php` | `wp security-check run` and `wp security-check reportedip` |
| `checks/class-cascr-checks-*.php` | The checks, grouped by topic |

Documentation lives in `config/docs.php`, keyed by the same identifier as the registry. A test enforces that both sides match.

### Adding a check

1. Add a method to the matching `CASCR_Checks_*` class that returns a `CASCR_Result`.
2. Register it in `CASCR_Registry`.
3. Add its documentation to `config/docs.php` under the same key.
4. Add its icon to `CASCR_Icons::PATHS` under the same key (24 pixel grid, 1.75 stroke).
5. Add a behaviour test that sets a state and asserts the verdict.

Third parties can use the `cascr_registry` and `cascr_test_result` filters instead.

## Development

```
composer install
composer phplint     # syntax check
composer lint        # PHPCS, WordPress Coding Standards
composer analyse     # PHPStan level 5
composer test        # PHPUnit
```

The test suite runs against single site and multisite. Multisite resolves registration and administrator rights through network options, so it gets its own CI job:

```
WP_MULTISITE=1 vendor/bin/phpunit
```

CI runs phplint on PHP 7.4 through 8.6, PHPUnit on six combinations, PHPCS, PHPStan and the WordPress.org Plugin Check. All of them block a release.

Releases are tagged `X.Y.Z` on `main`; a tag push deploys to the WordPress.org plugin directory via GitHub Actions.

## License

GPLv2 or later. See [LICENSE](LICENSE).
