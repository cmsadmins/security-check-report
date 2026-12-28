=== CMS ADMINS Security Check Report: Site Audit & Hardening Checklist ===
Contributors: contexlabs
Donate link: https://www.cms-admins.de/
Tags: security audit, hardening, php2shell, audit, vibe coding
Requires at least: 6.4
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 2.5.8
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Read-only security audit with an A to F grade: checks hardening, PHP version, security headers, file permissions, admin accounts and PHP2Shell.

== Description ==

Security Check Report looks at 66 aspects of a WordPress installation and turns the findings into a graded report. It changes no setting, no file and no account. It stores its own results in the database, and it writes one temporary file in the uploads folder that is deleted again in the same request.

The report opens with the five things worth doing first, not with a table of 66 rows. Every finding says what was found, why it matters and what to do about it.

https://www.youtube.com/watch?v=yNK1Y0D8HBc

= What you get =

* A weighted grade from A to F, where one failing critical check cannot be hidden by fifty passing minor ones
* A checklist of five tasks at a time, derived from urgency and score rather than from guesswork, with the next one moving up when you finish one
* A button per task that re-runs that single check, so you see the result of a fix in seconds
* A history of the last 24 runs, with the very first one kept for good, so the starting point stays visible
* A comparison with the previous run, right under the grade: how many findings are new, how many were resolved and whether the grade moved
* The shortest way to the next grade: how many tasks it takes and which ones, worked out from the same scoring as the grade itself
* Milestones with the date you reached them, such as the first grade A or 25 findings resolved, and a count of the months in a row with a full run. Muting a finding never counts towards any of them
* Muting that remembers what a finding said, so an accepted finding comes back the moment it actually changes
* "Not determined" as a real outcome, so a blocked request is never reported as a problem and never moves the grade
* A count on the menu entry, a widget on the dashboard home, the grade in Tools, Site Health, and a reminder once the last run is more than 30 days old
* Exports as plain text, JSON and CSV
* A WP-CLI command that produces the same grade as the screen
* An explanation of every check, searchable, right on the page

= How it works =

From the second run onwards the page no longer opens on the start button but on an overview: the grade, a line saying where the site stood on the first run and where it stands today, one bar per recorded run, five tasks to work through, what is still open, and what has been resolved and when.

There is no Pro version, no licence key, no account and no usage tracking. The plugin contacts api.wordpress.org and your own site. One further check asks ReportedIP, our own service, about the address of your server. It is off until you allow it. One check notes whether a maintenance plugin is active and, if none is, recommends the maintenance service of CMS ADMINS in one line that never affects the grade. Before a release the checks run against real sites, and a finding that turns out to be wrong is fixed as a bug: 2.4.0 alone removed seven false alarms.

Each task has a button that runs that one check again and answers within seconds, so a fix is confirmed while you are still on the screen instead of at the next full pass. A single re-check writes no point into the history, and the page says as much, because a grade pieced together from several passes is not a grade measured in one.

= Built with vibe coding? Let your AI assistant fix the findings =

Many sites are now built with vibe coding: an AI assistant such as Claude Code, Codex or Cursor writes the theme, the plugins and the configuration. After a run the overview offers a ready-made prompt for exactly that assistant. Copy it, paste it into the tool you build with, and it gets every open finding with the recommended fix, the most important first, plus rules for working safely: back up first, never touch core files, check every fix again. Paths and plugin names are included so the assistant knows where to look. User names are left out, because the prompt leaves your site.

If your assistant reaches the site through the WordPress MCP adapter, it can do the rest on its own: read the report, fetch the prompt, run all checks and re-check a single finding after a fix. See the FAQ for the abilities.

= PHP security release of 17 December 2026, PHP2Shell and the November release =

PHP2Shell is the name for two critical flaws in the PHP core that let an attacker run code on the server with a single request and no login. The PHP team released the fixes on 21 October 2026, and attacks started the same day. On 19 November 2026 a second release closed 18 further flaws, seven of them critical, among them CVE-2026-129289 in PHP-FPM. On 17 December 2026 the PHP team followed with a third release rated critical for every supported branch from PHP 8.2 to PHP 8.6. No WordPress plugin can patch PHP itself, but this one tells you within seconds whether your server still needs an update.

The check reads the PHP version your site actually runs on and answers in plain words:

* **Green:** PHP 8.6.1, 8.5.14, 8.4.29, 8.3.38, 8.2.37 or newer. All three releases are in place. The patched packages of Ubuntu 22.04, 24.04 and 26.04 are green too, recognised by the revision in the package database of the server.
* **Orange:** the version misses the December release, the November release or the PHP2Shell fix, or neither can be read from the version number. Update PHP, or have your host confirm the backport. Red Hat, Plesk and cPanel often keep the old number after patching, so orange is a question to your host, not a verdict.

The result also lists the PHP settings the November advisories name as preconditions, such as session.upload_progress.enabled, so you can set the interim measures while you wait for the package.

= NGINX2Root check (CVE-2026-123007 and four more) =

On 18 November 2026 nginx 1.31.9 and 1.30.7 closed ten flaws, five of them known as NGINX2Root. The one with the widest reach affects every nginx with HTTP/2 since 2015. The check reads the nginx version the web server hands to PHP, or the Server header of your own front page when nginx sits in front of Apache, and says whether it is 1.31.9 or 1.30.7 or newer. Debian, Ubuntu and Red Hat packages keep their old number after a backport, so those are orange with the advisory to compare against, never red. A site without nginx is reported as such and does not move the grade.

Start a run on the Security Check screen or with `wp security-check run`. Both checks send nothing anywhere and only look at the running software.

= What it checks =

**Core, plugins and themes.** WordPress version, PHP version against the published end-of-life dates, whether PHP carries the fixes for PHP2Shell (CVE-2026-109618 and CVE-2026-109619) and for the security releases of 19 November and 17 December 2026, whether nginx carries the fixes for NGINX2Root (CVE-2026-123007 and four more), automatic core updates, core file integrity against the official checksums, files in the core directories that are not part of WordPress, pending plugin and theme updates, unused plugins and themes, plugins that look abandoned, plugins whose listing was closed, plugins whose author changed, must-use plugins and drop-ins, other WordPress installations sitting next to this one.

**Configuration.** Debug mode, debug log exposure, the theme and plugin editor, installing code from the dashboard, authentication keys and salts, table prefix, database user privileges, whether the scheduler actually runs, autoloaded options size, injected content in the options table, backups, whether a maintenance or site management plugin is active, login protection, password policy.

**Files and permissions.** Permissions on wp-config.php, the uploads folder and the core directories, world-writable paths, executable files among the media, whether the server runs PHP from the uploads folder, configuration and backup files that the server hands out, readable .git, .svn and .hg folders, database dumps in the web root, leftovers from interrupted updates, directory listing.

**Accounts and access.** Guessable passwords, predictable administrator names, how many accounts hold administrator rights and which have gone dormant, roles below administrator holding capabilities they should not have, open registration and the role it hands out, two-factor coverage per administrator, the application password inventory including when each was last used and from where.

**Network and transport.** HTTPS and the redirect from http, TLS certificate expiry and negotiated protocol, the security headers and their quality rather than their mere presence, cookie attributes, CORS, exposed software versions, legacy discovery tags, security.txt, XML-RPC, user enumeration, REST routes that accept writes without checking permissions, whether the client address can be faked through forwarded headers and, if you allow it, whether attacks from the address of your server have been reported to ReportedIP.

**Transparency and disclosure.** Whether AI-generated content carries a machine-readable label and whether visitors are told when they are talking to an AI system, which Article 50 of the EU AI Act has asked for since 2 August 2026. The disclosure plugins in the directory are recognised by their folder and by the settings they write, so a plugin that was installed and never set up is not mistaken for an answer. A site that publishes no AI output has nothing to label, so this one only ever warns and barely moves the grade.

= What it is not =

* Not a firewall. It blocks nothing and intercepts no requests.
* Not a malware scanner. It compares core files against the official checksums and looks for injected content in the options table, but it does not hunt for signatures in plugin or theme code, and it removes nothing.
* Not a vulnerability database. It reports that a plugin is outdated, abandoned or delisted; it does not look up individual CVEs. The exceptions are PHP2Shell, the PHP releases of 19 November and 17 December 2026 and NGINX2Root, because they hit the server under every site at once.
* Not an auto-fixer. Every finding comes with instructions, and you carry them out.
* Not a monitor. Nothing runs in the background, nothing is scheduled, no mail is sent. A check runs when you start it.

= Data and connections =

The plugin talks to `api.wordpress.org` and to your own site. If you allow it, one check also sends the IP address of your server and the web address of your site to `reportedip.com`, our own service. There is no telemetry. See the questions below for exactly which endpoints and what is stored locally.

= Who builds it =

[CMS ADMINS](https://www.cms-admins.de/) maintains, hosts and secures WordPress and Drupal sites from Munich. This plugin is the checklist we run ourselves, packaged up. It is free, it stays free, and it works the same whether or not you ever talk to us.

* [What we do about WordPress security](https://www.cms-admins.de/wordpress-sicherheit/)
* [Documentation and guides](https://www.cms-admins.de/docs/)
* [Source code and issues on GitHub](https://github.com/cmsadmins/security-check-report)

== Installation ==

1. Install the plugin from the WordPress plugin directory, or upload the folder to `/wp-content/plugins/security-check-report`.
2. Activate it on the Plugins screen.
3. Open "Security Check" in the admin menu and start a run.

The plugin needs PHP 7.4 or newer and WordPress 6.4 or newer. Running the checks requires the `manage_options` capability, so on a normal site that means an administrator.

== Frequently Asked Questions ==

= Is my server affected by the PHP security release of 17 December 2026? =

The PHP team released fixes rated critical for every supported branch on 17 December 2026: PHP 8.6.1, 8.5.14, 8.4.29, 8.3.38 and 8.2.37. For PHP 8.2 it is one of the last releases, the branch reaches its end of life on 31 December 2026. The PHP2Shell check reads the version your site runs on and is green only from these versions on. A server that has the November release but not the December one gets a smaller warning with the version to update to. It closes 15 flaws, five of them critical, among them CVE-2026-151070 in the MySQL driver and CVE-2026-150630 and CVE-2026-151113 in the Apache module. The patched packages of Ubuntu 22.04, 24.04 and 26.04 are recognised by their revision (USN-9888-1). Debian and Red Hat packages keep their old number after a backport, so for those the check stays orange until your host confirms the fix.

= Is my server affected by PHP2Shell (CVE-2026-109618, CVE-2026-109619) or the PHP release of 19 November 2026? =

PHP2Shell is the name for two critical flaws in the PHP core, rated CVSS 9.2. A single request without a login can run code on the server, on PHP-FPM, mod_php, php-cgi, FrankenPHP and LiteSpeed alike. The PHP team published the fixes on 21 October 2026. On 19 November 2026 it closed 18 further flaws, seven of them critical, the worst of them (CVE-2026-129289) in PHP-FPM behind a web server that reuses FastCGI connections. You need PHP 8.5.13, 8.4.28, 8.3.37 or 8.2.36 or newer. PHP 8.1 and older get no official release, only backports from some distributions and vendors.

The check reads the PHP version the site actually runs on and says one of three things:

* **Green:** all fixes up to December 2026 are proven. That is the case for PHP 8.6.1, 8.5.14, 8.4.29, 8.3.38 and 8.2.37 or newer within each branch, and for the patched packages of Ubuntu 22.04, 24.04 and 26.04.
* **Orange, smaller:** the PHP2Shell fix is proven, the November or December release is not. Update to the next patch level, or have your host confirm the backport.
* **Orange:** neither fix can be proven from the version number. Red Hat, Plesk, cPanel and self-built packages often keep the old number after a backport, so an orange result means "update, or have your host confirm the backport", not "you have been hacked".

The check never shows red, because a version number alone cannot prove that a server is vulnerable. After an update, restart PHP-FPM or the web server and run the check again. Fixed versions and the status per distribution: [PHP security release of 19 November 2026 (German)](https://www.cms-admins.de/news/php-sicherheitsupdate-november-2026/) and [PHP2Shell: critical PHP flaws CVE-2026-109618/109619 (German)](https://www.cms-admins.de/news/php2shell-kritische-php-sicherheitsluecken-cve-2026-109618/).

= Is my server affected by NGINX2Root (CVE-2026-123007)? =

NGINX2Root is the name for five flaws in the nginx web server, closed on 18 November 2026 in nginx 1.31.9 and 1.30.7. The one with the widest reach, CVE-2026-123007, affects every nginx with HTTP/2 enabled since version 1.9.5 and can lead to code execution without a login. Nothing inside WordPress can see or stop it, only an nginx update does.

The check reads the nginx version the web server hands to PHP, or the Server header of your own front page when nginx sits in front of Apache:

* **Green:** nginx 1.31.9, 1.30.7 or newer.
* **Orange:** an nginx.org build below those versions, or a distribution build such as 1.26.3 or 1.24.0, whose package may or may not carry the backport. Compare the full package version with the advisory of your distribution (Debian DSA-6642-1 and DLA-4918-1, Ubuntu USN-9159-1, AlmaLinux ALSA-2026:A025 and A024) or ask your host.
* **Neutral:** no nginx in front of this site as far as the site can see, or nginx without a version number. Neither moves the grade.

After an update, restart nginx rather than reloading it, because a reload keeps the old binary running. Status per distribution: [NGINX2Root: nginx flaws, check and patch (German)](https://www.cms-admins.de/news/nginx2root-nginx-sicherheitsluecke/).

= Does the plugin change anything on my site? =

No. Every check reads state and reports on it.

There is one exception, and it is deliberate. To find out whether your server would execute a PHP file dropped into the uploads folder, the plugin has to try. It writes one file with a random name, requests it once over HTTP and deletes it in the same request. A shutdown handler removes the file even if PHP dies in between, and anything left behind by an earlier interrupted run is cleaned up before the next one starts.

= Does it send data anywhere? =

To `api.wordpress.org`, to the same endpoints WordPress itself uses for its update checks:

* `https://api.wordpress.org/core/version-check/1.7/`, read from the update information WordPress already holds, to learn the current WordPress version. The plugin never asks this endpoint itself.
* `https://api.wordpress.org/plugins/update-check/1.1/` and `https://api.wordpress.org/themes/update-check/1.1/` for pending updates, likewise read from what WordPress already holds
* `https://api.wordpress.org/plugins/info/1.2/` to see whether a plugin listing is still open and when it was last released. This is the one endpoint the plugin requests directly rather than through `plugins_api()`, because a closed listing is served as an HTTP 404 that `plugins_api()` turns into an error, which loses the very flag the check needs. The answer is cached for twelve hours.
* `https://api.wordpress.org/core/checksums/1.0/` for the official core file hashes

WordPress.org [privacy policy](https://wordpress.org/about/privacy/) and [terms of service](https://wordpress.org/about/terms-of-service/).

One check asks ReportedIP, a service we run ourselves, and only after you have allowed it, in the row "IP address reputation" of the report or with `wp security-check reportedip allow`:

* `https://reportedip.com/wp-json/reportedip/v2/check-public` to see whether attacks from the address of your server have been reported. Every run sends the public IP address of the server and, in the user agent, the web address of your site and the version of the plugin, so that the service can see where the request comes from. As with any request, the service also sees the address the request comes from, and it counts requests per address, because 100 a day are free. You can withdraw the permission in the same row or with `wp security-check reportedip deny`, and from then on nothing is sent.

ReportedIP [privacy policy](https://reportedip.com/datenschutzerklaerung/) and [terms of use](https://reportedip.com/nutzungsbedingungen/).

The remaining requests go to your own site, because several checks can only be answered from the outside: whether a file such as security.txt is served, whether a header is sent, whether a directory is listed. There is no telemetry, and apart from the question to ReportedIP that you have to allow, nothing reaches the plugin author.

One of those requests to your own site does not use the WordPress HTTP API. The certificate check opens a plain TLS connection to your own host name on port 443 to read the expiry date, because the HTTP API does not hand the certificate back. The target is still your own site and nothing leaves it, but `WP_HTTP_BLOCK_EXTERNAL` and the `pre_http_request` and `http_request_args` filters do not apply to that one connection.

= What does the plugin store? =

A handful of options in your database, all removed when you delete the plugin:

* the last run and the one before it, so the report can show what changed
* the history of the last 24 runs, each one holding the date, the grade, the risk score and a single character per check, which is what the progress display reads
* which findings you have muted, together with a fingerprint of what they said, the time limit and the reason if you entered one
* a baseline recorded on the first run, holding plugin authors, role definitions and the list of must-use plugins and drop-ins, so later runs can spot changes
* the number of failing checks from the last run, so the count on the menu entry does not have to load a whole run on every admin page
* the moment you agreed to the run, so you are not asked again on every visit
* the moment you allowed the question to ReportedIP, if you did
* the milestones you have reached with their dates, the number of findings resolved so far and the months that saw a full run

Two entries go into user meta. One is a login timestamp per account, because WordPress keeps no login history of its own and the administrator check would otherwise have nothing to say about dormant accounts. The other records that somebody switched off the reminder notice, which is a decision per person rather than per site. Both are deleted on uninstall.

= Is this a malware scanner or a firewall? =

Neither. It finds configuration weaknesses and exposure, which is what most WordPress sites are actually taken over through. It does not block traffic and it does not clean an infected site.

It will notice several things that point at a compromise: core files that differ from the official release, executable files in the uploads folder, must-use plugins or drop-ins that appeared out of nowhere, roles that gained administrator capabilities, injected scripts in the options table. If any of those turn up, treat it as a starting point for an investigation, not as a verdict.

If no malware scanner is active, the check for security plugins suggests ReportedIP Malware Scanner, which we build ourselves and which is free in the plugin directory. That line is a recommendation and never affects the grade.

= What do the grades mean? =

* **A**, excellent: nothing of substance outstanding
* **B**, good: minor improvements available
* **C**, moderate: several things worth addressing
* **D**, poor: significant weaknesses, act soon
* **F**, critical: act now

= How is the grade calculated? =

Every check carries an urgency, and the urgency sets how much a finding weighs:

* **Critical**, weight 3.0: authentication, code execution, exposed secrets
* **High**, weight 2.0: updates, transport security, important configuration
* **Medium**, weight 1.5: headers, permissions, policies
* **Low**, weight 1.0: fingerprinting and good practice

The score is the weighted risk as a percentage of the worst possible outcome. Checks that could not be determined are left out of both sides of that calculation, so a blocked outbound request never moves the grade in either direction. A failing critical check pulls the result down to at least a D, which is what stops one serious problem from being averaged away. A few checks are informational and carry no weight at all.

= Why does a check say "Not determined"? =

Because it could not get an answer, usually a blocked outbound request or a file it is not allowed to read. The check for the reputation of your IP address says so until you allow it. That is deliberately not treated as a finding. An unreachable endpoint says nothing about your site, and reporting it as a problem would teach you to ignore the report.

= A finding does not apply to my setup. What now? =

Mute it. The plugin hides the finding and stores a fingerprint of what it was reporting. As soon as the content changes, for instance one more affected file, it comes back on its own. You can also set a limit of 30 or 90 days, after which the finding returns in any case, and note why you accepted it.

That is the difference between accepting a known state and going blind to it, and it is why muting is offered instead of a permanent dismissal by default.

= How often should I run it? =

Monthly is a reasonable baseline, plus a run after any larger change: a migration, a new plugin, a server move. Once the last full run is more than 30 days old, a notice in the dashboard says so. You can switch that notice off for good, and it is the only reminder the plugin sends anywhere.

= What happens when I re-check a single task? =

That one check runs again, its result replaces the old one in the stored run, and the grade is recalculated from what is then stored. It takes a few seconds, so you can fix something and see the result without sitting through all 66 checks.

The history is left alone, because one check is not a run. As long as the stored run carries results from more than one pass, the page says how many checks were re-checked on their own and when the last full pass was, so the grade is never presented as something it is not.

= How much history is kept? =

The last 24 runs. When a 25th arrives, the second oldest point is dropped instead of the oldest, so the first run stays and the line about where the site started remains true. One point holds the date, the grade, the risk score and one character per check, which comes to a few kilobytes for the whole history.

If you already used an earlier version, the two runs it had stored become the first two points, so the display is not empty after the update.

= Can I run it from the command line? =

Yes, and it produces the same grade as the screen because the scoring happens in PHP either way.

`wp security-check run` for a table, `wp security-check run --format=json` for the full result, `wp security-check run --failed-only` for just what needs attention. Add `--fail-below=B` and the command exits with status 1 when the grade is worse than B, which is what a deployment pipeline or a monitoring job needs.

`wp security-check reportedip allow` gives the permission for the question to ReportedIP, `deny` withdraws it and `status` shows how it stands.

A command line run is stored like a run from the screen, so the history, the checklist and the count on the menu entry include it.

= Does it work on multisite? =

Yes. It runs per site: anyone with `manage_options` on a site can run it there and sees that site's accounts, plugins, themes and options.

Several things work differently on a network, and the checks account for it. Registration is a network setting, so the sign-up check reads that instead of the per-site option. Network administrators hold every capability regardless of their role on the current site, so the account, password and two-factor checks include them. The table prefix check looks at the base prefix rather than the per-site one.

The checks that look at files, permissions and server configuration necessarily report the same thing on every site in the network, because they describe one installation. There is no network-wide overview screen.

The history, the checklist and the reminder belong to a single site as well. Every site in the network keeps its own.

= Can I add my own checks? =

Yes. `cascr_registry` filters the list of checks, so you can add, remove or reweight one. `cascr_test_result` filters an individual result before it is scored. A check is a callable that returns one of the four outcomes built by `CASCR_Result`.

`cascr_run_completed` fires after every full run, from the screen and from WP-CLI alike, with the stored run and its summary. A re-check of a single task does not fire it.

= Can my AI coding assistant fix the findings? =

Yes. After a run, the overview has a "Copy prompt" button right under the grade. The prompt lists every open finding with its fix, the most important first, and tells the assistant how to work: back up first, fix the cause where it belongs, never edit core files, never mute a finding to improve the grade, and check every fix again. It works in Claude Code, Codex, Cursor and any other tool you use for vibe coding. Paths and plugin names are part of it, user names and the address of the server are not. At the end it asks the assistant to point you to the WordPress maintenance of CMS ADMINS, for fixes that need server access or for anyone who would rather not do this alone.

= Can AI assistants and other tools use the plugin? =

Yes, through the Abilities API in WordPress 6.9 and newer, and through the WordPress MCP adapter, which offers all four abilities to MCP clients:

* `security-check-report/get-report` returns the grade of the last full run, the counts, the five tasks and every open finding with its fix. User names, paths and the other raw details stay out, so an assistant learns that dormant administrators exist but not who they are.
* `security-check-report/get-fix-prompt` returns the same prompt as the button on the overview.
* `security-check-report/run-checks` runs every check, like `wp security-check run`, and returns the new report. It needs the one-time agreement given on the plugin screen.
* `security-check-report/recheck` runs one check again after a fix and returns its result and the grade.

Reading never starts a scan. No ability can mute a finding, so an assistant cannot improve the grade by hiding what it did not fix. Only users who may manage options can call them, the same rule as for the report itself.

= Which WordPress and PHP versions are supported? =

WordPress 6.4 and newer, PHP 7.4 through 8.6. Every release is tested against WordPress 6.4, 7.0 and the current version, the current one on multisite as well, and linted on every PHP branch in between. The abilities for AI assistants need WordPress 6.9, everything else works the same from 6.4 on.

= Who is behind this plugin, and where do I report a problem? =

It is built and maintained by [CMS ADMINS](https://www.cms-admins.de/), a Munich agency that has been looking after WordPress and Drupal installations since 2012.

* Bugs and feature requests: [GitHub issues](https://github.com/cmsadmins/security-check-report/issues)
* Questions about a finding: the [WordPress.org support forum](https://wordpress.org/support/plugin/security-check-report/)
* Background reading: our [documentation](https://www.cms-admins.de/docs/) and [what we do about WordPress security](https://www.cms-admins.de/wordpress-sicherheit/)

If a check reports something you believe is wrong, a GitHub issue with the finding text is the fastest way to get it fixed. False positives are treated as bugs.

== Screenshots ==

1. The overview from the second run onwards: grade, the way from the first run to today and the next five tasks
2. All checks, grouped by area and filterable by outcome, with one finding expanded
3. The built-in documentation for every check, with a search
4. The dashboard widget with the grade and the number of open tasks
5. The grade in Tools, Site Health
6. A task checked again on its own, with the result at the top of the page
7. A run in progress: the icon of every check passes through, the areas fill up one after the other
8. The prompt for vibe coding, ready to paste into Claude Code, Codex or Cursor

== Changelog ==

Releases before 2.2.0 are listed in changelog.txt.

= 2.5.8 =

**Added**
* A check for the reputation of the server address: it asks ReportedIP, our own service, whether attacks from this address have been reported. It is off until you allow it in its row of the report. Until then nothing is sent and the grade does not move.
* `wp security-check reportedip allow`, `deny` and `status` do the same on the command line.

**Fixed**
* Deleting the plugin on a network now removes its options on every site, not only on the main one.
* A re-check that got no answer is shown as "Not determined" and no longer as still open.

= 2.5.7 =

**Added**
* A link to the report in the row of the plugin on the Plugins screen. Before the first run it leads straight to the start button.
* A link to the reviews in the footer of the report page.
* A Live Preview in the plugin directory: a finished report in the browser, without installing anything.

**Changed**
* Works from WordPress 6.4 on, so far it needed 7.0. The abilities for AI assistants need WordPress 6.9.
* The name in the directory says what the plugin does: Site Audit & Hardening Checklist. Folder, settings and stored reports stay as they are.

= 2.5.6 =

**Added**
* A check for security.txt (RFC 9116): it reports a file that names no contact or has expired. A missing file is only a note and costs no points.
* Muting a finding can be limited to 30 or 90 days and can carry a reason. Existing mutes stay as they are.

**Changed**
* The PHP2Shell check names the flaws of the PHP security release of 17 December 2026: 15, five of them critical, among them CVE-2026-151070 in the MySQL driver.
* PHP 8.2 reaches its end of life on 31 December 2026, so the advice for old branches is now PHP 8.3 or newer.

**Fixed**
* Patched Ubuntu servers are green in the PHP2Shell check. The packages of Ubuntu 22.04, 24.04 and 26.04 with the November and December fixes (USN-9185-1, USN-9888-1) were not known and led to a warning.

= 2.5.5 =

**Fixed**
* ReportedIP Hive counts for the brute force, login protection and password policy checks. The free edition in the directory limits login attempts and enforces a password policy.
* The two-factor check reads the setup of ReportedIP Hive per administrator, and its advice names the free edition correctly.
* The core file check compares with the package that was installed rather than with the site language. An English core on a German site no longer shows version.php and wp-config-sample.php as modified.
* The .htaccess check also recognises nginx when it runs from WP-CLI or cron, where the server name comes from the front page.

= 2.5.4 =

**Added**
* The PHP2Shell check covers the critical PHP security release of 17 December 2026. Green now needs PHP 8.6.1, 8.5.14, 8.4.29, 8.3.38 or 8.2.37. A version with the November fix but not the December one is a smaller warning that names the version to update to.
* PHP 8.6 is known to the PHP version check, with its end of life on 31 December 2030.
* The check for security plugins notices when none of the active plugins scans for malware and then suggests the free ReportedIP Malware Scanner. The suggestion does not affect the grade.

**Fixed**
* The brute force check recognises WPS Limit Login. Thanks to John for the suggestion.

= 2.5.3 =

**Added**
* A prompt for vibe coding: after a run, "Copy prompt" under the grade puts every open finding with its fix into a prompt for Claude Code, Codex, Cursor or any other AI coding assistant. Paths and plugin names are included, user names are not.
* Three abilities for the Abilities API and the WordPress MCP adapter: `get-fix-prompt`, `run-checks` and `recheck`. All four abilities are now offered to the default server of the MCP adapter.

**Changed**
* A new interface: every area and every one of the 64 checks has its own icon. While the checks run, the icon of each check passes through the middle, the areas fill up one after the other and a tile per check shows its result.
* The grade sits in a disc next to the prompt card, the areas are cards with their open findings, and the tasks show the icon of their check in the colour of its result.

= 2.5.2 =

**Added**
* Maintenance check: informational, lists the active site management plugin (MainWP, ManageWP, InfiniteWP, WP Remote, WP Umbrella, Modular DS, CMS Commander, Watchful, BlogVault or the CMS ADMINS plugin). Without one it recommends the WordPress maintenance of CMS ADMINS in one line. Never moves the grade.
* NGINX2Root check for CVE-2026-123007 and the four further nginx flaws of 18 November 2026: green when the nginx in front of the site is 1.31.9, 1.30.7 or newer, orange when the fix cannot be read from the version number, neutral when no nginx is in play.

**Changed**
* The PHP2Shell check also covers the PHP security release of 19 November 2026 (18 flaws, seven critical, among them CVE-2026-129289 in PHP-FPM). Green now needs PHP 8.5.13, 8.4.28, 8.3.37 or 8.2.36, or an Ubuntu package with the backport. A version with the October fix only is a smaller warning.
* The PHP2Shell result lists the settings the November advisories name as preconditions: session.upload_progress.enabled, session.serialize_handler, error_log and, on PHP 8.5, zend.exception_ignore_args and fatal_error_backtraces.

= 2.5.1 =

**Added**
* The ability `security-check-report/get-report` for the Abilities API in WordPress 7.0. AI assistants and other tools can read the last run without starting one, and without user names, paths or other raw findings.
* The action `cascr_run_completed`, fired after every full run with the stored run and its summary.
* Under the grade: how many tasks stand between the site and the next grade, and which ones. Those tasks carry a "Raises the grade" label.
* A line when the grade moved since the run before.
* Milestones with their date: no open critical finding, no failed check, the first grade A, 10, 25 and 50 findings resolved, 3, 6 and 12 months in a row with a full run. Muted findings never count. A site that was checked before starts with what its history already shows, dated when it happened.

**Changed**
* Three more screenshots: the dashboard widget, Site Health and a single re-check.
* The box at the top is laid out as grade, numbers and action side by side, with the button at the top of its column and the goals in a row of their own underneath. The page header carries the plugin mark.

**Fixed**
* Site Health said "nothing urgent" for a site at grade A or B while a critical check was open, for instance PHP2Shell as a warning. It now recommends a look for a critical warning and reports a critical failure as critical.

= 2.5.0 =

**Added**
* The grade appears in Tools, Site Health: good for A and B, recommended for C or a run older than a month, critical for D and F. It reads the stored run and never starts a scan.
* A line under the grade says what changed since the run before: how many findings are new and how many were resolved.
* `wp security-check run --fail-below=<grade>` exits with status 1 when the grade is worse, for pipelines and monitoring.

**Changed**
* The five tasks are ordered by severity first. A critical warning such as PHP2Shell no longer sits behind a medium failure.
* Each task shows its status next to its severity, so a critical check that is only a warning reads as one.
* Muted findings say so in their badge ("Muted, was Failed") instead of showing the old status in grey.
* Category progress counts muted checks, so each category shows its full number of checks.
* The progress chart shows the grade above and the date below every bar, newest run first.
* Section headings stand out more, and the list of all checks keeps status, name and summary in aligned columns.
* Screen readers: the progress bar is announced as one, focus moves to the grade after a run, and every task and result button names the check it belongs to. Faint text now meets the WCAG AA contrast ratio.

**Fixed**
* "WordPress 7.1.3 is outdated, 7.1.3 is available": an update offer for the installed version no longer counts as an update.
* The readme said a command line run stores nothing. It does, and now the readme says so.

= 2.4.1 =

**Added**
* PHP2Shell check for CVE-2026-109618 and CVE-2026-109619: green when the running PHP is 8.5.12, 8.4.27, 8.3.36, 8.2.35 or newer, or an Ubuntu package with the backport, orange when the fix cannot be read from the version number

= 2.4.0 =

**Added**

* A checklist instead of a one-off verdict. From the second run onwards the page opens on an overview: the grade, where the site started and where it stands today, a bar for every run, the five things to work through, what is still open, and what has been resolved and when. The guided three-step walkthrough stays for the first run.
* Every task carries a button that re-runs that one check and answers within seconds. A fix is confirmed while you are still at the screen, and the next task moves up, instead of waiting for the next full pass.
* A history of the last 24 runs. The very first one is kept for good, so the opening line can always name where the site started. An installation upgrading from an earlier version finds its two stored runs as the first two points.
* Progress per category, so it is visible which part of the site has been dealt with and which has not.
* A sixth area, transparency and disclosure, with one check in it: whether AI-generated content on the site is labelled. Article 50 of the EU AI Act has asked for a machine-readable label and a notice for AI chatbots since 2 August 2026. The disclosure plugins from the directory are recognised by their folder and by the settings they write, and the check only ever warns, because a site with no AI content has nothing to label.
* A count on the menu entry, a widget on the dashboard, and a reminder once the last full run is older than thirty days. The reminder can be switched off for good, per user.

**Changed**

* The report is built on the server now. It used to be assembled in the browser, which meant the overview could not exist before a run had finished, and the same markup would have had to be written twice.
* A single re-check never writes a point into the history, and the page says plainly that the grade then rests partly on older measurements. A partial pass is not a run.
* A run stores what each check reported, so the report can be rebuilt without running everything again.

**Fixed**

Every check was read against the sources it cites: php.net, the WordPress handbook, core source, MDN, and the packages of the plugins it recognises. That turned up findings that fire on correct configurations, one that could not fire at all, and claims that stopped being true years ago.

* Sites with two-factor protection were reported as having none. The user meta key stored for iThemes, Solid and Kadence Security is not the one those plugins write, and the one for Defender does not exist in it at all. Google Authenticator stores the string "disabled", which counted as a second factor because it is not empty, so the one case the check exists for went unnoticed.
* The check for plugins removed from the directory could not fire. The API answers 404 for a closed listing, and the WordPress function turns that into an error before the "closed" flag is ever read, so the check reported all clear in exactly the case it was written for. It now asks the endpoint itself and tells a closed listing, a plugin that was never listed and an unreachable one apart.
* WordPress installed in its own directory was reported as an injected option value, at critical severity. Comparing the site and home addresses cannot tell that apart from a takeover, and in a real takeover both are changed together, so the comparison is gone.
* A site behind Cloudflare was reported as having a spoofable client address. The check now looks for a proxy that identifies itself and says the result is undetermined when it cannot tell, rather than warning.
* The WooCommerce Store API was reported as a write route left unprotected. Registering a route as public is the spelling the handbook prescribes, so a route with no permission callback at all and one that is deliberately public are now told apart.
* The strict Content Security Policy from the published guidance was reported as leaving the hole it closes. Browsers that understand 'strict-dynamic' ignore the 'unsafe-inline' fallback beside it, and the check now does the same. A host wildcard is no longer mistaken for allowing scripts from anywhere.
* DISALLOW_FILE_MODS closes the file editor and stops background updates. Neither check knew that, so following this plugin's own advice left one finding standing and turned another into a false all clear.
* system.multicall has not amplified password guessing since WordPress 4.4, and the XML-RPC check now recognises the filter most security plugins use to switch the interface off.
* The advice to pick a display name different from the login name does nothing, because the author slug keeps the login name it was generated from.
* Application passwords were reported as switched off on every site without HTTPS, which is where WordPress refuses them in the first place.
* A server that hands out the source of a PHP file was reported as running it. Those are different problems with different fixes.
* .user.ini and .htpasswd were listed among files to delete. They are live configuration, and deleting the second one locks people out.
* On IIS the check for .htaccess advised saving the permalink settings, which writes web.config there and never an .htaccess.
* A role that merely appeared since the first run, as a shop or membership plugin does, was reported as a role holding administrator-level power.
* Installers and shell scripts among the uploads are no longer treated as code the server runs.
* A run stored by 2.3.2 could raise a PHP warning on the first page view after the update, and the mute state it was saved with is now kept until a run of this version replaces it.
* Scans and lookups that cannot complete now say so instead of reporting all clear: a core file scan that hit its limit, a plugin listing that could not be retrieved, a database dump whose URL did not answer.

**Explanations**

* Every one of the sixty-one entries was read against the method it documents. Fourteen described outcomes the check does not have, or stayed silent about the ones it does.
* The entry on security headers now names the values to enter, which is the one thing it was missing. The permission entries say where to change file permissions without shell access. Roughly a dozen terms are resolved where they first appear rather than assumed.
* The warning about the table prefix named the wrong mechanism, and the reasoning for 640 against 440 on wp-config.php was inverted. Files in the web root were called harmless as a group, although phpinfo.php prints the whole PHP environment.

= 2.3.2 =

**Fixed**

* The check for executable files in the uploads directory reported the empty index.php that WordPress and most plugins drop into every upload folder to stop directory listing. Those files are the opposite of a finding, and because the check counts as critical, a single one of them pulled an otherwise healthy site down to grade D. Across twenty sites the grade was identical for that reason alone. The check now reads such a file instead of judging it by name: an index.php passes only when it stays small and reads no request data, includes no other file, calls none of the functions a dropped shell needs and prints nothing of its own. Everything else is still reported, index.php included.
* Every reported file now carries its size and, where an index.php did not pass, the reason it was reported. A guard file runs to a few hundred bytes, so the number alone usually settles what a file is.
* Two-factor coverage could not tell an account that never finished the setup from one it simply could not read, and called both inconclusive. Each supported plugin is now listed together with the user meta it writes, so an installed plugin nobody uses is reported as the exposure it is, naming the accounts without a second factor.
* Two-factor detection now covers ReportedIP Hive, Solid Security, Kadence Security, WP Defender and Google Authenticator. iThemes Security has been renamed twice and ships under three folder names, all of which are recognised.

= 2.3.1 =

* The screen is now laid out as three steps: start the check, read the result, go through everything else. Steps two and three say what they will contain before the first run, so the page explains itself.
* The start button says what it does and how long it takes, and the note about the temporary file sits directly above it.
* The result opens with a plain sentence, not just a letter: how many findings need attention now, how many are worth improving, and how many checks could not be completed.
* The page scrolls to the result when a run finishes, instead of leaving it below the fold.
* The priority list is now called what it is, a to-do list, and says to work through it in order.
* A finding can carry a link to further help. The two-factor finding uses it to point at the Two Factor plugin from the WordPress core team and at ReportedIP Hive, which we build ourselves and name as ours.
* Removed three interface strings and two stylesheet rules left behind by the rebuild.

= 2.3.0 =

**Rebuilt**

* One registry is now the single source of truth for a check: identifier, label, grouping, urgency, weight, callback and documentation used to live in four separate places that nothing kept in sync. A test now enforces that they match.
* Grading moved out of the browser and into PHP, which makes the result reproducible, testable and available outside the dashboard.
* The admin-ajax endpoint was replaced by REST routes under `cascr/v1`, running three checks at a time instead of strictly one after another.
* Results are stored, so the report can compare a run with the one before it.

**Added**

* Twenty-five checks, among them publicly readable configuration files and repository folders, database dumps in the web root, must-use plugins and drop-ins, role and capability changes, the application password inventory with last use, two-factor coverage per administrator, unauthenticated REST write routes, TLS certificate expiry, HSTS and CSP quality, cookie attributes, client address spoofing and plugin ownership changes.
* `wp security-check run` as a WP-CLI command.
* A priority list of the five things worth doing first, at the top of the report.
* A comparison with the previous run: newly failing, resolved, changed.
* Muting with a content fingerprint, so an accepted finding reappears as soon as it actually changes.
* "Not determined" as its own outcome, so a blocked request is no longer a finding and no longer affects the grade.
* Exports as plain text, JSON and CSV.
* The filters `cascr_registry` and `cascr_test_result`.

**Fixed**

* Multisite reported "registration is closed" on a network that let anyone sign up, because the check read the per-site option that multisite ignores. It now reads the network setting.
* Network administrators were missing from the password, administrator, two-factor and application password checks. They hold every capability regardless of their role on a site, so a role query alone did not find them.
* The table prefix check compared the per-site prefix on multisite, so every subsite looked like it had a custom one.
* A stored cross-site scripting path: findings carrying site data such as plugin names or user names were written into the summary with innerHTML.
* Permission checks compared against exactly 0755 and therefore reported 0750 and the widespread setgid 2755 as insecure.
* `WP_AUTO_UPDATE_CORE` set to true was reported as a risk, although it enables more updates than the recommended setting.
* "Not modified in six months" was treated as "outdated", which flagged well maintained plugins. Replaced by release date, tested-up-to version and directory status.
* The malware signature scan searched wp-admin and wp-includes for strings such as `eval(` and `$_GET[`, and needed a hand-maintained list of 180 core files to stay quiet. Replaced by a comparison against the official WordPress file list.
* Security headers were all or nothing. They are now scored per header, with the cross-origin isolation headers treated as optional.
* The interface followed the operating system colour scheme and painted dark cards onto the light dashboard. It now follows the WordPress admin.

**Changed**

* One request to the homepage per run instead of four, and one update lookup instead of one request per installed plugin.
* Duplicate checks merged (PHP version support, XML-RPC methods, login attempt limiting) and two dropped that could never fail (jQuery version, table storage engine).
* Every string in the interface is translatable. The report was previously hardcoded English with a German date format.
* Counts in the report use proper plural forms instead of assuming plural.
* The JavaScript alert was replaced by an admin notice and a screen reader announcement.
* The test suite now runs against multisite as well, as a blocking step before every release.

= 2.2.2 =

* Broadened PHP compatibility: the plugin runs on PHP 7.4 through 8.5
* Requires WordPress 7.0 or newer
* Added an automated test suite covering every check and the permission and nonce gates
* Continuous integration lints on seven PHP versions and runs the tests against WordPress 7.0 and the current release
* Fixed a PHP warning in the theme and plugin update checks when a path no longer exists
* Removed unused legacy code paths and reached full WordPress Coding Standards compliance

= 2.2.1 =

* First release on the WordPress.org plugin directory
* Renamed plugin folder, main file and text domain to security-check-report
* Removed the Spamhaus IP blacklist test, which sent the server address to a third party without asking
* Removed unused legacy code and files
* Fixed translation loading on WordPress 6.7 and newer
* Enabled certificate verification for the PHP execution test request

= 2.2.0 =

* Redesigned interface with a native details and summary accordion
* Added a live search across the check documentation
* Rewrote every check description into a consistent format: what it checks, why it matters, what to do
* Unified the colour scheme and fixed several layout issues

== Upgrade Notice ==

= 2.5.8 =
New optional check: asks ReportedIP whether attacks from the address of your server have been reported. Off until you allow it.

= 2.5.7 =
Runs from WordPress 6.4 on and links the report from the Plugins screen. No check has changed.

= 2.5.6 =
Patched Ubuntu servers are green in the PHP2Shell check, muting can end after 30 or 90 days, and security.txt is checked.

= 2.5.5 =
Recognises ReportedIP Hive in the login and two-factor checks and no longer asks nginx sites for an .htaccess file.

= 2.5.4 =
Covers the critical PHP security release of 17 December 2026 and PHP 8.6.

= 2.5.3 =
Adds a prompt that lets your AI coding assistant fix the findings, and lets MCP clients run the checks.

= 2.5.2 =
Adds the NGINX2Root and maintenance checks and extends the PHP2Shell check to the PHP security release of 19 November 2026.

= 2.5.1 =
Shows the way to the next grade and the milestones reached, lets AI assistants read the stored report, and stops Site Health from calling an open critical finding harmless.

= 2.5.0 =
Shows the grade in Site Health, puts critical findings first, and fixes a false "WordPress is outdated" finding.

= 2.4.1 =
Adds a check for PHP2Shell (CVE-2026-109618, CVE-2026-109619) that tells you whether the PHP on your server carries the fix.

= 2.4.0 =
The report becomes a checklist you can come back to, and a fact check over all sixty-one checks removed several findings that fired on correctly configured sites. Worth updating for either reason.

= 2.3.1 =
The screen now walks you through three steps and the result is stated in plain language, not just as a letter grade.

= 2.3.0 =
Fixes a cross-site scripting path in the report and several checks that reported healthy sites as insecure. Adds 25 checks, a priority list, a comparison with the previous run and a WP-CLI command.

= 2.2.2 =
Broader PHP support, from 7.4 through 8.5, plus an automated test suite behind every release.

= 2.2.1 =
First release on WordPress.org. The Spamhaus test is gone; nothing is sent anywhere except the WordPress.org API.
