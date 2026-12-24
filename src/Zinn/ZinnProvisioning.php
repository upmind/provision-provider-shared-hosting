<?php
/**
 * The panel-agnostic provisioning recipe — for a billing system we do not ship a module for.
 *
 * ⚖️ Owner, 2026-08-22: *"do 1 but then do hostibill and the generic webhook also for sure, we
 * need to make this as open and adatpable as possible"*. This is that third thing: everything
 * the WHMCS and HostBill modules do, with no panel in it at all. Blesta, an in-house billing
 * system, a Laravel app, a cron script — anything that can make an HTTP request can use it.
 *
 * ⛔⛔ THERE IS NO PRIVILEGED PATH HERE AND THERE IS NOTHING TO REGISTER WITH US. A reseller
 * does not "install a webhook"; they call five documented endpoints with their own API key.
 * That is deliberate: an integration that requires us to provision something for the reseller
 * first is an integration they cannot start on a Sunday, and every panel would need its own
 * onboarding. The whole contract is below, and the same sequence is written out as `curl` in
 * the reseller guide at https://zinndigital.com/kb/reseller-api-getting-started.
 *
 * ── The contract, in five calls ───────────────────────────────────────────────────────
 *
 *   ORDER PAID    POST /v1/orgs                              (once per CUSTOMER)
 *                 POST /v1/reseller/clients/{orgId}/plan     (once per CUSTOMER — NOT optional)
 *                 POST /v1/sites                             (once per SERVICE)
 *   NOT PAID      POST /v1/reseller/services/{id}/suspend
 *   PAID AGAIN    POST /v1/reseller/services/{id}/unsuspend
 *   CANCELLED     DELETE /v1/sites/{id}
 *   "LOG IN"      POST /v1/reseller/services/{id}/sso
 *
 * ⛔ THE TWO RULES THAT MATTER, and both of them cost real money when they are broken:
 *
 *   1. **Key the organisation on your CUSTOMER, and the site on your SERVICE.** A customer's
 *      second order must land in the account they already have. Key both on the service and
 *      one customer ends up with three unrelated accounts and three separate panels.
 *   2. **Send an `Idempotency-Key` on every POST, derived from YOUR OWN id for the thing.**
 *      Every billing system retries: a gateway callback arrives twice, an admin re-runs a
 *      failed provision, a customer double-clicks. Without the key the second attempt creates
 *      a second site and you are billed for it.
 *
 * @package Zinn\Generic
 * @license GPL-2.0-or-later
 * @author  Neil Lock — CEO, Zinn Digital® Ltd
 * @link    https://zinndigital.com
 */

declare(strict_types=1);

/**
 * A dependency-free reference implementation of the Zinn provisioning contract.
 */
class ZinnProvisioning
{
    /**
     * The release this copy belongs to. The build (scripts/build-integration-zips.py)
     * stamps the release version here, so the User-Agent tells us which module version
     * a panel runs. A source checkout says 'dev'.
     */
    public const MODULE_VERSION = 'dev';

    /** P7-225: this module's slug in the public catalogue and its GitHub repository. */
    public const PLUGIN_SLUG = 'zinn-provisioning-php';

    /**
     * The newest published release of this module, read from the public catalogue
     * (`GET /v1/plugins/<slug>`, the same row the download comes from).
     *
     * @return string The version, or '' when it could not be read (never blocks the caller).
     */
    public function latestVersion(): string
    {
        try {
            $row = $this->request('GET', '/v1/plugins/' . self::PLUGIN_SLUG, null, '');
        } catch (\Throwable $e) {
            return '';
        }
        $version = (string) ($row['version'] ?? '');
        return preg_match('/^[0-9][0-9A-Za-z.+-]*$/', $version) === 1 ? $version : '';
    }

    /**
     * "A newer release is available" in words an admin can act on, or '' when there is
     * nothing to say: the latest is unknown, this copy is a source checkout ('dev'), or
     * this copy is already the latest (or newer).
     *
     * @param string $running The running release (MODULE_VERSION).
     * @param string $latest  The newest published release (latestVersion()).
     * @return string
     */
    public static function updateNotice(string $running, string $latest): string
    {
        if ($latest === '' || $running === '' || $running === 'dev') {
            return '';
        }
        if (version_compare($latest, $running, '<=')) {
            return '';
        }
        return 'A newer Zinn module is available: ' . $latest . ' (this server runs ' . $running
            . '). Download it from https://github.com/Zinn-Digital/' . self::PLUGIN_SLUG
            . '/tree/v' . $latest . ' (see CHANGELOG.md).';
    }

    /**
     * Seconds to wait for the API.
     */
    public const TIMEOUT = 20;

    /** The placement choices `provision()` passes through to `POST /v1/sites` (P7-230, P7-231). */
    public const PLACEMENT_OPTIONS = ['region', 'cdn_vendor', 'dns_vendor', 'cdn_tier'];

    /**
     * Seconds to wait on a call that carries an `Idempotency-Key`.
     *
     * ⛔⛔ IT MUST EXCEED THE PLATFORM'S IN-FLIGHT LOCK, AND 20 DID NOT (D18631, measured in
     * WHMCS 9.0.7 against production on 2026-09-02 — the same client code, one panel over).
     * `IdempotentCreateMixin.replay` reserves the key for **30 seconds** and answers a repeat
     * inside that window with `409 ... already in progress`, so a client that gives up at 20s
     * discards the answer carrying the new site's id AND cannot retry to recover it. The site
     * exists, the panel records nothing, and the account looks like a failed order.
     *
     * ⛔ Only keyed calls get the longer wait: a read that hangs should fail fast, and a keyed
     * write is safe to wait on precisely because a duplicate cannot be created.
     */
    public const PROVISION_TIMEOUT = 60;

    /**
     * API base URL.
     *
     * @var string
     */
    private $base;

    /**
     * API key.
     *
     * @var string
     */
    private $key;

    /**
     * @param string $key  Your Zinn API key (`zdk_live_…`).
     * @param string $base API base URL. Leave the default unless you were told otherwise.
     */
    public function __construct(string $key, string $base = 'https://api.clientsitepanel.com')
    {
        $base = trim($base);
        if ($base === '') {
            $base = 'https://api.clientsitepanel.com';
        }
        if (!preg_match('#^https?://#i', $base)) {
            $base = 'https://' . $base;
        }
        $this->base = rtrim($base, '/');
        $this->key = trim($key);
        if ($this->key === '') {
            throw new RuntimeException('A Zinn API key is required.');
        }
    }

    /**
     * Create — or reuse — the client account for one of YOUR customers.
     *
     * @param string $customerReference Your own stable id for this customer.
     * @param string $name              What to call the account.
     * @return string The Zinn organisation id. Store it against your customer.
     */
    public function account(string $customerReference, string $name): string
    {
        $org = $this->post('/v1/orgs', [
            'type' => 'customer',
            'name' => $name !== '' ? $name : $customerReference,
        ], 'account-' . $customerReference);
        if (empty($org['id'])) {
            throw new RuntimeException('The hosting platform did not return a client account.');
        }
        return (string) $org['id'];
    }

    /**
     * Put a client account on the plan you are selling, and get its subscription id.
     *
     * ⛔⛔ CALL THIS BETWEEN `account()` AND `provision()`. IT IS NOT OPTIONAL AND SKIPPING IT
     * COSTS YOU THE WHOLE INVOICE. A client organisation `account()` has just created holds
     * no subscription, and `POST /v1/sites` carries no plan field — so a site provisioned
     * without one lands with no plan at all. Your wholesale statement is built from your
     * clients' live subscriptions, so there is no line for that service and Zinn® bills you
     * **nothing** while the hosting runs; your client inherits no allowances, so no quota is
     * applied to their box; and there is nothing for an upgrade to change. Nothing anywhere
     * reports it — the site provisions and serves perfectly (D17700).
     *
     * ⛔ Your client is never invoiced by Zinn®. The subscription is granted comped: it
     * exists to carry entitlements and to put a line on YOUR statement. You bill your client;
     * we bill you.
     *
     * ⛔ A second service for the same client on the **same** plan is a no-op and safe to
     * repeat — the plan's own site allowance covers the extra site. On a **different** plan it
     * is refused, because replacing the live plan would leave one of the two services
     * unbilled. Sell both on the same plan, or use a separate client account.
     *
     * @param string $orgId    The organisation id from `account()`.
     * @param string $planCode The Zinn® plan code. `GET /v1/reseller/prices` lists yours.
     * @param string $interval `monthly` (default) or `annual` — YOUR wholesale interval.
     * @return string The subscription id. Pass it to `provision()`.
     */
    public function plan(string $orgId, string $planCode, string $interval = 'monthly'): string
    {
        $planCode = trim($planCode);
        if ($planCode === '') {
            throw new RuntimeException(
                'A plan code is required. Provisioning without one creates hosting that '
                . 'carries no plan: you would not be invoiced for it and your client would '
                . 'get no allowances.'
            );
        }
        $plan = $this->post(
            '/v1/reseller/clients/' . rawurlencode($orgId) . '/plan',
            ['plan_code' => $planCode, 'interval' => trim($interval) ?: 'monthly'],
            'plan-' . $orgId . '-' . $planCode
        );
        $subscriptionId = trim((string) ($plan['subscription_id'] ?? ''));
        if ($subscriptionId === '') {
            throw new RuntimeException(
                'The hosting platform did not return a subscription for plan "' . $planCode
                . '", so nothing was provisioned.'
            );
        }
        return $subscriptionId;
    }

    /**
     * Provision a site under a client account.
     *
     * ⛔⛔ `$stackType` IS REQUIRED BY THE PLATFORM AND HAS A DEFAULT HERE RATHER THAN BEING
     * OPTIONAL. `POST /v1/sites` answers `422 stack_type: "Required when blueprint_id is
     * omitted."`, so this reference could not provision anything until 2026-08-31 (D17360).
     * It is the fifth parameter, after `$productLine`, so an existing caller keeps working
     * and starts succeeding rather than having to be edited.
     *
     * @param string $serviceReference Your own stable id for this service/subscription.
     * @param string $orgId            The organisation id from `account()`.
     * @param string $domain           The hostname the customer bought.
     * @param string $productLine      The Zinn product line, e.g. `mainstream`.
     * @param string $stackType        What to build: one of `dotnet`, `headless_cms`,
     *                                 `nextcloud`, `node`, `one_click`, `owncloud`, `php`,
     *                                 `php_app`, `python`, `ruby`, `static`, `woocommerce`,
     *                                 `wordpress`.
     * @param string $application      For `one_click`/`headless_cms`/`php_app` only. Empty to
     *                                 omit. For `php_app` it names the application to install,
     *                                 e.g. `joomla`.
     * @param string $phpVersion       e.g. `8.3`. Empty for the product line's default.
     * @param string $subscriptionId   REQUIRED — the id from `plan()`. See below.
     * @param array<string,string> $options Optional placement choices (P7-218): `region`,
     *                                 `cdn_vendor`, `dns_vendor`, `cdn_tier`. Blank values are
     *                                 omitted so the line's default applies; any other key is
     *                                 refused before the platform is called.
     * @return string The Zinn site id. Store it against your service.
     */
    public function provision(
        string $serviceReference,
        string $orgId,
        string $domain,
        string $productLine = 'mainstream',
        string $stackType = 'wordpress',
        string $application = '',
        string $phpVersion = '',
        string $subscriptionId = '',
        array $options = []
    ): string {
        $unknown = array_diff(array_keys($options), self::PLACEMENT_OPTIONS);
        if ($unknown !== []) {
            throw new RuntimeException(
                'Unknown site option: ' . implode(', ', $unknown) . '. Allowed: '
                . implode(', ', self::PLACEMENT_OPTIONS) . '.'
            );
        }
        $domain = strtolower(trim($domain));
        if ($domain === '') {
            throw new RuntimeException('A domain is required to provision a site.');
        }
        // ⛔⛔ REFUSED, NOT DEFAULTED, AND THIS DELIBERATELY BREAKS A PRE-1.1.0 CALLER. It has
        // a default only so the signature stays additive; an empty value is rejected here.
        // The alternative — provisioning anyway — is the D17700 state: hosting that runs
        // perfectly, carries no plan, raises no line on your wholesale statement and grants
        // your client no allowances, with nothing at either end reporting it. A caller that
        // stops working and says why is strictly better than one that keeps working and
        // silently costs you every invoice for that service.
        if (trim($subscriptionId) === '') {
            throw new RuntimeException(
                'No subscription id. Call plan($orgId, $planCode) first and pass what it '
                . 'returns as the $subscriptionId argument — a site provisioned without one '
                . 'carries no plan, so you are never invoiced for it and your client gets no '
                . 'allowances.'
            );
        }
        $body = [
            'org_id' => $orgId,
            'product_line' => $productLine,
            'primary_domain' => $domain,
            'name' => $domain,
            'stack_type' => $stackType,
        ];
        // ⛔ Omitted rather than sent empty: an empty `php_version` or an `application` on a
        // stack that does not ask for one are each a 422, so sending the blank would refuse
        // the order instead of taking the line's default.
        if (trim($application) !== '') {
            $body['application'] = trim($application);
        }
        if (trim($phpVersion) !== '') {
            $body['php_version'] = trim($phpVersion);
        }
        foreach (self::PLACEMENT_OPTIONS as $option) {
            if (isset($options[$option]) && trim((string) $options[$option]) !== '') {
                $body[$option] = trim((string) $options[$option]);
            }
        }
        $body['subscription_id'] = trim($subscriptionId);
        $site = $this->post('/v1/sites', $body, 'service-' . $serviceReference);
        if (empty($site['id'])) {
            throw new RuntimeException('The hosting platform did not return a site.');
        }
        return (string) $site['id'];
    }

    /**
     * Put a site on a non-payment hold.
     *
     * @param string $siteId Zinn site id.
     * @param string $reason Your own note, typically the unpaid invoice number.
     * The answer is `202`: the hold is applied on the site's server within a few minutes.
     * Until then `serving_change` on the row shows it (`status` still reads `active`).
     *
     * @return array<string,mixed> The service row, with the hold being applied.
     */
    public function suspend(string $siteId, string $reason = ''): array
    {
        return $this->post(
            '/v1/reseller/services/' . rawurlencode($siteId) . '/suspend',
            $reason === '' ? [] : ['reason' => $reason]
        );
    }

    /**
     * Release a hold YOU placed.
     *
     * ⛔ A `409` here means the site was suspended by our abuse team, not by you, and no
     * billing system may release that. Show the message; do not retry it.
     *
     * @param string $siteId Zinn site id.
     * The answer is `202`: the release is applied on the server within a few minutes, and
     * `serving_change` on the row shows it until then.
     *
     * @return array<string,mixed> The service row, with the release being applied.
     */
    public function unsuspend(string $siteId): array
    {
        return $this->post('/v1/reseller/services/' . rawurlencode($siteId) . '/unsuspend', []);
    }

    /**
     * Schedule a site's deletion.
     *
     * ⚠️ Scheduled, not immediate. That is a deliberate customer protection: the date comes
     * back on the service row as `pending_deletion_at`, and telling your customer their data
     * is already gone when it is not is worse than telling them nothing.
     *
     * @param string $siteId Zinn site id.
     * @return array<string,mixed>
     */
    public function terminate(string $siteId): array
    {
        // ⛔⛔ THE CONFIRMATION IS MANDATORY. A bare DELETE is `422 confirm_domain:
        // "This field is required."`, so a caller written from the old signature of this
        // method cancelled nothing and kept being billed (D17363).
        // ⛔ Read back from the platform, never taken from the caller: it is compared
        // against `SiteDeletion.primary_domain` and never against an alias.
        $row = $this->usage($siteId);
        $domain = trim((string) ($row['primary_domain'] ?? ''));
        if ($domain === '') {
            throw new RuntimeException(
                'The hosting platform did not report this site\'s domain, so the deletion '
                . 'could not be confirmed. Nothing has been changed.'
            );
        }
        return $this->request(
            'DELETE',
            '/v1/sites/' . rawurlencode($siteId),
            ['confirm_domain' => $domain],
            ''
        );
    }

    /**
     * A one-time sign-in link into the panel for this site's client.
     *
     * ⛔ Call this when your customer CLICKS the button, never when you render the page. The
     * link is single-use and expires in minutes, so a link rendered into a page is burned on
     * a page view and left in every cache between you and the browser.
     *
     * @param string $siteId Zinn site id.
     * @return string An absolute URL to redirect the customer to.
     */
    public function signInLink(string $siteId): string
    {
        $response = $this->post('/v1/reseller/services/' . rawurlencode($siteId) . '/sso', []);
        if (empty($response['url'])) {
            throw new RuntimeException('No sign-in link was returned.');
        }
        return (string) $response['url'];
    }

    /**
     * Every service you have provisioned, one page at a time.
     *
     * ⛔ No usage on this row, deliberately — reading usage is a round trip to the hosting
     * box, so carrying it here would be one network call per row. Call `usage()` per service
     * for the ones you actually need.
     *
     * @param string $cursor Cursor from the previous page, or an empty string.
     * @return array<string,mixed> `{data: [...], page: {next_cursor, has_more}}`
     */
    public function services(string $cursor = ''): array
    {
        return $this->request(
            'GET',
            '/v1/reseller/services' . ($cursor === '' ? '' : '?cursor=' . rawurlencode($cursor)),
            null,
            ''
        );
    }

    /**
     * One service, with its current disk and bandwidth.
     *
     * ⛔ `disk_used_bytes` and `bandwidth_used_bytes` may be `null`, and a null is NOT a
     * zero: it means we could not measure, not that nothing was used. Skip a null; do not
     * write it into your own records as 0, or you will show a customer a green usage bar for
     * a site you have no reading from.
     *
     * @param string $siteId Zinn site id.
     * @return array<string,mixed>
     */
    public function usage(string $siteId): array
    {
        return $this->request('GET', '/v1/reseller/services/' . rawurlencode($siteId), null, '');
    }

    /**
     * P7-231: the CDN and DNS networks a Footprint-Free site can be put on, by real network
     * name, to fill the `cdn_vendor` / `dns_vendor` choice for `provision()`.
     *
     * ⛔ Only Footprint-Free takes a network choice: on any other line `cdn_vendor` and
     * `dns_vendor` are a 422, so offer these only on a footprint_free product. The first
     * entry is '' ("chosen for you"), never "none": that line always has a CDN (Q084).
     *
     * @return array{cdn: array<string,string>, dns: array<string,string>} code => name.
     */
    public function networks(): array
    {
        $options = $this->request('GET', '/v1/sites/provider-options?product_line=footprint_free', null, '');
        $labels = (array) ($options['labels'] ?? []);
        $out = [];
        foreach (['cdn', 'dns'] as $kind) {
            $codes = (array) ($options[$kind]['vendors'] ?? []);
            if ($kind === 'dns') {
                foreach ((array) ($options['dns']['allowed_by_cdn'] ?? []) as $paired) {
                    $codes = array_merge($codes, (array) $paired);
                }
            }
            $out[$kind] = ['' => 'Chosen for you'];
            foreach ($codes as $code) {
                $code = (string) $code;
                if ($code !== '' && !isset($out[$kind][$code])) {
                    $out[$kind][$code] = (string) ($labels[$code] ?? $code);
                }
            }
        }
        return $out;
    }

    /**
     * P7-231 (Q079): whether the site's CDN is on, and why when it is off.
     *
     * `reason` is one of the platform's `off_reason` codes (`customer_chose`, `no_plan_yet`,
     * `awaiting_delegation`, ...), '' when on. ⛔ `provider` is '' on Footprint-Free: the
     * platform never names the network in front of that line, so do not guess one.
     *
     * @param string $siteId Zinn site id.
     * @return array{on:bool,tier:string,reason:string,provider:string}
     */
    public function cdnStatus(string $siteId): array
    {
        $row = $this->request('GET', '/v1/sites/' . rawurlencode($siteId) . '/cdn', null, '');
        $on = (bool) ($row['enabled'] ?? false);
        return [
            'on' => $on,
            'tier' => (string) ($row['tier'] ?? ''),
            'reason' => $on ? '' : ((string) ($row['off_reason'] ?? '') ?: 'unknown'),
            'provider' => (string) ($row['provider'] ?? ''),
        ];
    }

    /**
     * Every service on your account, every page read (the import helper, P7-218).
     *
     * `services()` returns one page; this follows `next_cursor` until the platform says
     * there is no more, so a billing system importing existing accounts sees all of them.
     *
     * @return array<int,array<string,mixed>> Every service row.
     */
    public function allServices(): array
    {
        $rows = [];
        $cursor = '';
        $seen = [];
        do {
            $page = $this->services($cursor);
            foreach (($page['data'] ?? []) as $row) {
                $rows[] = $row;
            }
            $cursor = (string) ($page['page']['next_cursor'] ?? '');
            if ($cursor !== '' && isset($seen[$cursor])) {
                throw new RuntimeException('The platform repeated a page cursor; import stopped.');
            }
            $seen[$cursor] = true;
        } while ($cursor !== '');
        return $rows;
    }

    /**
     * The packages this service could move onto, and what each costs you.
     *
     * @param string $siteId Zinn site id.
     * @return array<string,mixed>
     */
    public function packages(string $siteId): array
    {
        return $this->request('GET', '/v1/reseller/services/' . rawurlencode($siteId) . '/package', null, '');
    }

    /**
     * Move a service onto another package (change plan), by plan CODE.
     *
     * The newest active version of the plan is applied, so a re-priced plan is never sold at
     * its old price. The key makes a retried change a no-op rather than a second change.
     *
     * @param string $siteId   Zinn site id.
     * @param string $planCode The plan to move onto.
     * @return array<string,mixed>
     */
    public function package(string $siteId, string $planCode): array
    {
        if (trim($planCode) === '') {
            throw new RuntimeException('A plan code is required to change a package.');
        }
        return $this->post(
            '/v1/reseller/services/' . rawurlencode($siteId) . '/package',
            ['plan_code' => trim($planCode)],
            'package-' . $siteId . '-' . trim($planCode)
        );
    }

    /**
     * Switch the site's PHP version (e.g. `8.3`).
     *
     * @param string $siteId     Zinn site id.
     * @param string $phpVersion The version to run.
     * @return array<string,mixed>
     */
    public function phpVersion(string $siteId, string $phpVersion): array
    {
        if (trim($phpVersion) === '') {
            throw new RuntimeException('A PHP version is required.');
        }
        return $this->request(
            'PUT',
            '/v1/sites/' . rawurlencode($siteId) . '/php-version',
            ['php_version' => trim($phpVersion)],
            ''
        );
    }

    /**
     * Set the WordPress administrator's password on the site.
     *
     * Zinn hosting itself is signed into with `signInLink()`, not a password; this changes
     * the first WordPress account holding the `administrator` role.
     *
     * @param string $siteId   Zinn site id.
     * @param string $password The new password.
     * @return array<string,mixed>
     */
    public function password(string $siteId, string $password): array
    {
        if ($password === '') {
            throw new RuntimeException('No new password was supplied, so nothing was changed.');
        }
        $base = '/v1/sites/' . rawurlencode($siteId);
        $users = $this->request('GET', $base . '/wordpress/users', null, '');
        foreach (($users['data'] ?? []) as $user) {
            $roles = $user['roles'] ?? [];
            if (is_array($roles) && in_array('administrator', $roles, true)) {
                return $this->request(
                    'PUT',
                    $base . '/wordpress/users/' . rawurlencode((string) $user['id']) . '/password',
                    ['password' => $password],
                    ''
                );
            }
        }
        throw new RuntimeException(
            'This site has no WordPress administrator account, so there is no password to change.'
        );
    }

    /**
     * Purge the site's cache.
     *
     * @param string $siteId Zinn site id.
     * @return array<string,mixed>
     */
    public function purgeCache(string $siteId): array
    {
        return $this->post('/v1/sites/' . rawurlencode($siteId) . '/cache/purge', []);
    }

    /**
     * Take a backup of the site now.
     *
     * @param string $siteId Zinn site id.
     * @return array<string,mixed>
     */
    public function backup(string $siteId): array
    {
        return $this->post('/v1/sites/' . rawurlencode($siteId) . '/backups', []);
    }

    /**
     * POST a JSON body with an idempotency key.
     *
     * @param string              $path           API path.
     * @param array<string,mixed> $body           JSON body.
     * @param string              $idempotencyKey Your own stable key for this operation.
     * @return array<string,mixed>
     */
    private function post(string $path, array $body, string $idempotencyKey = ''): array
    {
        return $this->request('POST', $path, $body, $idempotencyKey);
    }

    /**
     * The headers one request carries.
     *
     * @param bool   $hasBody        Whether a JSON body is being sent.
     * @param string $idempotencyKey Idempotency key, or an empty string.
     * @return array<int,string>
     */

    /**
     * The `Idempotency-Key` a request actually carries.
     *
     * ⛔⛔ THE CALLER'S KEY NAMES THE OPERATION; THE BODY HASH SAYS WHICH ONE (D18635).
     * The module's keys are stable per service (`whmcs-site-42`), per client (`whmcs-org-7`)
     * and per plan — which is right for a retry and wrong for everything else, because the
     * platform fingerprints the BODY and answers a key reused with a different one:
     *
     *     {"result":"error","message":"Idempotency-Key reused with a different request body."}
     *
     * Measured inside WHMCS 9.0.7 on 2026-09-02: terminate a service, re-order it on a new
     * domain, and the create is refused — for the full 24-hour replay window, on the one
     * button that sells anything. The same trap fires when a client's company name is edited
     * (the org body changes) or a product's billing interval is switched.
     *
     * ⭐ Hashing the body REMOVES the class rather than patching three call sites, and it
     * keeps the property the keys exist for: a genuine retry sends the same bytes, so it
     * still replays; a different request is a different operation and is allowed to proceed.
     * Fixing the three call sites individually would have been an enumeration of the cases
     * somebody thought of (§2.24).
     *
     * @param string                   $logicalKey The caller's key, or an empty string.
     * @param array<string,mixed>|null $body       The JSON body, or null.
     * @return string
     */

    /**
     * Your SEO and AI product price list: what YOUR clients pay (docs/1480).
     *
     * Every SEO data and done-for-you SEO product you can resell, with our list price, your
     * cost after your reseller discount, your own price and your margin, all integers in
     * minor units of `currency`. `groups` holds your two on/off switches; a product in a
     * group that is off is refused by `orderExtra()`.
     *
     * @param string $currency ISO 4217 code, e.g. `GBP`. Empty for your account's currency.
     * @return array<string,mixed> `{currency, groups: [...], items: [...]}`
     */
    public function extraPrices(string $currency = ''): array
    {
        $currency = strtoupper(trim($currency));
        return $this->request(
            'GET',
            '/v1/reseller/extra-prices' . ($currency === '' ? '' : '?currency=' . rawurlencode($currency)),
            null,
            ''
        );
    }

    /**
     * The body of `orderExtra()`: ALWAYS `billed_to: reseller` (docs/1480 RS-4).
     *
     * ⛔⛔ Never drop `billed_to`. The platform's default for this call is `client`: left
     * out, the product is CHARGED TO YOUR CLIENT'S SAVED CARD at your price for them, as if
     * they bought it themselves. A billing module bills the client itself, so it must
     * always send `reseller` (the product then bills to you at your cost on your wholesale
     * statement). integrations/tests/ClientBehaviourTest.php fails for any client that
     * drops it.
     *
     * @param string $extraCode      The product code, from `extraPrices()`.
     * @param string $orderReference Your own stable id for this order (an addon or invoice
     *                               line id, `[A-Za-z0-9._:-]`, at most 64). A repeat with the
     *                               same reference returns the first purchase.
     * @param string $siteId         The client's site the product is for, or empty.
     * @return array<string,string>
     */
    public static function extraOrderBody(string $extraCode, string $orderReference, string $siteId = ''): array
    {
        $extraCode      = trim($extraCode);
        $orderReference = trim($orderReference);
        if ($extraCode === '' || $orderReference === '') {
            throw new \RuntimeException(
                'A product code and your own order reference are both required to order an '
                . 'SEO product for a client.'
            );
        }
        $body = [
            'extra_code'      => $extraCode,
            'billed_to'       => 'reseller',
            'order_reference' => $orderReference,
        ];
        if (trim($siteId) !== '') {
            $body['site_id'] = trim($siteId);
        }
        return $body;
    }

    /**
     * Order an SEO or AI product for one of your clients, billed to YOU, never the client's
     * card (the body is `extraOrderBody()`, always `billed_to: reseller`). It runs and bills
     * on your wholesale statement at your cost until `stopExtra()`.
     *
     * @param string $orgId          The client organisation id.
     * @param string $extraCode      The product code, from `extraPrices()`.
     * @param string $orderReference Your own stable id for this order.
     * @param string $siteId         The client's site the product is for, or empty.
     * @return array<string,mixed> `{purchase_id, extra_code, status, amount_minor, currency, billed_to}`
     */
    public function orderExtra(string $orgId, string $extraCode, string $orderReference, string $siteId = ''): array
    {
        $body = self::extraOrderBody($extraCode, $orderReference, $siteId);
        return $this->post(
            '/v1/reseller/clients/' . rawurlencode($orgId) . '/extras',
            $body,
            'extra-' . $orgId . '-' . $body['order_reference']
        );
    }

    /**
     * Stop a product you ordered with `orderExtra()`; it leaves your next statement.
     *
     * @param string $orgId      The client organisation id.
     * @param string $purchaseId The `purchase_id` `orderExtra()` returned.
     * @return array<string,mixed>
     */
    public function stopExtra(string $orgId, string $purchaseId): array
    {
        return $this->request(
            'DELETE',
            '/v1/reseller/clients/' . rawurlencode($orgId) . '/extras/' . rawurlencode($purchaseId),
            null,
            ''
        );
    }

    /**
     * The bytes a JSON body is sent as.
     *
     * ⛔⛔ AN EMPTY PHP ARRAY IS A JSON **LIST**, AND THE PLATFORM REFUSES ONE (D18636).
     * `json_encode([])` is `[]`, not `{}`, so every call this module makes with no fields —
     * unsuspend, single sign-on, take backup, purge cache — sent a list where an object was
     * required and came back:
     *
     *     422 non_field_errors: Invalid data. Expected a dictionary, but got list.
     *
     * Measured through a real WHMCS on 2026-09-02: **Purge Cache had never worked**, from the
     * admin page or the client area, and neither had the other three. It is D17360's shape
     * exactly — a body the platform will not accept — and it survived because the suite
     * asserts the body as a PHP array, where `[]` and "an empty object" are the same value.
     * Only the wire tells them apart.
     *
     * ⭐ Fixed here rather than at the four call sites, and the difference matters: passing
     * `new stdClass()` at each one is an enumeration of the calls somebody remembered, and the
     * fifth would be wrong again (§2.24).
     *
     * @param array<string,mixed>|null $body The JSON body, or null for none.
     * @return string|null
     */
    public static function encodeBody(?array $body): ?string
    {
        if ($body === null) {
            return null;
        }
        // An empty array is the only ambiguous case: PHP cannot tell "no fields" from
        // "an empty list", and JSON must.
        return $body === [] ? '{}' : json_encode($body, JSON_THROW_ON_ERROR);
    }

    public static function idempotencyKeyFor(string $logicalKey, ?array $body): string
    {
        if ($logicalKey === '') {
            return '';
        }
        $encoded = $body === null ? '' : (string) json_encode($body);
        return $logicalKey . '-' . substr(sha1($encoded), 0, 10);
    }

    /**
     * P7-222: check that a webhook POST really came from Zinn Digital, and is fresh.
     *
     * Every delivery to an address you subscribed (POST /v1/reseller/webhook-subscriptions)
     * carries:
     *   X-Zinn-Signature: sha256=<hex HMAC-SHA256 over "<X-Zinn-Timestamp>.<raw body>">
     *   X-Zinn-Timestamp: unix seconds
     *   X-Zinn-Delivery:  `<subscription id>:<event id>`, the same on every retry (de-duplicate on it)
     *   X-Zinn-Event:     the event type
     * The secret is the one shown ONCE when the subscription was created.
     *
     * ⛔ Pass the RAW body exactly as received (`file_get_contents('php://input')`), never a
     * re-encoded `json_decode` result: re-encoding changes spacing and the MAC no longer matches.
     * The timestamp is inside the MAC, so an old captured delivery cannot be replayed once it
     * is older than $maxAgeSeconds.
     *
     * @param string               $rawBody       The request body, byte for byte.
     * @param array<string,string|array<int,string>> $headers Request headers (any case), e.g. getallheaders().
     * @param string               $secret        The subscription's signing secret.
     * @param int                  $maxAgeSeconds Reject deliveries older (or further ahead) than this.
     * @param int|null             $now           Unix time to check against (tests only).
     * @return bool True only for a correctly signed, fresh delivery.
     */
    public static function verifyWebhook(
        string $rawBody,
        array $headers,
        string $secret,
        int $maxAgeSeconds = 300,
        ?int $now = null
    ): bool {
        if ($secret === '') {
            return false;
        }
        $lower = [];
        foreach ($headers as $name => $value) {
            $lower[strtolower((string) $name)] = is_array($value) ? (string) reset($value) : (string) $value;
        }
        $timestamp = $lower['x-zinn-timestamp'] ?? '';
        $signature = $lower['x-zinn-signature'] ?? '';
        if (!ctype_digit($timestamp)) {
            return false;
        }
        $now = $now ?? time();
        if (abs($now - (int) $timestamp) > $maxAgeSeconds) {
            return false;
        }
        $expected = 'sha256=' . hash_hmac('sha256', $timestamp . '.' . $rawBody, $secret);
        return hash_equals($expected, $signature);
    }

    /**
     * P7-222: the event inside one verified webhook body (D105310).
     *
     * Every POST is our webhook envelope `{id, type, topic, org_id, subject, text, html, data}`
     * and the reseller event is its `data`: `{id, type, occurred_at, data: {service_id,
     * client_org_id, status, ...}}`. Read the service from `webhookEvent($body)['data']`,
     * never from the envelope. A body that is already a bare event comes back as it is.
     *
     * @param array<string,mixed> $body The decoded body (`json_decode($raw, true)`).
     * @return array<string,mixed>
     */
    public static function webhookEvent(array $body): array
    {
        $inner = $body['data'] ?? null;
        if (is_array($inner) && is_string($inner['type'] ?? null) && is_array($inner['data'] ?? null)) {
            return $inner;
        }
        return $body;
    }

    public function headers(bool $hasBody, string $idempotencyKey): array
    {
        $headers = [
            'Authorization: Bearer ' . $this->key,
            'Accept: application/json',
            'User-Agent: ClientSitePanel-PHP/' . self::MODULE_VERSION,
        ];
        if ($hasBody) {
            $headers[] = 'Content-Type: application/json';
        }
        if ($idempotencyKey !== '') {
            $headers[] = 'Idempotency-Key: ' . $idempotencyKey;
        }
        return $headers;
    }

    /**
     * Turn a status + raw body into decoded data, or throw with the API's own message.
     *
     * @param int    $status HTTP status.
     * @param string $raw    Raw response body.
     * @return array<string,mixed>
     */
    public function interpret(int $status, string $raw): array
    {
        $decoded = json_decode($raw, true);
        if ($status >= 200 && $status < 300) {
            return is_array($decoded) ? $decoded : [];
        }
        $message = '';
        if (is_array($decoded) && isset($decoded['error']['message'])) {
            $message = (string) $decoded['error']['message'];
        }
        if ($message === '') {
            // ⛔⛔ A 5xx IS OUR FAULT AND THE OLD SENTENCE READ LIKE THE RESELLER'S (D18637).
            // "The hosting platform answered with status 500." names no cause and no next
            // step, so a reseller re-checks their key, their product and their plan — none of
            // which is wrong. Measured on 2026-09-02: three buttons answered 500 on a site
            // whose vendor account was missing, and the platform's own log carried a perfect
            // sentence saying exactly that, which the response body did not.
            $message = $status >= 500
                ? 'The hosting platform had a fault of its own (HTTP ' . $status . '), so '
                    . 'nothing here is wrong with your settings. It is safe to try again in a '
                    . 'few minutes; if it keeps happening, send Zinn support this service and '
                    . 'the time you pressed it.'
                : 'The hosting platform answered with status ' . $status . '.';
        }
        // ⛔⛔ THE `details` ARRAY IS THE HALF THAT SAYS WHAT TO DO, AND IT USED TO BE
        // DISCARDED. A validation failure's top-level message is deliberately generic —
        // "The request was well-formed but failed validation." — because the platform puts
        // the actionable half in `details`: which field, and why. Dropping it left a
        // reseller's admin staring at a sentence that names nothing, on the one screen
        // where they are trying to work out what to change (D17362).
        $message .= self::detailSuffix($decoded);
        // ⛔⛔ THE STATUS TRAVELS WITH THE MESSAGE, AND WITHOUT IT A TERMINATION DELETED
        // NOTHING (D18633). A caller that has to decide *"is this gone, or did I fail to
        // ask?"* cannot read a sentence — and reading every failure as "gone" is the
        // reassuring direction (§2.44). Measured live: a transient `502` on the pre-delete
        // lookup made WHMCS mark a service Terminated while the site kept running and the
        // reseller kept being invoiced for it.
        //
        // ⭐ Carried as the exception CODE rather than a new exception class: every existing
        // `catch (RuntimeException)` and every message assertion is unchanged, and a caller
        // that does not care never sees it. A transport failure keeps code 0 — deliberately
        // NOT a status, because "we never got an answer" is a different fact from any status.
        throw new RuntimeException($message, $status);
    }

    /**
     * The ` (field: reason)` tail appended to a refusal, or an empty string.
     *
     * ⛔ Deduplicated and capped. A bulk refusal can carry a `details` entry per row, and a
     * WHMCS module's returned string is rendered into an admin page — an unbounded paste of
     * fifty identical reasons is a message nobody reads, which is the same outcome as
     * having no message at all.
     *
     * ⭐ `code: "none"` entries carry a bare VALUE rather than a sentence — the platform
     * uses them to attach numbers to an error (`max_sites: 0`, `sites_in_use: 0` on
     * `PLAN_REQUIRED`) — so they are rendered as `field: value`, which is what they mean.
     *
     * @param mixed $decoded The decoded response body.
     * @return string
     */
    private static function detailSuffix($decoded): string
    {
        if (!is_array($decoded) || !isset($decoded['error']['details'])) {
            return '';
        }
        $details = $decoded['error']['details'];
        if (!is_array($details)) {
            return '';
        }
        $parts = [];
        foreach ($details as $entry) {
            if (!is_array($entry)) {
                continue;
            }
            $field = trim((string) ($entry['field'] ?? ''));
            $reason = trim((string) ($entry['message'] ?? ''));
            if ($field === '' && $reason === '') {
                continue;
            }
            $part = $field === '' ? $reason : $field . ': ' . $reason;
            if (!in_array($part, $parts, true)) {
                $parts[] = $part;
            }
            if (count($parts) === 5) {
                break;
            }
        }
        return $parts === [] ? '' : ' (' . implode('; ', $parts) . ')';
    }

    /**
     * Perform the call.
     *
     * @param string                   $method         HTTP method.
     * @param string                   $path           API path.
     * @param array<string,mixed>|null $body           JSON body, or null.
     * @param string                   $idempotencyKey Idempotency key, or an empty string.
     * @return array<string,mixed>
     */
    protected function request(string $method, string $path, ?array $body, string $idempotencyKey): array
    {
        $idempotencyKey = self::idempotencyKeyFor($idempotencyKey, $body);
        self::requireCurl();
        $ch = curl_init($this->base . $path);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => $this->headers($body !== null, $idempotencyKey),
            CURLOPT_TIMEOUT => $idempotencyKey === '' ? self::TIMEOUT : self::PROVISION_TIMEOUT,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
        ]);
        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, self::encodeBody($body));
        }
        $raw = curl_exec($ch); // php-fn-guard-ok: requireCurl() above refuses unless canCall('curl_exec').
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $transportError = curl_error($ch);
        curl_close($ch);

        if ($raw === false) {
            // ⛔⛔ A KEYED WRITE THAT DID NOT ANSWER IS NOT A WRITE THAT DID NOT HAPPEN
            // (D18631). "Could not reach" reads as *nothing happened*, and the reseller's
            // natural response to that is to cancel an order whose hosting is already live.
            if ($idempotencyKey !== '') {
                throw new RuntimeException(
                    'The hosting platform did not answer in time (' . $transportError . '). '
                    . 'The operation may still have completed — wait a minute and press the '
                    . 'same button again. It carries an idempotency key, so a repeat returns '
                    . 'the same account rather than creating a second one.'
                );
            }
            throw new RuntimeException('Could not reach the hosting platform: ' . $transportError);
        }
        return $this->interpret($status, (string) $raw);
    }

    /**
     * Whether this server's PHP lets us call `$fn`: it exists AND it is not in the host's
     * `disable_functions`.
     *
     * ⛔⛔ On PHP 8 a disabled function is UNDEFINED, so calling it is a fatal error that `@`
     * does not stop (V1 ticket 13692, docs/72 D35246). A billing panel on a hardened host
     * would show the admin a blank page instead of a reason. PHP 7 keeps a disabled function
     * "existing", which is why the list is read as well.
     *
     * @param string $fn Function name.
     * @return bool
     */
    private static function canCall(string $fn): bool
    {
        if (!function_exists($fn)) {
            return false;
        }
        $off = array_map('trim', explode(',', strtolower((string) ini_get('disable_functions'))));
        return !in_array(strtolower($fn), $off, true);
    }

    /**
     * Refuse, with the reason, when this server cannot make an HTTPS call at all. Nothing was
     * sent, so it is safe to fix the host and press the same button again.
     *
     * @return void
     */
    private static function requireCurl(): void
    {
        if (!self::canCall('curl_init') || !self::canCall('curl_exec')) {
            throw new RuntimeException(
                'This server\'s PHP cannot make HTTPS calls: the curl extension is missing or '
                . 'curl_init/curl_exec is listed in disable_functions, so the request was not sent. '
                . 'Ask your host to enable curl, then press the same button again.'
            );
        }
    }
}
