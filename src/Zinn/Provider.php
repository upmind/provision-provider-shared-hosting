<?php

declare(strict_types=1);

namespace Upmind\ProvisionProviders\SharedHosting\Zinn;

use RuntimeException;
use Upmind\ProvisionBase\Provider\Contract\ProviderInterface;
use Upmind\ProvisionBase\Provider\DataSet\AboutData;
use Upmind\ProvisionProviders\SharedHosting\Category;
use Upmind\ProvisionProviders\SharedHosting\Data\AccountInfo;
use Upmind\ProvisionProviders\SharedHosting\Data\AccountUsage;
use Upmind\ProvisionProviders\SharedHosting\Data\AccountUsername;
use Upmind\ProvisionProviders\SharedHosting\Data\ChangePackageParams;
use Upmind\ProvisionProviders\SharedHosting\Data\ChangePasswordParams;
use Upmind\ProvisionProviders\SharedHosting\Data\ChangePrimaryDomainParams;
use Upmind\ProvisionProviders\SharedHosting\Data\CreateParams;
use Upmind\ProvisionProviders\SharedHosting\Data\EmptyResult;
use Upmind\ProvisionProviders\SharedHosting\Data\GetLoginUrlParams;
use Upmind\ProvisionProviders\SharedHosting\Data\GrantResellerParams;
use Upmind\ProvisionProviders\SharedHosting\Data\LoginUrl;
use Upmind\ProvisionProviders\SharedHosting\Data\ResellerPrivileges;
use Upmind\ProvisionProviders\SharedHosting\Data\SuspendParams;
use Upmind\ProvisionProviders\SharedHosting\Data\UnitsConsumed;
use Upmind\ProvisionProviders\SharedHosting\Data\UsageData;
use Upmind\ProvisionProviders\SharedHosting\Zinn\Data\Configuration;

if (!class_exists(\ZinnProvisioning::class, false)) {
    require_once __DIR__ . '/ZinnProvisioning.php';
}

/**
 * P7-228: sell Zinn Digital® hosting from Upmind.
 *
 * Built on the Zinn PHP library (`ZinnProvisioning.php`, a verbatim copy of
 * `integrations/generic/ZinnProvisioning.php` kept identical by a test), so this provider asks
 * the platform for exactly what the WHMCS, HostBill, Blesta and ClientExec modules ask for.
 *
 * Upmind's account `username` is the Zinn site id, `customer_id` the client organisation id and
 * `subscription_id` the plan subscription: every later call is keyed on the site id.
 *
 * @author Neil Lock — CEO, Zinn Digital® Ltd
 * @link https://zinndigital.com
 * @license GPL-2.0-or-later
 */
class Provider extends Category implements ProviderInterface
{
    protected Configuration $configuration;

    protected ?\ZinnProvisioning $api = null;

    public function __construct(Configuration $configuration)
    {
        $this->configuration = $configuration;
    }

    public static function aboutProvider(): AboutData
    {
        return AboutData::create()
            ->setName('Zinn Digital')
            ->setDescription('Sell managed WordPress, PHP and static hosting through the Zinn reseller API');
    }

    public function create(CreateParams $params): AccountInfo
    {
        $domain = strtolower(trim((string) $params->domain));
        if ($domain === '') {
            $this->errorResult('A domain is required to create a hosting account.');
        }
        $package = trim((string) $params->package_name);
        $reference = trim((string) ($params->customer_reference ?: $params->email));

        return $this->call(function () use ($params, $domain, $package, $reference): AccountInfo {
            $api = $this->api();
            $org = trim((string) $params->customer_id);
            if ($org === '') {
                $org = $api->account($reference, (string) ($params->customer_name ?: $params->email));
            }
            // ⛔ plan() before provision(): a site without a subscription carries no plan, so no
            // wholesale line and no allowances (D17700). The library refuses the other order.
            $subscription = $api->plan($org, $package, $this->interval());
            // A retried create (Upmind retries a failed function) reuses the same key, so the
            // platform answers with the site it already made instead of making a second one.
            $serviceRef = substr(hash('sha256', $org . '|' . $domain . '|' . $package), 0, 32);
            $site = $api->provision(
                $serviceRef,
                $org,
                $domain,
                (string) ($this->configuration->product_line ?: 'mainstream'),
                (string) ($this->configuration->stack_type ?: 'wordpress'),
                '',
                '',
                $subscription
            );

            return $this->accountInfo([
                'site_id' => $site,
                'client_org_id' => $org,
                'primary_domain' => $domain,
                'plan_code' => $package,
                'status' => 'pending',
            ])->setSubscriptionId($subscription);
        });
    }

    public function getInfo(AccountUsername $params): AccountInfo
    {
        return $this->call(fn (): AccountInfo => $this->accountInfo($this->api()->usage($params->username)));
    }

    public function getUsage(AccountUsername $params): AccountUsage
    {
        return $this->call(function () use ($params): AccountUsage {
            $row = $this->api()->usage($params->username);

            return AccountUsage::create()->setUsageData(UsageData::create()
                ->setDiskMb(self::megabytes($row['disk_used_bytes'] ?? null))
                ->setBandwidthMb(self::megabytes($row['bandwidth_used_bytes'] ?? null))
                ->setWebsites(self::units($row['client_site_count'] ?? null))
                ->setMailboxes(self::units($row['mailbox_count'] ?? null)));
        });
    }

    public function getLoginUrl(GetLoginUrlParams $params): LoginUrl
    {
        return $this->call(fn (): LoginUrl => LoginUrl::create()
            ->setType('url')
            ->setLoginUrl($this->api()->signInLink($params->username)));
    }

    public function changePassword(ChangePasswordParams $params): EmptyResult
    {
        return $this->call(function () use ($params): EmptyResult {
            $this->api()->password($params->username, $params->password);

            return EmptyResult::create()->setMessage('Password changed');
        });
    }

    public function changePackage(ChangePackageParams $params): AccountInfo
    {
        return $this->call(function () use ($params): AccountInfo {
            $this->api()->package($params->username, $params->package_name);

            return $this->accountInfo($this->api()->usage($params->username));
        });
    }

    public function changePrimaryDomain(ChangePrimaryDomainParams $params): AccountInfo
    {
        $this->errorResult('The main domain of this site is changed in the hosting dashboard, not from the billing panel.');
    }

    public function suspend(SuspendParams $params): AccountInfo
    {
        return $this->call(function () use ($params): AccountInfo {
            $this->api()->suspend($params->username, (string) ($params->reason ?? ''));
            // The answer is 202: the hold is applied on the site's server within minutes. The
            // order is suspended from now, so say so rather than echo the still-`active` row.
            return $this->accountInfo($this->api()->usage($params->username))
                ->setSuspended(true)
                ->setSuspendReason($params->reason ?: null);
        });
    }

    public function unSuspend(AccountUsername $params): AccountInfo
    {
        return $this->call(function () use ($params): AccountInfo {
            $this->api()->unsuspend($params->username);

            return $this->accountInfo($this->api()->usage($params->username))
                ->setSuspended(false)
                ->setSuspendReason(null);
        });
    }

    public function terminate(AccountUsername $params): EmptyResult
    {
        return $this->call(function () use ($params): EmptyResult {
            try {
                $this->api()->terminate($params->username);
            } catch (RuntimeException $e) {
                // Only a 404 means "already gone"; a 5xx or a transport failure (code 0) is
                // "we never got an answer" and must stay an error, or a running site would
                // be marked terminated while it is still billed.
                if ($e->getCode() !== 404) {
                    throw $e;
                }

                return EmptyResult::create()->setMessage('Site already deleted');
            }

            return EmptyResult::create()->setMessage('Site scheduled for deletion');
        });
    }

    public function grantReseller(GrantResellerParams $params): ResellerPrivileges
    {
        $this->errorResult('These hosting accounts do not take reseller privileges.');
    }

    public function revokeReseller(AccountUsername $params): ResellerPrivileges
    {
        $this->errorResult('These hosting accounts do not take reseller privileges.');
    }

    /** The library client (with PSR-3 debug logging), made once per provider instance. */
    protected function api(): \ZinnProvisioning
    {
        return $this->api ??= new Api(
            (string) $this->configuration->api_key,
            (string) ($this->configuration->api_url ?: Configuration::DEFAULT_API_URL),
            $this->getLogger()
        );
    }

    private function interval(): string
    {
        return (string) ($this->configuration->billing_interval ?: 'monthly');
    }

    /**
     * Run one platform call; the library's sentence becomes Upmind's error, never a stack trace.
     *
     * ⛔ The platform is resold white-label, so the sentence a customer reads names no brand
     * (Upmind's provider rules): the brand is taken out here, the original stays in the debug.
     *
     * @template T
     * @param callable(): T $fn
     * @return T
     */
    private function call(callable $fn)
    {
        try {
            return $fn();
        } catch (RuntimeException $e) {
            $this->errorResult(self::unbranded($e->getMessage()), [], ['error' => $e->getMessage()], $e);
        }
    }

    /** A library or platform sentence with the brand taken out, for a white-label customer. */
    public static function unbranded(string $message): string
    {
        $message = str_replace(['A Zinn API key', 'send Zinn support'], ['An API key', 'send support'], $message);

        return (string) preg_replace('/\bZinn(?: Digital)?(?:®)?\s+/u', '', $message);
    }

    /** @param array<string,mixed> $row A `ResellerServiceDetail` (or the fields create() knows). */
    private function accountInfo(array $row): AccountInfo
    {
        $status = (string) ($row['status'] ?? '');

        return AccountInfo::create()
            ->setServiceIdentifier(isset($row['name']) ? (string) $row['name'] : null)
            ->setCustomerId(isset($row['client_org_id']) ? (string) $row['client_org_id'] : null)
            ->setUsername((string) ($row['site_id'] ?? ''))
            ->setDomain(isset($row['primary_domain']) ? (string) $row['primary_domain'] : null)
            ->setReseller(false)
            ->setServerHostname($this->hostname())
            ->setPackageName((string) ($row['plan_code'] ?? ''))
            ->setSuspended($status === 'suspended');
    }

    private function hostname(): string
    {
        $url = (string) ($this->configuration->api_url ?: Configuration::DEFAULT_API_URL);

        return (string) (parse_url($url, PHP_URL_HOST) ?: $url);
    }

    /** ⛔ A null reading is "not measured", never 0: the usage stays unset, not a green bar. */
    private static function megabytes($bytes): ?UnitsConsumed
    {
        if ($bytes === null) {
            return null;
        }

        return UnitsConsumed::create()->setUsed(round(((int) $bytes) / 1048576, 2))->setLimit(null);
    }

    private static function units($count): ?UnitsConsumed
    {
        return $count === null ? null : UnitsConsumed::create()->setUsed((int) $count)->setLimit(null);
    }
}
