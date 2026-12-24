# Zinn Digital® provider

Sell [Zinn Digital®](https://zinndigital.com) managed WordPress, PHP and static hosting from an
Upmind shop, through the Zinn reseller API.

The provider is built on the Zinn PHP library (`src/Zinn/ZinnProvisioning.php`, the same library
the Zinn WHMCS, HostBill, Blesta and ClientExec modules ship), so an Upmind order asks the
platform for exactly what those modules ask for. Every API request and response is logged at
debug level through the provider's PSR-3 logger; the API key is sent in a header and is never
logged, and passwords and one-time sign-in links are masked.

## Setup

1. Become a Zinn reseller and create an API key in the Zinn dashboard (Reseller, API keys). The
   key needs: `org.create`, `sites.create`, `sites.view`, `sites.delete`, `reseller.view`,
   `reseller.provision`, `sites.panel_access`.
2. In Upmind, add a Shared Hosting provision configuration for **Zinn Digital** with:

| Field              | Required | Meaning                                                           |
| ------------------ | -------- | ----------------------------------------------------------------- |
| `api_key`          | yes      | Your reseller API key (`zdk_live_...`)                            |
| `api_url`          | no       | Defaults to `https://api.clientsitepanel.com`, a white-label host |
| `product_line`     | no       | `mainstream` (default) or `footprint_free`                        |
| `stack_type`       | no       | `wordpress` (default), `php`, `static`                            |
| `billing_interval` | no       | Your wholesale interval: `monthly` (default) or `annual`          |

3. Set each Upmind product's package name to a Zinn plan code (`GET /v1/reseller/prices` lists
   the codes available to you, e.g. `mainstream_start`).

## Functions

| Function              | What happens                                                                  |
| --------------------- | ----------------------------------------------------------------------------- |
| `create`              | Client account (or the given `customer_id`), then the plan, then the site     |
| `getInfo`             | The service: domain, plan, suspended or not                                   |
| `getUsage`            | Disk and bandwidth in MB, websites and mailboxes; an unmeasured value is unset |
| `getLoginUrl`         | A one-time sign-in link to the client's hosting dashboard                     |
| `changePassword`      | The site's WordPress administrator password                                   |
| `changePackage`       | Moves the service to another plan code                                        |
| `suspend`/`unSuspend` | A non-payment hold with your reason, applied on the server within minutes     |
| `terminate`           | Schedules the site for deletion                                               |
| `changePrimaryDomain` | Not supported: the main domain is changed in the hosting dashboard            |
| `grantReseller`       | Not supported                                                                 |

The account `username` is the Zinn site id, `customer_id` the client organisation id and
`subscription_id` the plan subscription. A retried `create` sends the same idempotency key, so the
platform returns the site it already made rather than a second one.

Result and error messages never name the platform, so the service can be sold white-label.

## Credits

Neil Lock — CEO, Zinn Digital® Ltd — https://zinndigital.com
