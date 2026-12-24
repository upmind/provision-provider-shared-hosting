<?php

declare(strict_types=1);

namespace Upmind\ProvisionProviders\SharedHosting\Zinn\Data;

use Upmind\ProvisionBase\Provider\DataSet\DataSet;
use Upmind\ProvisionBase\Provider\DataSet\Rules;

/**
 * What an Upmind admin enters once for the Zinn Digital® provider.
 *
 * @property-read string $api_key Reseller API key (`zdk_live_...`), made in the Zinn dashboard
 * @property-read string|null $api_url API address; the neutral default names no brand
 * @property-read string|null $product_line `mainstream` (default) or `footprint_free`
 * @property-read string|null $stack_type `wordpress` (default), `php`, `static` ...
 * @property-read string|null $billing_interval Your wholesale interval: `monthly` (default) or `annual`
 *
 * @author Neil Lock — CEO, Zinn Digital® Ltd
 * @link https://zinndigital.com
 * @license GPL-2.0-or-later
 */
class Configuration extends DataSet
{
    public const DEFAULT_API_URL = 'https://api.clientsitepanel.com';

    public static function rules(): Rules
    {
        return new Rules([
            'api_key' => ['required', 'string'],
            'api_url' => ['nullable', 'url'],
            'product_line' => ['nullable', 'string', 'in:mainstream,footprint_free'],
            'stack_type' => ['nullable', 'string'],
            'billing_interval' => ['nullable', 'string', 'in:monthly,annual'],
        ]);
    }
}
