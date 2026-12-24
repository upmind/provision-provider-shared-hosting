<?php

declare(strict_types=1);

namespace Upmind\ProvisionProviders\SharedHosting\Tests\Unit\Zinn;

use Illuminate\Support\Facades\Validator;
use Illuminate\Translation\ArrayLoader;
use Illuminate\Translation\Translator;
use Illuminate\Validation\Factory as ValidatorFactory;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;
use RuntimeException;
use Upmind\ProvisionBase\Exception\ProvisionFunctionError;
use Upmind\ProvisionBase\Provider\DataSet\RuleParser;
use Upmind\ProvisionBase\Provider\DataSet\Validator as DataSetValidator;
use Upmind\ProvisionProviders\SharedHosting\Zinn\Api;
use Upmind\ProvisionProviders\SharedHosting\Zinn\Data\Configuration;
use Upmind\ProvisionProviders\SharedHosting\Zinn\Provider;

/**
 * The Zinn provider's white-label messages and its PSR-3 request/response logging.
 */
class ProviderTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        $factory = new ValidatorFactory(new Translator(new ArrayLoader(), 'en'));
        $factory->resolver(function ($translator, $data, $rules, $messages, $customAttributes) use ($factory) {
            return new DataSetValidator($factory, $translator, $data, $rules, $messages, $customAttributes);
        });

        Validator::swap($factory);
        RuleParser::setValidator($factory->make([], []));
    }

    public function testErrorSentencesNameNoBrand(): void
    {
        $this->assertSame('An API key is required.', Provider::unbranded('A Zinn API key is required.'));
        $this->assertSame(
            'If it keeps happening, send support this service.',
            Provider::unbranded('If it keeps happening, send Zinn support this service.')
        );
        $this->assertSame('The hosting platform said no.', Provider::unbranded('The hosting platform said no.'));
    }

    public function testUnsupportedFunctionRefusesWithoutTheBrand(): void
    {
        $provider = new Provider(Configuration::create(['api_key' => 'zdk_test_unit']));

        try {
            $provider->revokeReseller(\Upmind\ProvisionProviders\SharedHosting\Data\AccountUsername::create([
                'username' => 'site-1',
            ]));
            $this->fail('revokeReseller() should refuse');
        } catch (ProvisionFunctionError $e) {
            $this->assertStringNotContainsString('Zinn', $e->getMessage());
        }
    }

    public function testTerminateOfAnAlreadyDeletedSiteSucceeds(): void
    {
        $result = $this->providerWhoseTerminateThrows(404)->terminate(
            \Upmind\ProvisionProviders\SharedHosting\Data\AccountUsername::create(['username' => 'site-1'])
        );

        $this->assertSame('Site already deleted', $result->getMessage());
    }

    public function testTerminateWithNoAnswerStaysAnError(): void
    {
        $this->expectException(ProvisionFunctionError::class);

        $this->providerWhoseTerminateThrows(503)->terminate(
            \Upmind\ProvisionProviders\SharedHosting\Data\AccountUsername::create(['username' => 'site-1'])
        );
    }

    private function providerWhoseTerminateThrows(int $status): Provider
    {
        $api = new class ($status) extends \ZinnProvisioning {
            private int $status;

            public function __construct(int $status)
            {
                parent::__construct('zdk_test_unit', 'http://127.0.0.1:9');
                $this->status = $status;
            }

            public function terminate(string $siteId): array
            {
                throw new RuntimeException('The platform answered with status ' . $this->status . '.', $this->status);
            }
        };

        return new class (Configuration::create(['api_key' => 'zdk_test_unit']), $api) extends Provider {
            public function __construct(Configuration $configuration, \ZinnProvisioning $api)
            {
                parent::__construct($configuration);
                $this->api = $api;
            }
        };
    }

    public function testRequestsAreLoggedWithPasswordsMaskedAndNoKey(): void
    {
        $logger = new class extends AbstractLogger {
            /** @var string[] */
            public array $lines = [];

            public function log($level, $message, array $context = []): void
            {
                $this->lines[] = $level . ' ' . $message . ' ' . json_encode($context);
            }
        };
        // Port 9 on loopback refuses at once, so the request fails without leaving the machine.
        $api = new Api('zdk_test_secretkey', 'http://127.0.0.1:9', $logger);
        $request = new \ReflectionMethod($api, 'request');
        $request->setAccessible(true);

        try {
            $request->invoke($api, 'POST', '/v1/example', ['password' => 'hunter2', 'name' => 'a'], '');
            $this->fail('the request should fail');
        } catch (RuntimeException $e) {
            // expected
        }

        $log = implode("\n", $logger->lines);
        $this->assertStringContainsString('debug Zinn API request: POST /v1/example', $log);
        $this->assertStringContainsString('debug Zinn API error: POST /v1/example', $log);
        $this->assertStringContainsString('"name":"a"', $log);
        $this->assertStringNotContainsString('hunter2', $log);
        $this->assertStringNotContainsString('zdk_test_secretkey', $log);
    }
}
