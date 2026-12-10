<?php

declare(strict_types=1);

namespace Upmind\ProvisionProviders\SharedHosting\Tests\Unit\Enhance;

use Carbon\Carbon;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use Psr\Http\Message\RequestInterface;
use Upmind\ProvisionProviders\SharedHosting\Data\GetLoginUrlParams;
use Upmind\ProvisionProviders\SharedHosting\Enhance\Api;
use Upmind\ProvisionProviders\SharedHosting\Enhance\Data\Configuration;
use Upmind\ProvisionProviders\SharedHosting\Enhance\Provider;
use Upmind\ProvisionProviders\SharedHosting\Tests\Unit\TestCase;

/**
 * getLoginUrl() with `type` = `token`, against mocked Enhance API responses.
 *
 * Params and configuration are built with validation disabled, and results are
 * validated by a standalone validator factory, so the tests don't need a
 * Laravel application.
 */
class LoginTokenTest extends TestCase
{
    /**
     * @var array<int, array<string, mixed>>
     */
    protected $history = [];

    protected function setUp(): void
    {
        parent::setUp();

        $this->history = [];
    }

    protected function tearDown(): void
    {
        Carbon::setTestNow();

        parent::tearDown();
    }

    /**
     * @param Response[] $responses
     */
    protected function makeProvider(array $responses): Provider
    {
        $configuration = $this->withoutValidation(Configuration::create([
            'hostname' => 'cp.example.com',
            'org_id' => 'reseller-org-id',
            'access_token' => 'access-token',
        ]));

        $stack = HandlerStack::create(new MockHandler($responses));
        $stack->push(Middleware::history($this->history));

        $api = new Api($configuration);
        $api->setClient(new Client(['handler' => $stack]));

        return new class ($configuration, $api) extends Provider {
            public function __construct(Configuration $configuration, Api $api)
            {
                parent::__construct($configuration);

                $this->api = $api;
            }
        };
    }

    protected function requestAt(int $index): RequestInterface
    {
        return $this->history[$index]['request'];
    }

    public function testGetLoginUrlReturnsSessionToken(): void
    {
        Carbon::setTestNow(Carbon::parse('2026-01-01 12:00:00', 'UTC'));

        $provider = $this->makeProvider([
            new Response(200, ['Content-Type' => 'application/json'], json_encode([
                'items' => [
                    ['id' => 'owner-member-id', 'email' => 'owner@example.com', 'roles' => ['Owner']],
                ],
                'total' => 1,
            ])),
            new Response(201, ['Content-Type' => 'application/json'], json_encode('session-token')),
        ]);

        $result = $provider->getLoginUrl($this->withoutValidation(GetLoginUrlParams::create([
            'customer_id' => 'customer-org-id',
            'username' => 'owner@example.com',
            'user_ip' => '192.0.2.1',
            'type' => 'token',
        ])));

        $this->assertSame('token', $result->type);
        $this->assertSame('session-token', $result->token);
        $this->assertNull($result->login_url);
        $this->assertSame('2026-01-01 12:01:00', $result->expires);

        $this->assertCount(2, $this->history);
        $this->assertSame('GET', $this->requestAt(0)->getMethod());
        $this->assertSame('/api/orgs/customer-org-id/members', $this->requestAt(0)->getUri()->getPath());
        $this->assertSame('POST', $this->requestAt(1)->getMethod());
        $this->assertSame(
            '/api/orgs/customer-org-id/members/owner-member-id/session',
            $this->requestAt(1)->getUri()->getPath()
        );
    }
}
