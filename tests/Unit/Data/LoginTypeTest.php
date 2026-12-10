<?php

declare(strict_types=1);

namespace Upmind\ProvisionProviders\SharedHosting\Tests\Unit\Data;

use Upmind\ProvisionProviders\SharedHosting\Data\GetLoginUrlParams;
use Upmind\ProvisionProviders\SharedHosting\Data\LoginUrl;
use Upmind\ProvisionProviders\SharedHosting\Tests\Unit\TestCase;

/**
 * Validation of the optional login `type` param and the url/token login result.
 *
 * Data sets are validated by a standalone validator factory, so the tests
 * don't need a Laravel application.
 */
class LoginTypeTest extends TestCase
{
    /**
     * @param array<string, mixed> $values
     */
    protected function makeParams(array $values = []): GetLoginUrlParams
    {
        return new GetLoginUrlParams(array_merge([
            'username' => 'bob',
            'user_ip' => '192.0.2.1',
        ], $values));
    }

    public function testParamsTypeIsOptional(): void
    {
        $params = $this->makeParams();

        $this->assertSame([], $params->errors());
        $this->assertNull($params->type);
        $this->assertFalse($params->wantsToken());
    }

    public function testParamsAcceptUrlAndTokenTypes(): void
    {
        $this->assertFalse($this->makeParams(['type' => 'url'])->wantsToken());
        $this->assertTrue($this->makeParams(['type' => 'token'])->wantsToken());
    }

    public function testParamsRejectUnknownType(): void
    {
        $this->assertArrayHasKey('type', $this->makeParams(['type' => 'cookie'])->errors());
    }

    public function testLoginUrlResultDefaultsToUrlType(): void
    {
        $result = LoginUrl::create()->setLoginUrl('https://panel.example.com/sso?otp=abc');

        $this->assertSame([], $result->errors());
        $this->assertSame('url', $result->type);
        $this->assertSame('https://panel.example.com/sso?otp=abc', $result->login_url);
        $this->assertNull($result->token);
    }

    public function testTokenResult(): void
    {
        $result = LoginUrl::create()->setToken('abc123');

        $this->assertSame([], $result->errors());
        $this->assertSame('token', $result->type);
        $this->assertSame('abc123', $result->token);
        $this->assertNull($result->login_url);
    }

    public function testResultRequiresUrlByDefault(): void
    {
        $this->assertArrayHasKey('login_url', LoginUrl::create()->errors());
    }

    public function testTokenTypeResultRequiresToken(): void
    {
        $result = LoginUrl::create()->setType('token')->setLoginUrl('https://panel.example.com');

        $this->assertArrayHasKey('token', $result->errors());
    }

    public function testUrlTypeResultRequiresUrl(): void
    {
        $result = LoginUrl::create(['type' => 'url', 'token' => 'abc123']);

        $this->assertArrayHasKey('login_url', $result->errors());
    }

    public function testUntypedResultRequiresUrl(): void
    {
        $result = LoginUrl::create(['token' => 'abc123']);

        $this->assertArrayHasKey('login_url', $result->errors());
    }

    public function testResultRejectsUnknownType(): void
    {
        $result = LoginUrl::create()->setLoginUrl('https://panel.example.com')->setType('cookie');

        $this->assertArrayHasKey('type', $result->errors());
    }
}
