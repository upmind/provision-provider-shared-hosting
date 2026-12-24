<?php

declare(strict_types=1);

namespace Upmind\ProvisionProviders\SharedHosting\Zinn;

use Psr\Log\LoggerInterface;
use RuntimeException;

if (!class_exists(\ZinnProvisioning::class, false)) {
    require_once __DIR__ . '/ZinnProvisioning.php';
}

/**
 * The Zinn PHP library client with PSR-3 debug logging of every API request and response.
 *
 * `ZinnProvisioning.php` stays a verbatim copy of the library every other Zinn module ships, so
 * the logging lives here, around its one transport method. The API key travels in a header and
 * is never logged; password fields and the one-time sign-in link are masked.
 *
 * @author Neil Lock — CEO, Zinn Digital® Ltd
 * @link https://zinndigital.com
 * @license GPL-2.0-or-later
 */
class Api extends \ZinnProvisioning
{
    /** Body keys whose values never reach a log. */
    private const MASKED_KEYS = ['password', 'new_password', 'admin_password', 'secret', 'token'];

    protected LoggerInterface $logger;

    public function __construct(string $key, string $base, LoggerInterface $logger)
    {
        parent::__construct($key, $base);
        $this->logger = $logger;
    }

    /**
     * @param array<string,mixed>|null $body
     * @return array<string,mixed>
     */
    protected function request(string $method, string $path, ?array $body, string $idempotencyKey): array
    {
        $this->logger->debug('Zinn API request: ' . $method . ' ' . $path, [
            'body' => $body === null ? null : self::mask($body),
            'idempotency_key' => $idempotencyKey,
        ]);
        try {
            $response = parent::request($method, $path, $body, $idempotencyKey);
        } catch (RuntimeException $e) {
            $this->logger->debug('Zinn API error: ' . $method . ' ' . $path, [
                'status' => $e->getCode(),
                'message' => $e->getMessage(),
            ]);
            throw $e;
        }
        // A sign-in link is a single-use credential until it is clicked: log that it came back,
        // never the link itself.
        $logged = self::mask($response);
        if (substr($path, -4) === '/sso' && isset($logged['url'])) {
            $logged['url'] = '********';
        }
        $this->logger->debug('Zinn API response: ' . $method . ' ' . $path, ['response' => $logged]);

        return $response;
    }

    /**
     * @param array<mixed> $data
     * @return array<mixed>
     */
    private static function mask(array $data): array
    {
        foreach ($data as $key => $value) {
            if (is_string($key) && in_array(strtolower($key), self::MASKED_KEYS, true)) {
                $data[$key] = '********';
            } elseif (is_array($value)) {
                $data[$key] = self::mask($value);
            }
        }

        return $data;
    }
}
