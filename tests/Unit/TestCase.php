<?php

declare(strict_types=1);

namespace Upmind\ProvisionProviders\SharedHosting\Tests\Unit;

use Illuminate\Container\Container;
use Illuminate\Contracts\Validation\Factory as ValidatorFactoryContract;
use Illuminate\Translation\ArrayLoader;
use Illuminate\Translation\Translator;
use Illuminate\Validation\Factory as ValidatorFactory;
use PHPUnit\Framework\TestCase as BaseTestCase;
use Upmind\ProvisionBase\Laravel\ValidationServiceProvider;
use Upmind\ProvisionBase\Provider\DataSet\DataSet;
use Upmind\ProvisionBase\Provider\DataSet\RuleParser;

/**
 * Gives data sets a validator factory with the base validation rules, so the
 * tests validate data sets without a Laravel application.
 */
abstract class TestCase extends BaseTestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        $app = new Container();
        Container::setInstance($app);
        $app->singleton('validator', function (Container $app) {
            return new ValidatorFactory(new Translator(new ArrayLoader(), 'en'), $app);
        });
        $app->alias('validator', ValidatorFactoryContract::class);

        // Registers the base rules and sets the data set validator factory.
        (new ValidationServiceProvider($app))->boot();

        RuleParser::setValidator(DataSet::getValidatorFactory()->make([], []));
    }

    protected function tearDown(): void
    {
        DataSet::setValidatorFactory(null);
        Container::setInstance(null);

        parent::tearDown();
    }

    /**
     * Disable auto-validation of the given data set.
     *
     * @template T of DataSet
     *
     * @param T $dataSet
     *
     * @return T
     */
    protected function withoutValidation(DataSet $dataSet): DataSet
    {
        $dataSet->autoValidation(false);

        return $dataSet;
    }
}
