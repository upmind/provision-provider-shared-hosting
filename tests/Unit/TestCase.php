<?php

declare(strict_types=1);

namespace Upmind\ProvisionProviders\SharedHosting\Tests\Unit;

use Illuminate\Translation\ArrayLoader;
use Illuminate\Translation\Translator;
use Illuminate\Validation\Factory as ValidatorFactory;
use PHPUnit\Framework\TestCase as BaseTestCase;
use Upmind\ProvisionBase\Provider\DataSet\DataSet;
use Upmind\ProvisionBase\Provider\DataSet\RuleParser;
use Upmind\ProvisionBase\Provider\DataSet\Validator as DataSetValidator;

/**
 * Gives data sets a standalone validator factory, so the tests don't need a
 * Laravel application. The factory has no base custom rules, e.g. `domain_name`.
 */
abstract class TestCase extends BaseTestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        $factory = new ValidatorFactory(new Translator(new ArrayLoader(), 'en'));
        $factory->resolver(function ($translator, $data, $rules, $messages, $customAttributes) use ($factory) {
            return new DataSetValidator($factory, $translator, $data, $rules, $messages, $customAttributes);
        });

        DataSet::setValidatorFactory($factory);
        RuleParser::setValidator($factory->make([], []));
    }

    protected function tearDown(): void
    {
        DataSet::setValidatorFactory(null);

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
