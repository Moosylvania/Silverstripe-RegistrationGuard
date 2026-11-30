<?php

namespace Moosylvania\RegistrationGuard\Tests;

use Moosylvania\RegistrationGuard\Model\SpamRegistrationLog;
use Moosylvania\RegistrationGuard\Service\RegistrationGuard;
use SilverStripe\Control\Controller;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Core\Config\Config;
use SilverStripe\Core\Environment;
use SilverStripe\Dev\SapphireTest;
use SilverStripe\Forms\FieldList;
use SilverStripe\Forms\Form;
use SilverStripe\Forms\FormAction;
use SilverStripe\Forms\TextField;

/**
 * End to end runs of check(), the paths that only break once the framework is actually booted.
 */
class RegistrationGuardCheckTest extends SapphireTest
{
    protected $usesDatabase = true;

    protected function setUp(): void
    {
        parent::setUp();
        Environment::setEnv('SS_REGISTRATION_SECRET', 'test-secret');
        Config::modify()->set(RegistrationGuard::class, 'sources', [
            'test' => [
                'field_map' => [
                    'email' => 'Email',
                    'first_name' => 'FirstName',
                    'surname' => 'Surname',
                    'zip' => 'Zip',
                    'dob' => 'Dob',
                    'address' => 'Address',
                ],
                'min_age' => 21,
                'zip_regex' => '/^\d{5}(-\d{4})?$/',
            ],
        ]);
    }

    protected function validData(array $overrides = [])
    {
        return array_merge([
            'Email' => 'joe.madden@example.com',
            'FirstName' => 'Joe',
            'Surname' => 'Madden',
            'Zip' => '55401',
            'Address' => '123 Main St',
            'Dob' => '1980-05-02',
            'Rts' => $this->agedToken(30),
            'RgWebsite' => '',
        ], $overrides);
    }

    /**
     * A token that looks like the page was loaded $seconds ago.
     */
    protected function agedToken($seconds)
    {
        $method = new \ReflectionMethod(RegistrationGuard::class, 'signTimestamp');
        $method->setAccessible(true);
        $ts = time() - $seconds;
        return $ts . '.' . $method->invoke(null, $ts);
    }

    public function testCleanSubmissionPasses()
    {
        $result = RegistrationGuard::create()->check($this->validData(), 'test');

        $this->assertFalse($result->shouldStop(), implode(', ', $result->getReasons()));
        $this->assertEmpty($result->getFieldErrors());
        $this->assertEquals(0, $result->getScore());
    }

    public function testSubmittedTooFastIsBlocked()
    {
        $result = RegistrationGuard::create()->check($this->validData(['Rts' => $this->agedToken(1)]), 'test');

        $this->assertTrue($result->isBlocked());
        $this->assertContains('too-fast:1s', $result->getReasons());
    }

    public function testForgedAndStaleTimestampsAreBlocked()
    {
        $forged = RegistrationGuard::create()->check($this->validData(['Rts' => '1700000000.deadbeef']), 'test');
        $this->assertContains('bad-timestamp', $forged->getReasons());

        $stale = RegistrationGuard::create()->check($this->validData(['Rts' => $this->agedToken(99999)]), 'test');
        $this->assertContains('stale-form', $stale->getReasons());
        $this->assertStringContainsString('expired', $stale->getBlockMessage());
    }

    public function testFilledHoneypotIsBlocked()
    {
        $result = RegistrationGuard::create()->check($this->validData(['RgWebsite' => 'http://spam.example']), 'test');

        $this->assertTrue($result->isBlocked());
        $this->assertContains('honeypot', $result->getReasons());
    }

    /**
     * A bot posting a hand-built field list never sends the honeypot at all - absence must block just
     * as hard as a filled one.
     */
    public function testMissingHoneypotIsBlocked()
    {
        $data = $this->validData();
        unset($data['RgWebsite']);

        $result = RegistrationGuard::create()->check($data, 'test');

        $this->assertTrue($result->isBlocked());
        $this->assertContains('honeypot', $result->getReasons());
    }

    public function testUnderAgeIsAFieldErrorNotABlock()
    {
        $result = RegistrationGuard::create()->check(
            $this->validData(['Dob' => date('Y-m-d', strtotime('-18 years'))]),
            'test'
        );

        $this->assertFalse($result->isBlocked(), 'Being young is a mistake to fix, not spam');
        $this->assertTrue($result->shouldStop());
        $this->assertArrayHasKey('Dob', $result->getFieldErrors());
        $this->assertStringContainsString('21', $result->getFieldErrors()['Dob']['message']);
    }

    public function testInvalidZipIsAFieldErrorNotABlock()
    {
        $result = RegistrationGuard::create()->check($this->validData(['Zip' => 'NW1 4RY']), 'test');

        $this->assertFalse($result->isBlocked(), 'A bad zip is a typo, not spam');
        $this->assertTrue($result->shouldStop());
        $this->assertArrayHasKey('Zip', $result->getFieldErrors());
    }

    public function testHardContentBlocks()
    {
        $cases = [
            'blocked-substring-in-name:https://' => ['Surname' => 'https://example.com'],
            'blocked-email-suffix:.ru' => ['Email' => 'someone@mail.ru'],
            'too-many-spaces:first_name' => ['FirstName' => 'a b c d'],
            'too-many-spaces:surname' => ['Surname' => 'a b c d'],
        ];

        foreach ($cases as $reason => $override) {
            $result = RegistrationGuard::create()->check($this->validData($override), 'test');
            $this->assertContains($reason, $result->getReasons(), "Expected {$reason}");
        }

        $cyrillic = RegistrationGuard::create()->check($this->validData(['Surname' => 'Иванов']), 'test');
        $this->assertTrue($cyrillic->isBlocked());
    }

    /**
     * A .ru email address in a name is spam. ".ru" on its own is not: it is the start of Russell and Rubin.
     */
    public function testRussianEmailAddressInAName()
    {
        $reason = 'blocked-pattern:/[^\s@]@[^\s@]+\.ru(?![\w-]|\.\w)/iu';

        foreach (['bob@mail.ru', 'BOB@MAIL.RU', 'bob@mx.mail.ru', 'bob@mail.ru, hi', 'bob@mail.ru.'] as $name) {
            $result = RegistrationGuard::create()->check($this->validData(['Surname' => $name]), 'test');
            $this->assertContains($reason, $result->getReasons(), "{$name} must block");
        }

        foreach (['john.russell', 'j.rubin', 'bob@mail.rubin.com', 'bob@mail.ru.com'] as $name) {
            $result = RegistrationGuard::create()->check($this->validData(['Surname' => $name]), 'test');
            $this->assertFalse($result->isBlocked(), "{$name}: " . implode(', ', $result->getReasons()));
        }

        $email = RegistrationGuard::create()->check($this->validData(['Email' => 'john.russell@example.com']), 'test');
        $this->assertFalse($email->isBlocked(), implode(', ', $email->getReasons()));
    }

    /**
     * Real names contain spaces. The limits exist to catch "a b c d", not to punish a double-barrelled
     * name or a Dutch tussenvoegsel.
     */
    public function testSpaceLimitsSpareRealNames()
    {
        $names = [
            ['FirstName' => 'Mary Jane'],
            ['Surname' => 'van der Berg'],
            ['Surname' => "O'Brien"],
        ];

        foreach ($names as $override) {
            $result = RegistrationGuard::create()->check($this->validData($override), 'test');
            $this->assertFalse($result->isBlocked(), json_encode($override) . ' must not block');
        }
    }

    public function testSpaceLimitsAreConfigurable()
    {
        Config::modify()->merge(RegistrationGuard::class, 'sources', [
            'test' => ['max_name_spaces' => ['first_name' => 0]],
        ]);

        $result = RegistrationGuard::create()->check($this->validData(['FirstName' => 'Mary Jane']), 'test');

        $this->assertContains('too-many-spaces:first_name', $result->getReasons());
    }

    public function testBlockedAddressPatterns()
    {
        Config::modify()->merge(RegistrationGuard::class, 'sources', [
            'test' => ['blocked_address_patterns' => ['/^123 Main St$/i', '/\bP\.?O\.? Box\b/i']],
        ]);

        $exact = RegistrationGuard::create()->check($this->validData(), 'test');
        $this->assertContains('blocked-address-pattern:/^123 Main St$/i', $exact->getReasons());

        $partial = RegistrationGuard::create()->check($this->validData(['Address' => 'Unit 4, PO Box 900']), 'test');
        $this->assertTrue($partial->isBlocked());

        $fine = RegistrationGuard::create()->check($this->validData(['Address' => '4 Elm Avenue']), 'test');
        $this->assertFalse($fine->isBlocked(), implode(', ', $fine->getReasons()));
    }

    /**
     * An unmapped or empty address must never match, or every submission without one would block on a
     * pattern like /^$/.
     */
    public function testBlockedAddressPatternsIgnoreAnEmptyAddress()
    {
        Config::modify()->merge(RegistrationGuard::class, 'sources', [
            'test' => ['blocked_address_patterns' => ['/^$/', '/Main/']],
        ]);

        $result = RegistrationGuard::create()->check($this->validData(['Address' => '']), 'test');

        $this->assertFalse($result->isBlocked(), implode(', ', $result->getReasons()));
    }

    public function testBlockedSubmissionsAreLogged()
    {
        $request = new HTTPRequest('POST', '/register');
        $request->addHeader('User-Agent', 'TestBot/1.0');

        RegistrationGuard::create($request)->check($this->validData(['RgWebsite' => 'x']), 'test');

        $log = SpamRegistrationLog::get()->last();
        $this->assertNotNull($log, 'A blocked submission must leave a log row');
        $this->assertEquals('test', $log->Source);
        $this->assertEquals('joe.madden@example.com', $log->Email);
        $this->assertEquals('123 Main St', $log->Address, 'The address must be logged so patterns can be tuned');
        $this->assertStringContainsString('honeypot', $log->Reasons);
    }

    /**
     * Silverstripe 6 validates field lengths on write, so an overlong value must be cut to fit its column
     * or the whole row is lost.
     */
    public function testOverlongSubmissionsAreStillLogged()
    {
        Config::modify()->merge(RegistrationGuard::class, 'sources', [
            'test' => ['field_map' => ['nickname' => 'Nickname']],
        ]);
        $request = new HTTPRequest('POST', '/register');
        $request->addHeader('User-Agent', str_repeat('é', 1200));

        RegistrationGuard::create($request)->check($this->validData([
            'Email' => str_repeat('a', 300) . '@example.com',
            'Nickname' => str_repeat('n', 300),
            'FirstName' => str_repeat('é', 300),
            'Surname' => str_repeat('s', 300),
            'Dob' => str_repeat('1', 60),
            'Zip' => str_repeat('5', 30),
            'Address' => str_repeat('b', 300),
            'RgWebsite' => 'x',
        ]), 'test');

        $log = SpamRegistrationLog::get()->last();
        $this->assertNotNull($log, 'An overlong submission must still leave a log row');
        $this->assertEquals(str_repeat('a', 254), $log->Email);
        $this->assertEquals(str_repeat('a', 254), $log->EmailCanonical);
        $this->assertEquals(str_repeat('n', 255), $log->Nickname);
        $this->assertEquals(str_repeat('é', 255), $log->FirstName, 'Cut by characters, not bytes');
        $this->assertEquals(str_repeat('s', 255), $log->Surname);
        $this->assertEquals(str_repeat('1', 50), $log->Dob);
        $this->assertEquals(str_repeat('5', 20), $log->Zip);
        $this->assertEquals(str_repeat('b', 255), $log->Address);
        $this->assertEquals(str_repeat('é', 1000), $log->UserAgent, 'Cut by characters, not bytes');
    }

    public function testPassingSubmissionsAreNotLogged()
    {
        RegistrationGuard::create()->check($this->validData(), 'test');

        $this->assertEquals(0, SpamRegistrationLog::get()->count());
    }

    /**
     * With no target_class the guard must not touch the database at all, so it can protect forms that
     * write no record.
     */
    public function testWorksWithoutATargetClass()
    {
        $result = RegistrationGuard::create()->check($this->validData(), 'nosuchsource');

        $this->assertFalse($result->shouldStop(), implode(', ', $result->getReasons()));
    }

    public function testApplyToPutsFieldErrorsOnTheForm()
    {
        $form = $this->buildForm();
        $result = RegistrationGuard::create()->check(
            $this->validData(['Dob' => date('Y-m-d', strtotime('-18 years'))]),
            'test'
        );

        $result->applyTo($form);
        $messages = $form->getSessionValidationResult()->getMessages();

        $this->assertNotEmpty($messages);
        $this->assertEquals('Dob', $messages[0]['fieldName']);
    }

    /**
     * A blocked submission must reveal nothing about which rule fired.
     */
    public function testApplyToLeaksNothingForBlockedSubmissions()
    {
        $result = RegistrationGuard::create()->check($this->validData(['RgWebsite' => 'x']), 'test');
        $messages = $result->toValidationResult()->getMessages();

        $this->assertCount(1, $messages, 'A block gets exactly one generic message');
        $this->assertEmpty($messages[0]['fieldName'], 'Nothing is attributed to a field');
        $this->assertStringContainsString('error submitting', $messages[0]['message']);

        foreach ($result->getReasons() as $reason) {
            $this->assertStringNotContainsString($reason, $messages[0]['message'], 'Reasons stay in the log');
        }
    }

    protected function buildForm()
    {
        return Form::create(
            Controller::curr(),
            'TestForm',
            FieldList::create(TextField::create('Email'), TextField::create('Dob')),
            FieldList::create(FormAction::create('doTest'))
        );
    }
}
