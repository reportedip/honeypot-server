<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Core\Tarpit;
use ReportedIp\Honeypot\Detection\DetectionPipeline;
use ReportedIp\Honeypot\Tests\TestCase;

final class TarpitTest extends TestCase
{
    private string $dir = '';

    public function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/hp_tarpit_' . uniqid();
        mkdir($this->dir);
    }

    public function tearDown(): void
    {
        array_map('unlink', glob($this->dir . '/*') ?: []);
        rmdir($this->dir);
    }

    public function testAppliesOnlyToDetectedTimeBasedInjection(): void
    {
        $pipeline = DetectionPipeline::createDefault();
        foreach ([
            '/?id=1+AND+SLEEP(5)'   => true,
            '/?id=1+AND+SLEEP%285%29' => true,
            '/?id=1+UNION+SELECT+1' => false,
            '/'                     => false,
        ] as $uri => $expected) {
            $request = $this->createRequest(['uri' => $uri]);
            $this->t->assertEquals($expected, Tarpit::applies($request, $pipeline->analyze($request)), $uri);
        }
        $this->t->assertFalse(Tarpit::applies($this->createRequest(['uri' => '/a.css?x=sleep(1)']), []));
    }

    public function testAtMostTwoDelaysAtTheSameTime(): void
    {
        $tarpits = [new Tarpit($this->dir), new Tarpit($this->dir), new Tarpit($this->dir)];
        $this->t->assertTrue($tarpits[0]->acquire('192.0.2.1'));
        $this->t->assertTrue($tarpits[1]->acquire('192.0.2.2'));
        $this->t->assertFalse($tarpits[2]->acquire('192.0.2.3'));
        $tarpits[0]->release();
        $this->t->assertTrue($tarpits[2]->acquire('192.0.2.3'));
        $tarpits[1]->release();
        $tarpits[2]->release();
    }

    public function testFewDelaysPerAddressAndMinute(): void
    {
        $granted = 0;
        for ($i = 0; $i < 10; $i++) {
            $tarpit = new Tarpit($this->dir);
            $granted += $tarpit->acquire('192.0.2.1') ? 1 : 0;
            $tarpit->release();
        }
        $this->t->assertEquals(4, $granted);
        $other = new Tarpit($this->dir);
        $this->t->assertTrue($other->acquire('192.0.2.2'));
        $other->release();
    }
}
