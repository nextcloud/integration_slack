<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\Slack\Tests\Controller;

use OCA\Slack\AuditLog\Operation;
use OCA\Slack\Controller\ConfigController;
use OCA\Slack\Controller\SlackAPIController;
use OCA\Slack\Service\SlackAPIService;
use OCP\AppFramework\Services\IAppConfig;
use OCP\AppFramework\Services\IInitialState;
use OCP\EventDispatcher\IEventDispatcher;
use OCP\IConfig;
use OCP\IL10N;
use OCP\IRequest;
use OCP\IURLGenerator;
use OCP\Log\Audit\CriticalActionPerformedEvent;
use OCP\Security\ICrypto;
use PHPUnit\Framework\MockObject\MockObject;
use Psr\Log\LoggerInterface;
use Test\TestCase;

class AuditLogTest extends TestCase {
	private IConfig&MockObject $config;
	private IAppConfig&MockObject $appConfig;
	private ICrypto&MockObject $crypto;
	private SlackAPIService&MockObject $slackAPIService;
	private IEventDispatcher&MockObject $eventDispatcher;
	/** @var list<CriticalActionPerformedEvent> */
	private array $events = [];

	protected function setUp(): void {
		parent::setUp();
		$this->config = $this->createMock(IConfig::class);
		$this->appConfig = $this->createMock(IAppConfig::class);
		$this->crypto = $this->createMock(ICrypto::class);
		$this->slackAPIService = $this->createMock(SlackAPIService::class);
		$this->eventDispatcher = $this->createMock(IEventDispatcher::class);
		$this->eventDispatcher->method('dispatchTyped')
			->willReturnCallback(function (CriticalActionPerformedEvent $event): void {
				$this->events[] = $event;
			});
	}

	public function testDisconnectLogsAccountDisconnected(): void {
		$this->configController()->setConfig(['token' => '']);

		$this->assertEvents([[Operation::AccountDisconnected, 'Slack account of user %s was disconnected', ['userId' => 'alice']]]);
	}

	public function testOtherUserConfigLogsNothing(): void {
		$this->configController()->setConfig(['some_pref' => '1']);

		$this->assertEvents([]);
	}

	public function testSensitiveAdminConfigLogsChangedKeyNames(): void {
		$this->crypto->method('encrypt')->willReturn('encrypted');

		$this->configController()->setSensitiveAdminConfig(['client_id' => 'id', 'client_secret' => 'secret', 'use_popup' => '1']);

		$this->assertEvents([[Operation::AdminConfigUpdated, 'Slack integration admin settings %s were changed', ['changedKeys' => 'client_id, client_secret']]]);
	}

	public function testSensitiveAdminConfigEncryptionFailureLogsNothing(): void {
		$this->crypto->method('encrypt')->willThrowException(new \Exception());

		$this->configController()->setSensitiveAdminConfig(['client_secret' => 'secret']);

		$this->assertEvents([]);
	}

	public function testOauthRedirectLogsAccountConnected(): void {
		$this->config->method('getUserValue')->willReturnCallback(
			static fn (string $userId, string $app, string $key, $default = '') => $key === 'oauth_state' ? 'state' : ''
		);
		$this->appConfig->method('getAppValueString')->willReturnCallback(
			static fn (string $key) => in_array($key, ['client_id', 'client_secret'], true) ? 'value' : '0'
		);
		$this->crypto->method('decrypt')->willReturn('secret');
		$this->crypto->method('encrypt')->willReturn('encrypted');
		$this->slackAPIService->method('requestOAuthAccessToken')
			->willReturn(['authed_user' => ['access_token' => 'token', 'id' => 'U123']]);
		$this->slackAPIService->method('request')->willReturn([]);

		$this->configController()->oauthRedirect('code', 'state');

		$this->assertEvents([[Operation::AccountConnected, 'User %s connected Slack account %s', ['userId' => 'alice', 'slackUserId' => 'U123']]]);
	}

	public function testOauthRedirectWithWrongStateLogsNothing(): void {
		$this->config->method('getUserValue')->willReturn('other');
		$this->appConfig->method('getAppValueString')->willReturn('value');
		$this->crypto->method('decrypt')->willReturn('secret');

		$this->configController()->oauthRedirect('code', 'state');

		$this->assertEvents([]);
	}

	public function testSendFileLogsFileSent(): void {
		$this->slackAPIService->method('sendFile')->willReturn(['success' => true]);

		$this->apiController()->sendFile(42, 'C123');

		$this->assertEvents([[Operation::FileSent, 'File %s was sent to Slack channel %s', ['fileId' => 42, 'channelId' => 'C123']]]);
	}

	public function testFailedSendFileLogsNothing(): void {
		$this->slackAPIService->method('sendFile')->willReturn(['error' => 'File not found']);

		$this->apiController()->sendFile(42, 'C123');

		$this->assertEvents([]);
	}

	private function configController(): ConfigController {
		return new ConfigController(
			'integration_slack',
			$this->createMock(IRequest::class),
			$this->config,
			$this->appConfig,
			$this->createMock(IURLGenerator::class),
			$this->createMock(IL10N::class),
			$this->createMock(IInitialState::class),
			$this->slackAPIService,
			$this->crypto,
			$this->createMock(LoggerInterface::class),
			$this->eventDispatcher,
			'alice',
		);
	}

	private function apiController(): SlackAPIController {
		return new SlackAPIController(
			'integration_slack',
			$this->createMock(IRequest::class),
			$this->createMock(IURLGenerator::class),
			$this->slackAPIService,
			$this->eventDispatcher,
			'alice',
		);
	}

	/**
	 * @param list<array{Operation, string, array<string, string|int>}> $expected
	 */
	private function assertEvents(array $expected): void {
		$this->assertCount(count($expected), $this->events);
		foreach ($expected as $i => [$operation, $message, $parameters]) {
			$event = $this->events[$i];
			$this->assertSame($message, $event->getLogMessage());
			$this->assertSame($parameters, $event->getParameters());
			if (method_exists($event, 'getOperation')) {
				$this->assertSame($operation->value, $event->getOperation());
			}
		}
	}
}
