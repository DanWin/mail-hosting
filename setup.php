<?php
if(!extension_loaded('gettext')){
	die('The gettext extension of PHP is required. Please install it first.' . PHP_EOL);
}
require('common_config.php');
foreach(['pdo_mysql', 'mbstring', 'pcre', 'gnupg', 'intl', 'openssl', 'redis'] as $required_extension) {
	if ( ! extension_loaded( $required_extension ) ) {
		die( sprintf( _( 'The %s extension of PHP is required. Please install it first.' ), $required_extension ) . PHP_EOL );
	}
}
try{
	$db=new PDO('mysql:host=' . DBHOST . ';dbname=' . DBNAME . ';charset=utf8mb4', DBUSER, DBPASS, [PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
}catch(PDOException){
	try{
		//Attempt to create database
		$db=new PDO('mysql:host=' . DBHOST . ';charset=utf8mb4', DBUSER, DBPASS, [PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
		if(false!==$db->exec('CREATE DATABASE ' . DBNAME)){
			$db=new PDO('mysql:host=' . DBHOST . ';dbname=' . DBNAME . ';charset=utf8mb4', DBUSER, DBPASS, [PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
		}else{
			die( _('No Connection to MySQL database!') . PHP_EOL);
		}
	}catch(PDOException){
		die( _('No Connection to MySQL database!') . PHP_EOL);
	}
}
$createTableStatements = [
	'admin' => "CREATE TABLE IF NOT EXISTS `admin` (`username` varchar(255) NOT NULL, `password` varchar(255) NOT NULL, `superadmin` tinyint(1) NOT NULL DEFAULT 0, `created` datetime NOT NULL DEFAULT '2000-01-01 00:00:00', `modified` datetime NOT NULL DEFAULT '2000-01-01 00:00:00', `active` tinyint(1) NOT NULL DEFAULT 1, `password_hash_type` varchar(20) NOT NULL DEFAULT '{MD5-CRYPT}', `totp_secret` varchar(64) DEFAULT NULL, PRIMARY KEY (`username`), KEY `active` (`active`)) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;",
	'domain' => "CREATE TABLE IF NOT EXISTS `domain` (`domain` varchar(255) NOT NULL, `created` datetime NOT NULL DEFAULT '2000-01-01 00:00:00', `modified` datetime NOT NULL DEFAULT '2000-01-01 00:00:00', `active` tinyint(1) NOT NULL DEFAULT 1, `send_only` tinyint(1) NOT NULL DEFAULT 0, `public_registration` tinyint(1) NOT NULL DEFAULT 1, `dkim_key` text NOT NULL DEFAULT '', `dkim_selector` varchar(20) NOT NULL DEFAULT '', PRIMARY KEY (`domain`), KEY `active` (`active`)) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;",
	'mailbox' => "CREATE TABLE IF NOT EXISTS `mailbox` (`username` varchar(255) NOT NULL, `password` varchar(255) NOT NULL DEFAULT '', `quota` bigint(20) NOT NULL DEFAULT 0, `local_part` varchar(255) NOT NULL DEFAULT '', `domain` varchar(255) NOT NULL DEFAULT '', `created` datetime NOT NULL DEFAULT current_timestamp(), `modified` datetime NOT NULL DEFAULT current_timestamp(), `active` tinyint(1) NOT NULL DEFAULT 1, `password_hash_type` varchar(20) NOT NULL DEFAULT '', `openpgpkey_wkd` char(32) NOT NULL DEFAULT '', `pgp_key` text DEFAULT NULL, `pgp_verified` tinyint(1) NOT NULL DEFAULT 0, `tfa` tinyint(1) NOT NULL DEFAULT 0, `totp_secret` varchar(64) DEFAULT NULL, `last_login` bigint(20) unsigned DEFAULT NULL, `inactivity_period` tinyint unsigned NOT NULL DEFAULT 12, `spam_reject_score` tinyint unsigned NOT NULL DEFAULT 15, `mail_delete_sent_days` smallint unsigned NOT NULL DEFAULT 0, `mail_delete_inbox_days` smallint unsigned NOT NULL DEFAULT 0, `mail_delete_trash_days` smallint unsigned NOT NULL DEFAULT 30, `mail_delete_junk_days` smallint unsigned NOT NULL DEFAULT 30, `blocked_senders` text NOT NULL DEFAULT '', `whitelisted_senders` text NOT NULL DEFAULT '', `feedback_id` char(15) CHARACTER SET ascii COLLATE ascii_bin DEFAULT NULL, `trusted` tinyint(1) NOT NULL DEFAULT 0, `enforce_tls_in` tinyint(1) NOT NULL DEFAULT 1, `enforce_tls_out` tinyint(1) NOT NULL DEFAULT 1, `vacation_enabled` tinyint(1) NOT NULL DEFAULT 0, `vacation_subject` varchar(255) NOT NULL DEFAULT '', `vacation_message` text NOT NULL DEFAULT '', `vacation_start` datetime DEFAULT NULL, `vacation_end` datetime DEFAULT NULL, PRIMARY KEY (`username`), UNIQUE KEY `feedback_id` (`feedback_id`), KEY `domain` (`domain`), KEY `active` (`active`), KEY `openpgpkey_wkd` (`openpgpkey_wkd`), KEY `inactivity_period` (`inactivity_period`), KEY `spam_reject_score` (`spam_reject_score`), KEY `created` (`created`), KEY `trusted` (`trusted`), CONSTRAINT `mailbox_ibfk_2` FOREIGN KEY (`domain`) REFERENCES `domain` (`domain`) ON UPDATE CASCADE) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;",
	'alias' => "CREATE TABLE IF NOT EXISTS `alias` (`address` varchar(255) NOT NULL, `goto` text NOT NULL, `domain` varchar(255) NOT NULL, `created` datetime NOT NULL DEFAULT '2000-01-01 00:00:00', `modified` datetime NOT NULL DEFAULT '2000-01-01 00:00:00', `active` tinyint(1) NOT NULL DEFAULT 1, `enforce_tls_in` tinyint(1) NOT NULL DEFAULT 1, `identity` varchar(255) DEFAULT NULL, PRIMARY KEY (`address`), KEY `domain` (`domain`), KEY `active` (`active`), KEY `identity` (`identity`), CONSTRAINT `alias_ibfk_1` FOREIGN KEY (`domain`) REFERENCES `domain` (`domain`) ON UPDATE CASCADE, CONSTRAINT `alias_identity_ibfk_1` FOREIGN KEY (`identity`) REFERENCES `mailbox` (`username`) ON DELETE CASCADE ON UPDATE CASCADE) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;",
	'alias_domain' => "CREATE TABLE IF NOT EXISTS `alias_domain` (`alias_domain` varchar(255) NOT NULL DEFAULT '', `target_domain` varchar(255) NOT NULL DEFAULT '', `created` datetime NOT NULL DEFAULT '2000-01-01 00:00:00', `modified` datetime NOT NULL DEFAULT '2000-01-01 00:00:00', `active` tinyint(1) NOT NULL DEFAULT 1, PRIMARY KEY (`alias_domain`), KEY `active` (`active`), KEY `target_domain` (`target_domain`)) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;",
	'captcha' => "CREATE TABLE IF NOT EXISTS `captcha` (`id` bigint(20) NOT NULL AUTO_INCREMENT, `time` int(11) NOT NULL, `code` char(5) NOT NULL, PRIMARY KEY (`id`)) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;",
	'invite_codes' => "CREATE TABLE IF NOT EXISTS `invite_codes` (`id` bigint(20) unsigned NOT NULL AUTO_INCREMENT, `code` varchar(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL, `generated_by` varchar(255) DEFAULT NULL, `generated_by_admin` varchar(255) DEFAULT NULL, `created_at` datetime NOT NULL, `redeemed_by` varchar(255) DEFAULT NULL, `redeemed_at` datetime DEFAULT NULL, PRIMARY KEY (`id`), UNIQUE KEY `code` (`code`), KEY `generated_by_redeemed_at` (`generated_by`,`redeemed_at`), KEY `generated_by_admin` (`generated_by_admin`), KEY `redeemed_by` (`redeemed_by`)) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;",
	'dmarc_report' => "CREATE TABLE IF NOT EXISTS `dmarc_report` (`id` bigint(20) unsigned NOT NULL AUTO_INCREMENT, `report_id` varchar(255) NOT NULL, `email` varchar(255) NOT NULL, `org_name` varchar(255) NOT NULL, `begin` datetime NOT NULL, `end` datetime NOT NULL, `domain` varchar(255) NOT NULL, `adkim` char(1) NOT NULL, `aspf` char(1) NOT NULL, `policy` varchar(10) NOT NULL, `subdomain_policy` varchar(10) NOT NULL, `pct` tinyint(3) unsigned NOT NULL, PRIMARY KEY (`id`), UNIQUE KEY `report_id_org_name` (`report_id`,`org_name`), KEY `begin_end` (`begin`,`end`), KEY `domain` (`domain`), CONSTRAINT `dmarc_report_ibfk_1` FOREIGN KEY (`domain`) REFERENCES `domain` (`domain`) ON DELETE CASCADE) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;",
	'dmarc_report_errors' => "CREATE TABLE IF NOT EXISTS `dmarc_report_errors` (`id` bigint(20) unsigned NOT NULL AUTO_INCREMENT, `report_id` bigint(20) unsigned NOT NULL, `error` text NOT NULL, PRIMARY KEY (`id`), KEY `report_id` (`report_id`), CONSTRAINT `dmarc_report_errors_ibfk_1` FOREIGN KEY (`id`) REFERENCES `dmarc_report` (`id`) ON DELETE CASCADE ON UPDATE CASCADE) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;",
	'dmarc_report_records' => "CREATE TABLE IF NOT EXISTS `dmarc_report_records` (`id` bigint(20) unsigned NOT NULL AUTO_INCREMENT, `report_id` bigint(20) unsigned NOT NULL, `source_ip` varchar(255) NOT NULL, `count` int(11) NOT NULL, `policy_evaluated_disposition` varchar(10) NOT NULL, `policy_evaluated_dkim` char(4) NOT NULL, `policy_evaluated_spf` char(4) NOT NULL, `identifier_envelope_to` varchar(255) NOT NULL, `identifier_envelope_from` varchar(255) NOT NULL, `identifier_header_from` varchar(255) NOT NULL, PRIMARY KEY (`id`), KEY `report_id` (`report_id`), CONSTRAINT `dmarc_report_records_ibfk_2` FOREIGN KEY (`report_id`) REFERENCES `dmarc_report` (`id`) ON DELETE CASCADE ON UPDATE CASCADE) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;",
	'dmarc_report_record_dkim_result' => "CREATE TABLE IF NOT EXISTS `dmarc_report_record_dkim_result` (`id` bigint(20) unsigned NOT NULL AUTO_INCREMENT, `record_id` bigint(20) unsigned NOT NULL, `domain` varchar(255) NOT NULL, `selector` varchar(255) NOT NULL, `result` varchar(255) NOT NULL, `human_result` varchar(255) NOT NULL, PRIMARY KEY (`id`), KEY `record_id` (`record_id`), CONSTRAINT `dmarc_report_record_dkim_result_ibfk_2` FOREIGN KEY (`record_id`) REFERENCES `dmarc_report_records` (`id`) ON DELETE CASCADE ON UPDATE CASCADE) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;",
	'dmarc_report_record_reason' => "CREATE TABLE IF NOT EXISTS `dmarc_report_record_reason` (`id` bigint(20) unsigned NOT NULL AUTO_INCREMENT, `record_id` bigint(20) unsigned NOT NULL, `type` varchar(255) NOT NULL, `comment` varchar(255) NOT NULL, PRIMARY KEY (`id`), KEY `record_id` (`record_id`), CONSTRAINT `dmarc_report_record_reason_ibfk_1` FOREIGN KEY (`record_id`) REFERENCES `dmarc_report_records` (`id`) ON DELETE CASCADE) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;",
	'dmarc_report_record_spf_result' => "CREATE TABLE IF NOT EXISTS `dmarc_report_record_spf_result` (`id` bigint(20) unsigned NOT NULL AUTO_INCREMENT, `record_id` bigint(20) unsigned NOT NULL, `domain` varchar(255) NOT NULL, `result` varchar(255) NOT NULL, `scope` varchar(255) NOT NULL, PRIMARY KEY (`id`), KEY `record_id` (`record_id`), CONSTRAINT `dmarc_report_record_spf_result_ibfk_2` FOREIGN KEY (`record_id`) REFERENCES `dmarc_report_records` (`id`) ON DELETE CASCADE ON UPDATE CASCADE) DEFAULT CHARSET=latin1 COLLATE=latin1_swedish_ci;",
	'domain_admins' => "CREATE TABLE IF NOT EXISTS `domain_admins` (`username` varchar(255) NOT NULL, `domain` varchar(255) NOT NULL, `created` datetime NOT NULL DEFAULT '2000-01-01 00:00:00', `active` tinyint(1) NOT NULL DEFAULT 1, `id` bigint(20) NOT NULL AUTO_INCREMENT, PRIMARY KEY (`id`), KEY `username` (`username`), KEY `active` (`active`), KEY `domain` (`domain`), CONSTRAINT `domain_admins_ibfk_1` FOREIGN KEY (`domain`) REFERENCES `domain` (`domain`) ON DELETE CASCADE ON UPDATE CASCADE, CONSTRAINT `domain_admins_ibfk_2` FOREIGN KEY (`username`) REFERENCES `admin` (`username`) ON DELETE CASCADE ON UPDATE CASCADE) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;",
	'monitored_mailboxes' => "CREATE TABLE IF NOT EXISTS `monitored_mailboxes` (`username` varchar(255) NOT NULL, `last_login` int(11) NOT NULL, PRIMARY KEY (`username`), KEY `lastlogin` (`last_login`), CONSTRAINT `monitored_mailboxes_ibfk_1` FOREIGN KEY (`username`) REFERENCES `mailbox` (`username`) ON DELETE CASCADE ON UPDATE CASCADE) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;",
	'tls_report' => "CREATE TABLE IF NOT EXISTS `tls_report` (`id` bigint(20) unsigned NOT NULL AUTO_INCREMENT, `report_id` varchar(255) NOT NULL, `organization` varchar(255) NOT NULL, `contact` varchar(255) NOT NULL, `start` datetime NOT NULL, `end` datetime NOT NULL, PRIMARY KEY (`id`), UNIQUE KEY `report_id_organization` (`report_id`,`organization`), KEY `start_end` (`start`,`end`)) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;",
	'tls_report_policy' => "CREATE TABLE IF NOT EXISTS `tls_report_policy` (`id` bigint(20) unsigned NOT NULL AUTO_INCREMENT, `report_id` bigint(20) unsigned NOT NULL, `policy_type` varchar(255) NOT NULL, `policy_string` text NOT NULL, `policy_domain` varchar(255) NOT NULL, `mx_host` text NOT NULL, `success` int(11) NOT NULL, `failure` int(11) NOT NULL, PRIMARY KEY (`id`), KEY `report_id` (`report_id`), KEY `policy_domain` (`policy_domain`), CONSTRAINT `tls_report_policy_ibfk_1` FOREIGN KEY (`report_id`) REFERENCES `tls_report` (`id`) ON DELETE CASCADE ON UPDATE CASCADE, CONSTRAINT `tls_report_policy_ibfk_3` FOREIGN KEY (`policy_domain`) REFERENCES `domain` (`domain`) ON DELETE CASCADE) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;",
	'tls_report_policy_failures' => "CREATE TABLE IF NOT EXISTS `tls_report_policy_failures` (`id` bigint(20) unsigned NOT NULL AUTO_INCREMENT, `policy_id` bigint(20) unsigned NOT NULL, `result_type` varchar(255) NOT NULL, `sender_ip` varchar(255) NOT NULL, `receiver_ip` varchar(255) NOT NULL, `receiver_hostname` varchar(255) NOT NULL, `reveiver_helo` varchar(255) NOT NULL, `session_count` int(11) NOT NULL, `additional_information` text NOT NULL, `reason_code` varchar(255) NOT NULL, PRIMARY KEY (`id`), KEY `policy_id` (`policy_id`), CONSTRAINT `tls_report_policy_failures_ibfk_2` FOREIGN KEY (`policy_id`) REFERENCES `tls_report_policy` (`id`) ON DELETE CASCADE ON UPDATE CASCADE) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;",
	'aprf_report' => "CREATE TABLE IF NOT EXISTS `aprf_report` (`id` bigint(20) unsigned NOT NULL AUTO_INCREMENT, `report_id` varchar(255) NOT NULL, `version` varchar(255) NOT NULL, `source` varchar(255) NOT NULL, `dkim_domain` varchar(255) NOT NULL, `dkim_selector` varchar(255) NOT NULL, `report_start` datetime NOT NULL, `report_end` datetime NOT NULL, `contact_info` varchar(255) DEFAULT NULL, `sdi_used` varchar(255) NOT NULL, `extra_info` text DEFAULT NULL, PRIMARY KEY (`id`), UNIQUE KEY `report_id_source` (`report_id`,`source`), KEY `dkim_domain` (`dkim_domain`), KEY `report_start_end` (`report_start`,`report_end`), CONSTRAINT `aprf_report_ibfk_1` FOREIGN KEY (`dkim_domain`) REFERENCES `domain` (`domain`) ON DELETE CASCADE) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;",
	'aprf_report_segment' => "CREATE TABLE IF NOT EXISTS `aprf_report_segment` (`id` bigint(20) unsigned NOT NULL AUTO_INCREMENT, `report_id` bigint(20) unsigned NOT NULL, `segment` text DEFAULT NULL, `classification` text DEFAULT NULL, `engagement` text DEFAULT NULL, PRIMARY KEY (`id`), KEY `report_id` (`report_id`), CONSTRAINT `aprf_report_segment_ibfk_1` FOREIGN KEY (`report_id`) REFERENCES `aprf_report` (`id`) ON DELETE CASCADE ON UPDATE CASCADE) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;",
	'settings' => 'CREATE TABLE IF NOT EXISTS `settings` (`setting` varchar(50) CHARACTER SET latin1 COLLATE latin1_bin NOT NULL PRIMARY KEY, `value` text CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;',
	'vacation_sieve_queue' => "CREATE TABLE IF NOT EXISTS `vacation_sieve_queue` (`username` varchar(255) NOT NULL, `next_check` datetime NOT NULL, PRIMARY KEY (`username`), KEY `next_check` (`next_check`), CONSTRAINT `vacation_sieve_queue_ibfk_1` FOREIGN KEY (`username`) REFERENCES `mailbox` (`username`) ON DELETE CASCADE ON UPDATE CASCADE) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;",
	'passkeys' => "CREATE TABLE IF NOT EXISTS `passkeys` (`id` bigint(20) unsigned NOT NULL AUTO_INCREMENT, `type` varchar(10) NOT NULL, `username` varchar(255) NOT NULL, `credential_id` varchar(255) NOT NULL, `credential_record` longtext NOT NULL, `name` varchar(255) NOT NULL DEFAULT '', `created_at` datetime NOT NULL, PRIMARY KEY (`id`), UNIQUE KEY `credential_id` (`credential_id`), KEY `type_username` (`type`,`username`)) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;",
];

try{
	$stmt=$db->query("SELECT value FROM settings WHERE setting='version';");
	$version=(int) $stmt->fetch(PDO::FETCH_NUM)[0];
	try {
		foreach($createTableStatements as $tableName => $statement){
			$db->exec($statement);
		}
		if ( $version < 3 ) {
			foreach ( [ 'admin', 'mailbox' ] as $tableName ) {
				$stmt = $db->query( "SHOW COLUMNS FROM `$tableName` LIKE 'totp_secret';" );
				if ( ! $stmt->fetch() ) {
					$db->exec( "ALTER TABLE `$tableName` ADD COLUMN `totp_secret` varchar(64) DEFAULT NULL;" );
				}
			}
		}
		if ( $version < 4 ) {
			$stmt = $db->query( "SHOW COLUMNS FROM `mailbox` LIKE 'inactivity_period';" );
			if ( ! $stmt->fetch() ) {
				$db->exec( 'ALTER TABLE `mailbox` ADD COLUMN `inactivity_period` tinyint unsigned NOT NULL DEFAULT 12 AFTER `last_login`;' );
			}
		}
		if ( $version < 5 ) {
			$stmt = $db->query( "SHOW COLUMNS FROM `mailbox` LIKE 'spam_reject_score';" );
			if ( ! $stmt->fetch() ) {
				$db->exec( 'ALTER TABLE `mailbox` ADD COLUMN `spam_reject_score` tinyint unsigned NOT NULL DEFAULT 15 AFTER `inactivity_period`;' );
			}
		}
		if ( $version < 6 ) {
			foreach ( [ 'inactivity_period', 'spam_reject_score' ] as $indexName ) {
				$stmt = $db->query( "SHOW INDEX FROM `mailbox` WHERE `Key_name` = '$indexName';" );
				if ( ! $stmt->fetch() ) {
					$db->exec( "ALTER TABLE `mailbox` ADD INDEX `$indexName` (`$indexName`);" );
				}
			}
		}
		if ( $version < 7 ) {
			foreach ( [ 'blocked_senders', 'whitelisted_senders' ] as $columnName ) {
				$stmt = $db->query( "SHOW COLUMNS FROM `mailbox` LIKE '$columnName';" );
				if ( ! $stmt->fetch() ) {
					$db->exec( "ALTER TABLE `mailbox` ADD COLUMN `$columnName` text NOT NULL DEFAULT '';" );
				}
				$stmt = $db->query( "SHOW INDEX FROM `mailbox` WHERE `Key_name` = '$columnName';" );
				if ( ! $stmt->fetch() ) {
					$db->exec( "ALTER TABLE `mailbox` ADD INDEX `$columnName` (`$columnName`);" );
				}
			}
		}
		if ( $version < 8 ) {
			$stmt = $db->query( "SHOW COLUMNS FROM `mailbox` LIKE 'feedback_id';" );
			if ( ! $stmt->fetch() ) {
				$db->exec( 'ALTER TABLE `mailbox` ADD COLUMN `feedback_id` char(15) CHARACTER SET ascii COLLATE ascii_bin DEFAULT NULL AFTER `whitelisted_senders`;' );
			}
			$stmt = $db->query( "SELECT `username` FROM `mailbox` WHERE `feedback_id` IS NULL OR `feedback_id` = '';" );
			$update_feedback_id = $db->prepare( 'UPDATE `mailbox` SET `feedback_id` = ? WHERE `username` = ?;' );
			while ( $mailbox = $stmt->fetch( PDO::FETCH_ASSOC ) ) {
				$update_feedback_id->execute( [ generate_feedback_id( $db ), $mailbox[ 'username' ] ] );
			}
			$stmt = $db->query( "SHOW INDEX FROM `mailbox` WHERE `Key_name` = 'feedback_id';" );
			if ( ! $stmt->fetch() ) {
				$db->exec( 'ALTER TABLE `mailbox` ADD UNIQUE INDEX `feedback_id` (`feedback_id`);' );
			}
			$db->exec( 'ALTER TABLE `mailbox` MODIFY COLUMN `feedback_id` char(15) CHARACTER SET ascii COLLATE ascii_bin NOT NULL;' );
		}
		if ( $version < 9 ) {
			$db->exec( 'ALTER TABLE `mailbox` MODIFY COLUMN `feedback_id` char(15) CHARACTER SET ascii COLLATE ascii_bin DEFAULT NULL;' );
		}
		if ( $version < 10 ) {
			$stmt = $db->query( "SHOW COLUMNS FROM `domain` LIKE 'dkim_key';" );
			if ( ! $stmt->fetch() ) {
				$db->exec( "ALTER TABLE `domain` ADD COLUMN `dkim_key` text NOT NULL DEFAULT '';" );
			}
			$stmt = $db->query( "SHOW COLUMNS FROM `domain` LIKE 'dkim_selector';" );
			if ( ! $stmt->fetch() ) {
				$db->exec( "ALTER TABLE `domain` ADD COLUMN `dkim_selector` varchar(20) NOT NULL DEFAULT '';" );
			}
			$stmt = $db->query( "SELECT `domain` FROM `domain` WHERE `dkim_key` = '' OR `dkim_selector` = '';" );
			$update_dkim = $db->prepare( 'UPDATE `domain` SET `dkim_key` = ?, `dkim_selector` = ?, `modified` = NOW() WHERE `domain` = ?;' );
			while ( $domain = $stmt->fetch( PDO::FETCH_ASSOC ) ) {
				$dkim = generate_rsa_dkim_key();
				$update_dkim->execute( [ $dkim[ 'key' ], $dkim[ 'selector' ], $domain[ 'domain' ] ] );
			}
		}
		if ( $version < 11 ) {
			$stmt = $db->query( "SHOW COLUMNS FROM `mailbox` LIKE 'trusted';" );
			if ( ! $stmt->fetch() ) {
				$db->exec( 'ALTER TABLE `mailbox` ADD COLUMN `trusted` tinyint(1) NOT NULL DEFAULT 0;' );
			}
			foreach ( [ 'created', 'trusted' ] as $indexName ) {
				$stmt = $db->query( "SHOW INDEX FROM `mailbox` WHERE `Key_name` = '$indexName';" );
				if ( ! $stmt->fetch() ) {
					$db->exec( "ALTER TABLE `mailbox` ADD INDEX `$indexName` (`$indexName`);" );
				}
			}
		}
		if ( $version < 12 ) {
			$stmt = $db->query( "SHOW COLUMNS FROM `alias` LIKE 'identity';" );
			if ( ! $stmt->fetch() ) {
				$db->exec( 'ALTER TABLE `alias` ADD COLUMN `identity` varchar(255) DEFAULT NULL;' );
			}
			$stmt = $db->query( "SHOW INDEX FROM `alias` WHERE `Key_name` = 'identity';" );
			if ( ! $stmt->fetch() ) {
				$db->exec( 'ALTER TABLE `alias` ADD INDEX `identity` (`identity`);' );
			}
			$stmt = $db->query( "SELECT CONSTRAINT_NAME FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'alias' AND COLUMN_NAME = 'identity' AND REFERENCED_TABLE_NAME = 'mailbox';" );
			if ( ! $stmt->fetch() ) {
				$db->exec( 'ALTER TABLE `alias` ADD CONSTRAINT `alias_identity_ibfk_1` FOREIGN KEY (`identity`) REFERENCES `mailbox` (`username`) ON DELETE CASCADE ON UPDATE CASCADE;' );
			}
		}
		if ( $version < 13 ) {
			$backfill_onion_identities = $db->prepare(
				"INSERT INTO `alias` (`address`, `goto`, `domain`, `created`, `modified`, `active`, `enforce_tls_in`, `identity`)
				SELECT CONCAT(m.`local_part`, '@', ?), m.`username`, ?, NOW(), NOW(), IF(m.`active` = 1, 1, 0), m.`enforce_tls_in`, m.`username`
				FROM `mailbox` AS m
				INNER JOIN `domain` AS d ON d.`domain` = ? AND d.`active` = 1
				WHERE m.`domain` = ?
				AND NOT EXISTS (
					SELECT 1 FROM `alias` AS existing_identity
					WHERE existing_identity.`address` = CONCAT(m.`local_part`, '@', ?)
					AND existing_identity.`identity` = m.`username`
				);"
			);
			$backfill_onion_identities->execute( [ ONION_SERVER, ONION_SERVER, ONION_SERVER, CLEARNET_SERVER, ONION_SERVER ] );
		}
		if ( $version < 15 ) {
			$stmt = $db->query( "SHOW COLUMNS FROM `domain` LIKE 'send_only';" );
			if ( ! $stmt->fetch() ) {
				$db->exec( 'ALTER TABLE `domain` ADD COLUMN `send_only` tinyint(1) NOT NULL DEFAULT 0 AFTER `active`;' );
			}
		}
		if ( $version < 16 ) {
			foreach ( [ 'mail_delete_sent_days', 'mail_delete_inbox_days' ] as $columnName ) {
				$stmt = $db->query( "SHOW COLUMNS FROM `mailbox` LIKE '$columnName';" );
				if ( ! $stmt->fetch() ) {
					$db->exec( "ALTER TABLE `mailbox` ADD COLUMN `$columnName` smallint unsigned NOT NULL DEFAULT 0;" );
				}
			}
		}
		if ( $version < 17 ) {
			foreach ( [ 'mail_delete_trash_days', 'mail_delete_junk_days' ] as $columnName ) {
				$stmt = $db->query( "SHOW COLUMNS FROM `mailbox` LIKE '$columnName';" );
				if ( ! $stmt->fetch() ) {
					$db->exec( "ALTER TABLE `mailbox` ADD COLUMN `$columnName` smallint unsigned NOT NULL DEFAULT 30;" );
				}
			}
		}
		if ( $version < 18 ) {
			$stmt = $db->query( "SHOW COLUMNS FROM `domain` LIKE 'public_registration';" );
			if ( ! $stmt->fetch() ) {
				$db->exec( 'ALTER TABLE `domain` ADD COLUMN `public_registration` tinyint(1) NOT NULL DEFAULT 1 AFTER `send_only`;' );
			}
		}
		if ( $version < 19 ) {
			foreach ( [
				[ 'vacation_enabled', 'tinyint(1) NOT NULL DEFAULT 0' ],
				[ 'vacation_subject', 'varchar(255) NOT NULL DEFAULT \'\'' ],
				[ 'vacation_message', 'text NOT NULL DEFAULT \'\'' ],
				[ 'vacation_start', 'datetime DEFAULT NULL' ],
				[ 'vacation_end', 'datetime DEFAULT NULL' ],
			] as [ $columnName, $columnDef ] ) {
				$stmt = $db->query( "SHOW COLUMNS FROM `mailbox` LIKE '$columnName';" );
				if ( ! $stmt->fetch() ) {
					$db->exec( "ALTER TABLE `mailbox` ADD COLUMN `$columnName` $columnDef;" );
				}
			}
		}
		$db->beginTransaction();
		$stmt=$db->prepare("UPDATE `settings` SET `value`=? WHERE `setting`='version';");
		$stmt->execute([DBVERSION]);
		$db->commit();
		if($version < DBVERSION){
			echo _('Database has successfully been updated.') . PHP_EOL;
		} else {
			echo _('Database is already up-to-date.') . PHP_EOL;
		}
	}catch(PDOException | RuntimeException $e){
		echo _('Error updating database:') . PHP_EOL;
		echo $e->getMessage() . PHP_EOL;
		if($db->inTransaction()){
			$db->rollBack();
		}
	}
} catch(PDOException){
	//create tables
	try {
		foreach($createTableStatements as $statement){
			$db->exec($statement);
		}
		$stmt=$db->prepare("INSERT INTO `settings` (`setting`, `value`) VALUES ('version', ?);");
		$stmt->execute([DBVERSION]);
		echo _('Database has successfully been set up.') . PHP_EOL;
	} catch(PDOException $e){
		echo _('Error setting up database:') . PHP_EOL;
		echo $e->getMessage() . PHP_EOL;
	}
}
try {
	$select_domain = $db->prepare( 'SELECT null FROM `domain` WHERE `domain` = ?;' );
	$insert_domain = $db->prepare( 'INSERT INTO `domain` (`domain`, `dkim_key`, `dkim_selector`, `created`, `modified`) VALUES (?, ?, ?, NOW(), NOW());' );
	foreach ( [ CLEARNET_SERVER, ONION_SERVER ] as $domain ) {
		$select_domain->execute( [ $domain ] );
		$existing_domain = $select_domain->fetch( PDO::FETCH_ASSOC );
		if ( ! $existing_domain ) {
			$dkim = generate_rsa_dkim_key();
			$insert_domain->execute( [ $domain, $dkim[ 'key' ], $dkim[ 'selector' ] ] );
		}
	}
	$stmt = $db->prepare( 'INSERT IGNORE INTO `alias_domain` (`alias_domain`, `target_domain`, `created`, `modified`) VALUES (?, ?, NOW(), NOW())' );
	$stmt->execute( [ ONION_SERVER, CLEARNET_SERVER ] );
} catch( PDOException | RuntimeException $e ) {
	echo _('Error adding primary domain:') . PHP_EOL;
	echo $e->getMessage() . PHP_EOL;
}
