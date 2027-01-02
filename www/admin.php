<?php

use Egulias\EmailValidator\EmailLexer;
use Egulias\EmailValidator\EmailParser;

require_once( '../common_config.php' );
require_once( __DIR__ . '/../tools/sync_rspamd_dkim_keys.php' );
global $language, $dir, $locale;
session_start();
if ( empty( $_SESSION[ 'csrf_token' ] ) ) {
	$_SESSION[ 'csrf_token' ] = sha1( uniqid() );
}
$msg = '';
$db = get_db_instance();
if ( ! empty( $_SESSION[ 'email_admin_user' ] ) ) {
	$stmt = $db->prepare( 'SELECT null FROM admin WHERE username=? AND active = 1;' );
	$stmt->execute( [ $_SESSION[ 'email_admin_user' ] ] );
	if ( ! $stmt->fetch( PDO::FETCH_ASSOC ) ) {
		$_SESSION = [];
		session_regenerate_id( true );
		$_SESSION[ 'csrf_token' ] = sha1( uniqid() );
		$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('It looks like your user no longer exists!')).'</div>';
	}
}
if ( $_SERVER[ 'REQUEST_METHOD' ] === 'POST' ) {
	if ( isset( $_POST[ 'action' ] ) ) {
		if ( $_SESSION[ 'csrf_token' ] !== $_POST[ 'csrf_token' ] ?? '' ) {
			die( 'Invalid CSRF token' );
		}
		// Passkey JSON endpoints: return options as JSON and exit
		if ( in_array( $_POST[ 'action' ], [ 'passkey_auth_options', 'passkey_register_options' ], true ) ) {
			header( 'Content-Type: application/json' );
			try {
				if ( $_POST[ 'action' ] === 'passkey_auth_options' ) {
					$credentialIds = [];
					if ( ! empty( $_POST[ 'user' ] ) && is_string( $_POST[ 'user' ] ) ) {
						$credentialIds = passkeys_get_credential_ids( $db, 'admin', $_POST[ 'user' ] );
					}
					echo passkeys_auth_options( $credentialIds );
				} else {
					if ( empty( $_SESSION[ 'email_admin_user' ] ) ) {
						throw new RuntimeException( 'Not logged in' );
					}
					echo passkeys_register_options( 'admin', $_SESSION[ 'email_admin_user' ] );
				}
			} catch ( Throwable $e ) {
				http_response_code( 400 );
				echo json_encode( [ 'error' => $e->getMessage() ] );
			}
			exit;
		}
		if ( ! empty( $_SESSION[ 'admin_totp_pending' ] ) ) {
			$stmt = $db->prepare( 'SELECT username, superadmin, totp_secret FROM admin WHERE username = ? AND active = 1;' );
			$stmt->execute( [ $_SESSION[ 'admin_totp_pending' ] ] );
			$pending = $stmt->fetch( PDO::FETCH_ASSOC );
			if ( $pending && ! empty( $pending[ 'totp_secret' ] ) && verify_totp_code( $pending[ 'totp_secret' ], $_POST[ 'totp_code' ] ?? '' ) ) {
				unset( $_SESSION[ 'admin_totp_pending' ] );
				session_regenerate_id( true );
				$_SESSION[ 'csrf_token' ] = sha1( uniqid() );
				$_SESSION[ 'email_admin_user' ] = $pending[ 'username' ];
				$_SESSION[ 'email_admin_superadmin' ] = (bool) $pending[ 'superadmin' ];
			} elseif ( ! $pending || empty( $pending[ 'totp_secret' ] ) ) {
				unset( $_SESSION[ 'admin_totp_pending' ] );
				$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Incorrect username or password')).'</div>';
			} else {
				$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Wrong 2FA code')).'</div>';
			}
		} elseif ( $_POST[ 'action' ] === 'logout' ) {
			$_SESSION = [];
			session_regenerate_id( true );
			$_SESSION[ 'csrf_token' ] = sha1( uniqid() );
			$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully logged out')).'</div>';
		} elseif ( $_POST[ 'action' ] === 'passkey_login' ) {
			try {
				$serializer = passkeys_serializer();
				$credential = $serializer->deserialize( $_POST[ 'credential' ] ?? '', Webauthn\PublicKeyCredential::class, 'json' );
				$credentialId = passkey_b64url_encode( $credential->rawId );
				$storedRecordJson = passkeys_get_credential_record( $db, 'admin', $credentialId );
				if ( $storedRecordJson === null ) {
					throw new RuntimeException( 'Passkey not found' );
				}
				$newRecord = passkeys_verify_assertion( $_POST[ 'credential' ], $storedRecordJson );
				passkeys_update_credential( $db, $newRecord );
				$username = $newRecord->userHandle;
				$stmt = $db->prepare( 'SELECT username, superadmin FROM admin WHERE username = ? AND active = 1;' );
				$stmt->execute( [ $username ] );
				$admin = $stmt->fetch( PDO::FETCH_ASSOC );
				if ( ! $admin ) {
					throw new RuntimeException( 'Account no longer exists' );
				}
				$_SESSION[ 'email_admin_user' ] = $admin[ 'username' ];
				$_SESSION[ 'email_admin_superadmin' ] = (bool) $admin[ 'superadmin' ];
				session_regenerate_id( true );
				$_SESSION[ 'csrf_token' ] = sha1( uniqid() );
				$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully logged in with passkey')).'</div>';
			} catch ( Throwable $e ) {
				$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Passkey login failed')).': '.htmlspecialchars( $e->getMessage() ).'</div>';
			}
		} elseif ( $_POST[ 'action' ] === 'passkey_register' ) {
			if ( empty( $_SESSION[ 'email_admin_user' ] ) ) {
				$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Not logged in')).'</div>';
			} else {
				try {
					$record = passkeys_verify_registration( $_POST[ 'credential' ] ?? '' );
					$name = is_string( $_POST[ 'passkey_name' ] ?? null ) ? trim( $_POST[ 'passkey_name' ] ) : '';
					passkeys_store_credential( $db, 'admin', $_SESSION[ 'email_admin_user' ], $record, $name );
					$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Passkey successfully registered')).'</div>';
				} catch ( Throwable $e ) {
					$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Passkey registration failed')).': '.htmlspecialchars( $e->getMessage() ).'</div>';
				}
			}
		} elseif ( $_POST[ 'action' ] === 'passkey_delete' ) {
			if ( empty( $_SESSION[ 'email_admin_user' ] ) ) {
				$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Not logged in')).'</div>';
			} else {
				$id = filter_var( $_POST[ 'passkey_id' ] ?? null, FILTER_VALIDATE_INT );
				if ( $id !== false && passkeys_delete( $db, 'admin', $_SESSION[ 'email_admin_user' ], $id ) ) {
					$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Passkey deleted')).'</div>';
				} else {
					$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Passkey not found')).'</div>';
				}
			}
		} elseif ( $_POST[ 'action' ] === 'login' ) {
			$ok = true;
			if ( ! check_captcha( $_POST[ 'challenge' ] ?? '', $_POST[ 'captcha' ] ?? '' ) ) {
				$ok = false;
				$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Invalid captcha')).'</div>';
			}
			if ( empty( $_POST[ 'user' ] ) ) {
				$ok = false;
				$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Invalid username')).'</div>';
			}
			if ( $ok ) {
				$stmt = $db->prepare( 'SELECT username, password, password_hash_type, superadmin, totp_secret FROM admin WHERE username = ? AND active = 1;' );
				$stmt->execute( [ $_POST[ 'user' ] ] );
				if ( $tmp = $stmt->fetch( PDO::FETCH_ASSOC ) ) {
					if ( empty( $_POST[ 'pwd' ] ) || ! password_verify( $_POST[ 'pwd' ], $tmp[ 'password' ] ) ) {
						$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Incorrect username or password')).'</div>';
					} else {
						// update password hash if it's using an old hashing algorithm
						if ( $tmp[ 'password_hash_type' ] !== '{ARGON2ID}' ) {
							$hash = password_hash( $_POST[ 'pwd' ], PASSWORD_ARGON2ID );
							$stmt = $db->prepare( 'UPDATE admin SET password_hash_type = "{ARGON2ID}", password = ? WHERE username = ? AND active = 1;' );
							$stmt->execute( [ $hash, $tmp[ 'username' ] ] );
						}
						if ( ! empty( $tmp[ 'totp_secret' ] ) ) {
							unset( $_SESSION[ 'email_admin_user' ], $_SESSION[ 'email_admin_superadmin' ] );
							session_regenerate_id( true );
							$_SESSION[ 'csrf_token' ] = sha1( uniqid() );
							$_SESSION[ 'admin_totp_pending' ] = $tmp[ 'username' ];
						} else {
							$_SESSION[ 'email_admin_user' ] = $tmp[ 'username' ];
							$_SESSION[ 'email_admin_superadmin' ] = (bool) $tmp[ 'superadmin' ];
						}
					}
				} else {
					$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Incorrect username or password')).'</div>';
				}
			}
		} elseif ( empty( $_SESSION[ 'email_admin_user' ] ) && PUBLIC_ADMIN_REGISTRATION_ENABLED && $_POST[ 'action' ] === 'save_public_admin_registration' ) {
			$ok = true;
			if ( ! check_captcha( $_POST[ 'challenge' ] ?? '', $_POST[ 'captcha' ] ?? '' ) ) {
				$ok = false;
				$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Invalid captcha')).'</div>';
			}
			if ( empty( $_POST[ 'admin' ] ) ) {
				$ok = false;
				$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Invalid username')).'</div>';
			}
			if ( empty( $_POST[ 'domain' ] ) || trim( $_POST[ 'domain' ] ) === '' ) {
				$ok = false;
				$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Adding a domain is mandatory during registration.')).'</div>';
			}
			if ( empty( $_POST[ 'pass_update' ] ) || empty( $_POST[ 'pass_update2' ] ) || $_POST[ 'pass_update' ] !== $_POST[ 'pass_update2' ] ) {
				$ok = false;
				$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Passwords empty or don\'t match')).'</div>';
			}
			if ( $ok ) {
				$domain = trim( $_POST[ 'domain' ] );
				$stmt = $db->prepare( 'SELECT null FROM domain WHERE domain = ? UNION SELECT null FROM alias_domain WHERE alias_domain = ?;' );
				$stmt->execute( [ $domain, $domain ] );
				if ( $stmt->fetch() ) {
					$ok = false;
					$msg .= '<div class="red" role="alert">'.sprintf(htmlspecialchars(_('Oops, it looks like the domain "%s" already exists.')), htmlspecialchars( $domain ) ).'</div>';
				}
			}
			if ( $ok ) {
				$stmt = $db->prepare( 'SELECT null FROM admin WHERE username = ?;' );
				$stmt->execute( [ $_POST[ 'admin' ] ] );
				if ( $stmt->fetch() ) {
					$ok = false;
					$msg .= '<div class="red" role="alert">'.sprintf(htmlspecialchars(_('Oops, it looks like the admin account "%s" already exists.')), htmlspecialchars( $_POST[ 'admin' ] ) ).'</div>';
				}
			}
			if ( $ok ) {
				$ascii_domain = idn_to_ascii( $domain, IDNA_NONTRANSITIONAL_TO_ASCII );
				$utf8_domain = idn_to_utf8( $domain, IDNA_NONTRANSITIONAL_TO_UNICODE );
				if ( ! is_string( $ascii_domain ) || ! is_string( $utf8_domain ) ) {
					$ok = false;
					$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Invalid domain name.')).'</div>';
				}
			}
			if ( $ok ) {
				$hash = password_hash( $_POST[ 'pass_update' ], PASSWORD_ARGON2ID );
				try {
					$dkim = generate_rsa_dkim_key();
				} catch ( RuntimeException $exception ) {
					error_log( 'Failed to generate DKIM key for new domain ' . $utf8_domain . ': ' . $exception->getMessage() );
					$ok = false;
					$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Unable to generate a DKIM key for the new domain.')).'</div>';
				}
			}
			if ( $ok ) {
				$db->beginTransaction();
				$stmt = $db->prepare( 'INSERT INTO admin (password_hash_type, password, superadmin, active, username, created, modified) VALUES ("{ARGON2ID}", ?, 0, 1, ?, NOW(), NOW());' );
				$stmt->execute( [ $hash, $_POST[ 'admin' ] ] );
				$stmt = $db->prepare( 'INSERT INTO domain (active, send_only, public_registration, domain, dkim_key, dkim_selector, created, modified) VALUES (0, 0, 1, ?, ?, ?, NOW(), NOW());' );
				$stmt->execute( [ $utf8_domain, $dkim[ 'key' ], $dkim[ 'selector' ] ] );
				$stmt = $db->prepare( 'INSERT INTO domain_admins (username, domain) VALUES (?, ?);' );
				$stmt->execute( [ $_POST[ 'admin' ], $utf8_domain ] );
				$stmt = $db->prepare( 'INSERT INTO alias (address, goto, domain, created, modified, active, enforce_tls_in) VALUES (?, ?, ?, NOW(), NOW(), 1, 1);' );
				$stmt->execute( [ 'postmaster@' . $utf8_domain, POSTMASTER_EMAIL, $utf8_domain ] );
				if ( $ascii_domain !== $utf8_domain ) {
					$stmt = $db->prepare( 'INSERT INTO alias_domain (active, alias_domain, target_domain, created, modified) VALUES (1, ?, ?, NOW(), NOW());' );
					$stmt->execute( [ $ascii_domain, $utf8_domain ] );
				}
				$db->commit();
				$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully registered admin account and domain. The domain is currently inactive — please configure the required DNS records (SPF, DKIM, DMARC) and then activate the domain.')).'</div>';
				$msg .= sync_admin_dkim_keys_alert();
			} else {
				if ( $db->inTransaction() ) {
					$db->rollBack();
				}
			}
		} elseif ( ! empty( $_SESSION[ 'email_admin_user' ] ) && $_POST[ 'action' ] === 'start_admin_totp_setup' ) {
			$_SESSION[ 'admin_totp_setup' ] = generate_totp_secret();
		} elseif ( ! empty( $_SESSION[ 'email_admin_user' ] ) && $_POST[ 'action' ] === 'enable_admin_totp' && ! empty( $_SESSION[ 'admin_totp_setup' ] ) ) {
			if ( verify_totp_code( $_SESSION[ 'admin_totp_setup' ], $_POST[ 'totp_code' ] ?? '' ) ) {
				$stmt = $db->prepare( 'UPDATE admin SET totp_secret = ? WHERE username = ? AND active = 1;' );
				$stmt->execute( [ $_SESSION[ 'admin_totp_setup' ], $_SESSION[ 'email_admin_user' ] ] );
				unset( $_SESSION[ 'admin_totp_setup' ] );
				$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully enabled TOTP two-factor authentication')).'</div>';
			} else {
				$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Invalid TOTP code')).'</div>';
			}
		} elseif ( ! empty( $_SESSION[ 'email_admin_user' ] ) && $_POST[ 'action' ] === 'disable_admin_totp' ) {
			$stmt = $db->prepare( 'SELECT totp_secret FROM admin WHERE username = ? AND active = 1;' );
			$stmt->execute( [ $_SESSION[ 'email_admin_user' ] ] );
			$totp_secret = $stmt->fetchColumn();
			if ( is_string( $totp_secret ) && verify_totp_code( $totp_secret, $_POST[ 'totp_code' ] ?? '' ) ) {
				$stmt = $db->prepare( 'UPDATE admin SET totp_secret = NULL WHERE username = ? AND active = 1;' );
				$stmt->execute( [ $_SESSION[ 'email_admin_user' ] ] );
				unset( $_SESSION[ 'admin_totp_setup' ] );
				$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully disabled TOTP two-factor authentication')).'</div>';
			} else {
				$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Invalid TOTP code')).'</div>';
			}
		} elseif ( ! empty( $_SESSION[ 'email_admin_user' ] ) ) {
			if ( INVITE_CODES_ENABLED && $_POST[ 'action' ] === 'create_admin_invite_code' ) {
				$invite_code = create_admin_invite_code( $db, $_SESSION[ 'email_admin_user' ] );
				if( $invite_code === null ) {
					$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Unable to create invite code.')).'</div>';
				} else {
					$msg .= '<div class="green" role="status">'.sprintf(htmlspecialchars(_('Invite code created: %s')), '<code>'.htmlspecialchars( $invite_code ).'</code>').'</div>';
				}
			} elseif ( $_POST[ 'action' ] === 'update_alias' ) {
				$alias_goto = '';
				if ( isset( $_POST[ 'alias_keep_copy' ] ) ) {
					$alias_goto .= $_SESSION[ 'email_admin_user' ] . ',';
				}
				if ( ! empty( $_POST[ 'alias_to' ] ) ) {
					$additional = preg_split( "/[\s,]+/", $_POST[ 'alias_to' ] );
					$alias_goto .= validate_email_list( $additional, $msg );
				}
				$alias_goto = rtrim( $alias_goto, ',' );
				$stmt = $db->prepare( 'UPDATE alias SET goto = ? WHERE address = ? AND active = 1;' );
				$stmt->execute( [ $alias_goto, $_SESSION[ 'email_admin_user' ] ] );

			} elseif ( $_POST[ 'action' ] === 'delete_admin' && ! empty( $_POST[ 'admin' ] ) && $_SESSION[ 'email_admin_superadmin' ] ) {
				$msg .= '<div class="red" role="alert">'.sprintf(htmlspecialchars(_('Warning: This will permanently delete the admin account "%s". It cannot be reversed. Are you absolutely sure?')), htmlspecialchars( $_POST[ 'admin' ] ) ).'</div>';
				$msg .= '<form method="post"><input type="hidden" name="csrf_token" value="' . $_SESSION[ 'csrf_token' ] . '">';
				$msg .= '<input type="hidden" name="admin" value="' . htmlspecialchars( $_POST[ 'admin' ] ) . '">';
				$msg .= '<button type="submit" name="action" value="delete_admin2">'.htmlspecialchars(_('Yes, I want to permanently delete this admin account')).'</button></form>';
			} elseif ( $_POST[ 'action' ] === 'delete_domain' && ! empty( $_POST[ 'domain' ] ) && $_SESSION[ 'email_admin_superadmin' ] ) {
				$msg .= '<div class="red" role="alert">'.sprintf(htmlspecialchars(_('Warning: This will permanently delete the domain "%s". It cannot be reversed. Are you absolutely sure?')), htmlspecialchars( $_POST[ 'domain' ] ) ).'</div>';
				$msg .= '<form method="post"><input type="hidden" name="csrf_token" value="' . $_SESSION[ 'csrf_token' ] . '">';
				$msg .= '<input type="hidden" name="domain" value="' . htmlspecialchars( $_POST[ 'domain' ] ) . '">';
				$msg .= '<button type="submit" name="action" value="delete_domain2">'.htmlspecialchars(_('Yes, I want to permanently delete this domain')).'</button></form>';
			} elseif ( $_POST[ 'action' ] === 'delete_alias_domain' && ! empty( $_POST[ 'alias_domain' ] ) && $_SESSION[ 'email_admin_superadmin' ] ) {
				$msg .= '<div class="red" role="alert">'.sprintf(htmlspecialchars(_('Warning: This will permanently delete the alias domain "%s". It cannot be reversed. Are you absolutely sure?')), htmlspecialchars( $_POST[ 'alias_domain' ] ) ).'</div>';
				$msg .= '<form method="post"><input type="hidden" name="csrf_token" value="' . $_SESSION[ 'csrf_token' ] . '">';
				$msg .= '<input type="hidden" name="alias_domain" value="' . htmlspecialchars( $_POST[ 'alias_domain' ] ) . '">';
				$msg .= '<button type="submit" name="action" value="delete_alias_domain2">'.htmlspecialchars(_('Yes, I want to permanently delete this alias domain')).'</button></form>';
			} elseif ( $_POST[ 'action' ] === 'delete_alias' && ! empty( $_POST[ 'alias' ] ) ) {
				if ( ! $_SESSION[ 'email_admin_superadmin' ] && stripos( $_POST[ 'alias' ], 'postmaster@' ) === 0 ) {
					$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('The postmaster alias cannot be deleted by domain admins.')).'</div>';
				} else {
					$msg .= '<div class="red" role="alert">'.sprintf(htmlspecialchars(_('Warning: This will permanently delete the alias "%s". It cannot be reversed. Are you absolutely sure?')), htmlspecialchars( $_POST[ 'alias' ] ) ).'</div>';
					$msg .= '<form method="post"><input type="hidden" name="csrf_token" value="' . $_SESSION[ 'csrf_token' ] . '">';
					$msg .= '<input type="hidden" name="alias" value="' . htmlspecialchars( $_POST[ 'alias' ] ) . '">';
					$msg .= '<button type="submit" name="action" value="delete_alias2">'.htmlspecialchars(_('Yes, I want to permanently delete this alias')).'</button></form>';
				}
			} elseif ( $_POST[ 'action' ] === 'delete_mailbox' && ! empty( $_POST[ 'user' ] ) ) {
				$msg .= '<div class="red" role="alert">'.sprintf(htmlspecialchars(_('Warning: This will permanently delete the mailbox "%s". It cannot be reversed. Are you absolutely sure?')), htmlspecialchars( $_POST[ 'user' ] ) ).'</div>';
				$msg .= '<form method="post"><input type="hidden" name="csrf_token" value="' . $_SESSION[ 'csrf_token' ] . '">';
				$msg .= '<input type="hidden" name="user" value="' . htmlspecialchars( $_POST[ 'user' ] ) . '">';
				$msg .= '<button type="submit" name="action" value="delete_mailbox2">'.htmlspecialchars(_('Yes, I want to permanently delete this mailbox')).'</button></form>';
			} elseif ( $_POST[ 'action' ] === 'add_mailbox_identity' && is_string( $_POST[ 'user' ] ?? null ) && $_POST[ 'user' ] !== '' && is_string( $_POST[ 'identity_address' ] ?? null ) && $_POST[ 'identity_address' ] !== '' ) {
				$ok = check_domain_access( $_POST[ 'user' ], $msg );
				if ( $ok ) {
					$ok = check_email_valid( $_POST[ 'identity_address' ], $msg );
				}
				if ( $ok ) {
					$ok = check_domain_access( $_POST[ 'identity_address' ], $msg );
				}
				if ( $ok && create_mailbox_identity( $db, $_POST[ 'identity_address' ], $_POST[ 'user' ], $msg, true ) ) {
					$msg .= '<div class="green" role="status">'.htmlspecialchars(_('Successfully added identity address.')).'</div>';
				}
			} elseif ( $_POST[ 'action' ] === 'delete_mailbox_identity' && is_string( $_POST[ 'user' ] ?? null ) && $_POST[ 'user' ] !== '' && is_string( $_POST[ 'identity_address' ] ?? null ) && $_POST[ 'identity_address' ] !== '' ) {
				if ( check_domain_access( $_POST[ 'user' ], $msg ) ) {
					$stmt = $db->prepare( 'DELETE FROM alias WHERE address = ? AND identity = ?;' );
					$stmt->execute( [ $_POST[ 'identity_address' ], $_POST[ 'user' ] ] );
					$msg .= '<div class="green" role="status">'.htmlspecialchars(_('Successfully removed identity address.')).'</div>';
				}
			} elseif ( $_POST[ 'action' ] === 'delete_admin2' && ! empty( $_POST[ 'admin' ] ) && $_SESSION[ 'email_admin_superadmin' ] ) {
				if ( $_SESSION[ 'email_admin_user' ] === $_POST[ 'admin' ] ) {
					$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('You can\'t delete your own admin account!')).'</div>';
				} else {
					$stmt = $db->prepare( 'DELETE FROM admin WHERE username = ?;' );
					$stmt->execute( [ $_POST[ 'admin' ] ] );
					passkeys_delete_all_for_account( $db, 'admin', $_POST[ 'admin' ] );
					$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully deleted admin account.')).'</div>';
				}
			} elseif ( $_POST[ 'action' ] === 'delete_domain2' && ! empty( $_POST[ 'domain' ] ) && $_SESSION[ 'email_admin_superadmin' ] ) {
				$stmt = $db->prepare( 'UPDATE domain SET active = -1 WHERE domain = ?;' );
				$stmt->execute( [ $_POST[ 'domain' ] ] );
				$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully deleted domain.')).'</div>';
			} elseif ( $_POST[ 'action' ] === 'delete_alias_domain2' && ! empty( $_POST[ 'alias_domain' ] ) && $_SESSION[ 'email_admin_superadmin' ] ) {
				$stmt = $db->prepare( 'DELETE FROM alias_domain WHERE alias_domain = ?;' );
				$stmt->execute( [ $_POST[ 'alias_domain' ] ] );
				$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully deleted alias domain.')).'</div>';
			} elseif ( $_POST[ 'action' ] === 'delete_alias2' && ! empty( $_POST[ 'alias' ] ) ) {
				if ( ! $_SESSION[ 'email_admin_superadmin' ] && stripos( $_POST[ 'alias' ], 'postmaster@' ) === 0 ) {
					$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('The postmaster alias cannot be deleted by domain admins.')).'</div>';
				} elseif ( check_domain_access( $_POST[ 'alias' ], $msg ) ) {
					$stmt = $db->prepare( 'DELETE FROM alias WHERE address = ? AND identity IS NULL;' );
					$stmt->execute( [ $_POST[ 'alias' ] ] );
					$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully deleted alias.')).'</div>';
				}
			} elseif ( $_POST[ 'action' ] === 'delete_mailbox2' && ! empty( $_POST[ 'user' ] ) ) {
				if ( check_domain_access( $_POST[ 'user' ], $msg ) ) {
					$stmt = $db->prepare( 'UPDATE mailbox SET active = -2 WHERE username = ?;' );
					$stmt->execute( [ $_POST[ 'user' ] ] );
					$stmt = $db->prepare( 'UPDATE alias SET active = 0 WHERE address = ? OR identity = ?;' );
					$stmt->execute( [ $_POST[ 'user' ], $_POST[ 'user' ] ] );
					passkeys_delete_all_for_account( $db, 'user', $_POST[ 'user' ] );
					$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully deleted mailbox.')).'</div>';
				}
			} elseif ( $_POST[ 'action' ] === 'save_edit_admin' && ! empty( $_POST[ 'admin' ] ) && ( $_SESSION[ 'email_admin_superadmin' ] || $_POST[ 'admin' ] === $_SESSION[ 'email_admin_user' ] ) ) {
				$stmt = $db->prepare( 'SELECT null FROM admin WHERE username = ?;' );
				$stmt->execute( [ $_POST[ 'admin' ] ] );
				if ( ! $stmt->fetch() ) {
					$msg .= '<div class="red" role="alert">'.sprintf(htmlspecialchars(_('Oops, it looks like the admin account "%s" doesn\'t exist.')), htmlspecialchars( $_POST[ 'admin' ] ) ).'</div>';
				} else {
					if ( ! empty( $_POST[ 'pass_update' ] ) ) {
						if ( empty( $_POST[ 'pass_update2' ] ) || $_POST[ 'pass_update' ] !== $_POST[ 'pass_update2' ] ) {
							$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Passwords don\'t match!')).'</div>';
						} else {
							$hash = password_hash( $_POST[ 'pass_update' ], PASSWORD_ARGON2ID );
							$stmt = $db->prepare( 'UPDATE admin SET password_hash_type = "{ARGON2ID}", password = ?, modified = NOW() WHERE username = ?;' );
							$stmt->execute( [ $hash, $_POST[ 'admin' ] ] );
							$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully updated password.')).'</div>';
						}
					}
					if ( $_SESSION[ 'email_admin_superadmin' ] ) {
						if ( $_POST[ 'admin' ] !== $_SESSION[ 'email_admin_user' ] ) {
							$active = isset( $_POST[ 'active' ] ) ? 1 : 0;
							$superadmin = isset( $_POST[ 'superadmin' ] ) ? 1 : 0;
							$stmt = $db->prepare( 'UPDATE admin SET superadmin = ?, active = ?, modified = NOW() WHERE username = ?;' );
							$stmt->execute( [ $superadmin, $active, $_POST[ 'admin' ] ] );
						}
						$managed_domains = [];
						$stmt = $db->prepare( 'SELECT domain FROM domain_admins WHERE username = ?;' );
						$stmt->execute( [ $_POST[ 'admin' ] ] );
						while ( $tmp = $stmt->fetch( PDO::FETCH_ASSOC ) ) {
							$managed_domains [] = $tmp[ 'domain' ];
						}
						foreach ( $managed_domains as $domain ) {
							if ( ! in_array( $domain, $_POST[ 'domains' ] ?? [], true ) ) {
								$stmt = $db->prepare( 'DELETE FROM domain_admins WHERE username = ? AND domain = ?;' );
								$stmt->execute( [ $_POST[ 'admin' ], $domain ] );
							}
						}
						foreach ( $_POST[ 'domains' ] ?? [] as $domain ) {
							if ( ! in_array( $domain, $managed_domains, true ) ) {
								$stmt = $db->prepare( 'INSERT INTO domain_admins (username, domain) VALUES (?, ?);' );
								$stmt->execute( [ $_POST[ 'admin' ], $domain ] );
							}
						}
					}
					$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully edited admin account.')).'</div>';
				}
			} elseif ( $_POST[ 'action' ] === 'save_new_admin' && ! empty( $_POST[ 'admin' ] ) && $_SESSION[ 'email_admin_superadmin' ] ) {
				$stmt = $db->prepare( 'SELECT null FROM admin WHERE username = ?;' );
				$stmt->execute( [ $_POST[ 'admin' ] ] );
				if ( $stmt->fetch() ) {
					$msg .= '<div class="red" role="alert">'.sprintf(htmlspecialchars(_('Oops, it looks like the admin account "%s" already exists.')), htmlspecialchars( $_POST[ 'admin' ] ) ).'</div>';
				} else {
					if ( empty( $_POST[ 'pass_update2' ] ) || $_POST[ 'pass_update' ] !== $_POST[ 'pass_update2' ] ) {
						$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Passwords empty or don\'t match')).'</div>';
					} else {
						$hash = password_hash( $_POST[ 'pass_update' ], PASSWORD_ARGON2ID );
						$active = isset( $_POST[ 'active' ] ) ? 1 : 0;
						$superadmin = isset( $_POST[ 'superadmin' ] ) ? 1 : 0;
						$stmt = $db->prepare( 'INSERT INTO admin (password_hash_type, password, superadmin, active, username, created, modified) VALUES ("{ARGON2ID}", ?, ?, ?, ?, NOW(), NOW());' );
						$stmt->execute( [ $hash, $superadmin, $active, $_POST[ 'admin' ] ] );
						$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully created admin account.')).'</div>';
					}
				}
			} elseif ( $_POST[ 'action' ] === 'confirm_regenerate_dkim_key' && ! empty( $_POST[ 'domain' ] ) && $_SESSION[ 'email_admin_superadmin' ] ) {
				$msg .= '<div class="red" role="alert">'.sprintf(htmlspecialchars(_('Regenerating the DKIM key for "%s" requires updating your domain DNS record. Are you sure?')), htmlspecialchars( $_POST[ 'domain' ] ) ).'</div>';
				$msg .= '<form method="post"><input type="hidden" name="csrf_token" value="' . $_SESSION[ 'csrf_token' ] . '">';
				$msg .= '<input type="hidden" name="domain" value="' . htmlspecialchars( $_POST[ 'domain' ] ) . '">';
				$msg .= '<button type="submit" name="action" value="regenerate_dkim_key">'.htmlspecialchars(_('Yes, regenerate the DKIM key')).'</button></form>';
			} elseif ( $_POST[ 'action' ] === 'regenerate_dkim_key' && ! empty( $_POST[ 'domain' ] ) && $_SESSION[ 'email_admin_superadmin' ] ) {
				$stmt = $db->prepare( 'SELECT null FROM domain WHERE domain = ?;' );
				$stmt->execute( [ $_POST[ 'domain' ] ] );
				if ( ! $stmt->fetch() ) {
					$msg .= '<div class="red" role="alert">'.sprintf(htmlspecialchars(_('Oops, it looks like the domain "%s" doesn\'t exists.')), htmlspecialchars( $_POST[ 'domain' ] ) ).'</div>';
				} else {
					try {
						$dkim = generate_rsa_dkim_key();
						$stmt = $db->prepare( 'UPDATE domain SET dkim_key = ?, dkim_selector = ?, modified = NOW() WHERE domain = ?;' );
						$stmt->execute( [ $dkim[ 'key' ], $dkim[ 'selector' ], $_POST[ 'domain' ] ] );
						$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully regenerated DKIM key.')).'</div>';
						$msg .= sync_admin_dkim_keys_alert();
					} catch ( RuntimeException $exception ) {
						error_log( 'Failed to regenerate DKIM key for ' . $_POST[ 'domain' ] . ': ' . $exception->getMessage() );
						$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Unable to generate a new DKIM key.')).'</div>';
					}
				}
			} elseif ( $_POST[ 'action' ] === 'save_edit_domain' && ! empty( $_POST[ 'domain' ] ) && $_SESSION[ 'email_admin_superadmin' ] ) {
				$stmt = $db->prepare( 'SELECT dkim_key, dkim_selector, active FROM domain WHERE domain = ?;' );
				$stmt->execute( [ $_POST[ 'domain' ] ] );
				$domain_row = $stmt->fetch( PDO::FETCH_ASSOC );
				if ( ! $domain_row ) {
					$msg .= '<div class="red" role="alert">'.sprintf(htmlspecialchars(_('Oops, it looks like the domain "%s" doesn\'t exists.')), htmlspecialchars( $_POST[ 'domain' ] ) ).'</div>';
				} else {
					$active = isset( $_POST[ 'active' ] ) ? 1 : 0;
					$send_only = isset( $_POST[ 'send_only' ] ) ? 1 : 0;
					$public_registration = isset( $_POST[ 'public_registration' ] ) ? 1 : 0;
					if ( $active === 1 && (int) $domain_row[ 'active' ] !== 1 ) {
						$public_key = get_rsa_dkim_public_key_base64( $domain_row[ 'dkim_key' ] );
						if ( $public_key === null || ! check_critical_dns_records( $_POST[ 'domain' ], $domain_row[ 'dkim_selector' ], $public_key ) ) {
							$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Cannot activate domain: the required DNS records for SPF, DKIM, and DMARC are not correctly configured. Please verify the DNS records first.')).'</div>';
							$active = 0;
						}
					}
					$stmt = $db->prepare( 'UPDATE domain SET active = ?, send_only = ?, public_registration = ?, modified = NOW() WHERE domain = ?;' );
					$stmt->execute( [ $active, $send_only, $public_registration, $_POST[ 'domain' ] ] );
					$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully updated domain.')).'</div>';
					$msg .= sync_admin_dkim_keys_alert();
				}
			} elseif ( $_POST[ 'action' ] === 'save_edit_alias_domain' && ! empty( $_POST[ 'alias_domain' ] ) && $_SESSION[ 'email_admin_superadmin' ] ) {
				$stmt = $db->prepare( 'SELECT null FROM alias_domain WHERE alias_domain = ?;' );
				$stmt->execute( [ $_POST[ 'alias_domain' ] ] );
				if ( ! $stmt->fetch() ) {
					$msg .= '<div class="red" role="alert">'.sprintf(htmlspecialchars(_('Oops, it looks like the alias domain "%s" doesn\'t exists.')), htmlspecialchars( $_POST[ 'alias_domain' ] ) ).'</div>';
				} else {
					$active = isset( $_POST[ 'active' ] ) ? 1 : 0;
					$stmt = $db->prepare( 'UPDATE alias_domain set active = ?, modified = NOW() WHERE alias_domain = ?;' );
					$stmt->execute( [ $active, $_POST[ 'alias_domain' ] ] );
					$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully updated alias domain.')).'</div>';
				}
			} elseif ( $_POST[ 'action' ] === 'save_new_domain' && isset( $_POST[ 'domain' ] ) && is_string( $_POST[ 'domain' ] ) && trim( $_POST[ 'domain' ] ) !== '' && $_SESSION[ 'email_admin_superadmin' ] ) {
				$domain = trim( $_POST[ 'domain' ] );
				$stmt = $db->prepare( 'SELECT null FROM domain WHERE domain = ? UNION SELECT null FROM alias_domain WHERE alias_domain = ?;' );
				$stmt->execute( [ $domain, $domain ] );
				if ( $stmt->fetch() ) {
					$msg .= '<div class="red" role="alert">'.sprintf(htmlspecialchars(_('Oops, it looks like the domain "%s" already exists.')), htmlspecialchars( $domain ) ).'</div>';
				} else {
					$ascii_domain = idn_to_ascii( $domain, IDNA_NONTRANSITIONAL_TO_ASCII );
					$utf8_domain = idn_to_utf8( $domain, IDNA_NONTRANSITIONAL_TO_UNICODE );
					$active = isset( $_POST[ 'active' ] ) ? 1 : 0;
					$send_only = isset( $_POST[ 'send_only' ] ) ? 1 : 0;
					$public_registration = isset( $_POST[ 'public_registration' ] ) ? 1 : 0;
					$dkim = null;
					try {
						$dkim = generate_rsa_dkim_key();
					} catch ( RuntimeException $exception ) {
						error_log( 'Failed to generate DKIM key for new domain ' . $utf8_domain . ': ' . $exception->getMessage() );
						$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Unable to generate a DKIM key for the new domain.')).'</div>';
					}
					if ( $dkim !== null ) {
						$stmt = $db->prepare( 'INSERT INTO domain (active, send_only, public_registration, domain, dkim_key, dkim_selector, created, modified) VALUES (?, ?, ?, ?, ?, ?, NOW(), NOW());' );
						$stmt->execute( [ $active, $send_only, $public_registration, $utf8_domain, $dkim[ 'key' ], $dkim[ 'selector' ] ] );
						$stmt = $db->prepare( 'INSERT INTO alias (address, goto, domain, created, modified, active, enforce_tls_in) VALUES (?, ?, ?, NOW(), NOW(), 1, 1);' );
						$stmt->execute( [ 'postmaster@' . $utf8_domain, POSTMASTER_EMAIL, $utf8_domain ] );
						if($ascii_domain !== $utf8_domain){
							$stmt = $db->prepare( 'INSERT INTO alias_domain (active, alias_domain, target_domain, created, modified) VALUES (1, ?, ?, NOW(), NOW());' );
							$stmt->execute( [ $ascii_domain, $utf8_domain ] );
						}
						$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully created domain.')).'</div>';
						$msg .= sync_admin_dkim_keys_alert();
					}
				}
			} elseif ( $_POST[ 'action' ] === 'save_new_alias_domain' && ! empty( $_POST[ 'alias_domain' ] ) && $_SESSION[ 'email_admin_superadmin' ] ) {
				$stmt = $db->prepare( 'SELECT null FROM domain WHERE domain = ? UNION SELECT null FROM alias_domain WHERE alias_domain = ?;' );
				$stmt->execute( [ $_POST[ 'alias_domain' ], $_POST[ 'alias_domain' ] ] );
				if ( $stmt->fetch() ) {
					$msg .= '<div class="red" role="alert">'.sprintf(htmlspecialchars(_('Oops, it looks like the alias domain "%s" already exists.')), htmlspecialchars( $_POST[ 'alias_domain' ] ) ).'</div>';
				} else {
					$ascii_domain = idn_to_ascii($_POST['alias_domain'], IDNA_NONTRANSITIONAL_TO_ASCII);
					$utf8_domain = idn_to_utf8($_POST['alias_domain'], IDNA_NONTRANSITIONAL_TO_UNICODE);
					$active = isset( $_POST[ 'active' ] ) ? 1 : 0;
					$stmt = $db->prepare( 'INSERT INTO alias_domain (active, alias_domain, target_domain, created, modified) VALUES (?, ?, ?, NOW(), NOW());' );
					$stmt->execute( [ $active, $utf8_domain, $_POST[ 'target_domain' ] ] );
					if($ascii_domain !== $utf8_domain){
						$stmt = $db->prepare( 'INSERT INTO alias_domain (active, alias_domain, target_domain, created, modified) VALUES (?, ?, ?, NOW(), NOW());' );
						$stmt->execute( [ $active, $ascii_domain, $_POST[ 'target_domain' ] ] );
					}
					$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully created alias domain.')).'</div>';
				}
			} elseif ( $_POST[ 'action' ] === 'save_new_alias' && ! empty( $_POST[ 'alias' ] ) && ! empty( $_POST[ 'target' ] ) ) {
				$ok = check_email_valid( $_POST[ 'alias' ], $msg );
				if ( $ok ) {
					$ok = check_domain_access( $_POST[ 'alias' ], $msg );
				}
				if ( $ok ) {
					$targets = preg_split( "/[\s,]+/", $_POST[ 'target' ] );
					$alias_goto = validate_email_list( $targets, $msg );
					$stmt = $db->prepare( 'SELECT null FROM alias WHERE address = ?;' );
					$stmt->execute( [ $_POST[ 'alias' ] ] );
					if ( $stmt->fetch() ) {
						$msg .= '<div class="red" role="alert">'.sprintf(htmlspecialchars(_('Oops, it looks like the alias "%s" already exists.')), htmlspecialchars( $_POST[ 'alias' ] ) ).'</div>';
					} else {
						$parser = new EmailParser( new EmailLexer() );
						$parser->parse( $_POST[ 'alias' ] );
						$domain = $parser->getDomainPart();
						$active = isset( $_POST[ 'active' ] ) ? 1 : 0;
						$enforce_tls_in = isset( $_POST[ 'enforce_tls_in' ] ) ? 1 : 0;
						$stmt = $db->prepare( 'INSERT INTO alias (goto, address, domain, active, created, modified, enforce_tls_in) VALUES (?, ?, ?, ?, NOW(), NOW(), ?);' );
						$stmt->execute( [ $alias_goto, $_POST[ 'alias' ], $domain, $active, $enforce_tls_in ] );
						$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully added alias.')).'</div>';
					}
				}
			} elseif ( $_POST[ 'action' ] === 'save_edit_alias' && ! empty( $_POST[ 'alias' ] ) && ! empty( $_POST[ 'target' ] ) ) {
				if ( ! $_SESSION[ 'email_admin_superadmin' ] && stripos( $_POST[ 'alias' ], 'postmaster@' ) === 0 ) {
					$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('The postmaster alias cannot be modified by domain admins.')).'</div>';
				} else {
					$ok = check_email_valid( $_POST[ 'alias' ], $msg );
					if ( $ok ) {
						$ok = check_domain_access( $_POST[ 'alias' ], $msg );
					}
					if ( $ok ) {
						$targets = preg_split( "/[\s,]+/", $_POST[ 'target' ] );
						$alias_goto = validate_email_list( $targets, $msg );
						$active = isset( $_POST[ 'active' ] ) ? 1 : 0;
						$enforce_tls_in = isset( $_POST[ 'enforce_tls_in' ] ) ? 1 : 0;
						$stmt = $db->prepare( 'UPDATE alias SET goto = ?, active = ?, enforce_tls_in = ?, modified = NOW() WHERE address = ? AND identity IS NULL;' );
						$stmt->execute( [ $alias_goto, $active, $enforce_tls_in, $_POST[ 'alias' ] ] );
						$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully updated alias.')).'</div>';
					}
				}
			} elseif ( $_POST[ 'action' ] === 'save_edit_mailbox' && ! empty( $_POST[ 'user' ] ) ) {
				$ok = check_email_valid( $_POST[ 'user' ], $msg );
				if ( $ok ) {
					$ok = check_domain_access( $_POST[ 'user' ], $msg );
				}
				if ( $ok ) {
					$inactivity_period = filter_var( $_POST[ 'inactivity_period' ] ?? null, FILTER_VALIDATE_INT );
					$valid_inactivity_period = $inactivity_period !== false && (
						in_array( $inactivity_period, INACTIVITY_PERIOD_MONTHS, true )
						|| ( ALLOW_ACCOUNT_NEVER_DELETE && $inactivity_period === 0 )
					);
					$spam_reject_score = filter_var( $_POST[ 'spam_reject_score' ] ?? null, FILTER_VALIDATE_INT );
					$valid_spam_settings = in_array( $spam_reject_score, SPAM_REJECT_SCORE_OPTIONS, true );
					$mail_delete_sent_days = filter_var( $_POST[ 'mail_delete_sent_days' ] ?? null, FILTER_VALIDATE_INT );
					$mail_delete_inbox_days = filter_var( $_POST[ 'mail_delete_inbox_days' ] ?? null, FILTER_VALIDATE_INT );
					$mail_delete_trash_days = filter_var( $_POST[ 'mail_delete_trash_days' ] ?? null, FILTER_VALIDATE_INT );
					$mail_delete_junk_days = filter_var( $_POST[ 'mail_delete_junk_days' ] ?? null, FILTER_VALIDATE_INT );
					$valid_retention_settings = in_array( $mail_delete_sent_days, RETENTION_PERIOD_DAYS, true )
						&& in_array( $mail_delete_inbox_days, RETENTION_PERIOD_DAYS, true )
						&& in_array( $mail_delete_trash_days, RETENTION_PERIOD_DAYS, true )
						&& in_array( $mail_delete_junk_days, RETENTION_PERIOD_DAYS, true );
					$blocked_senders = is_string( $_POST[ 'blocked_senders' ] ?? null ) ? parse_sender_address_list( $_POST[ 'blocked_senders' ] ) : null;
					$whitelisted_senders = is_string( $_POST[ 'whitelisted_senders' ] ?? null ) ? parse_sender_address_list( $_POST[ 'whitelisted_senders' ] ) : null;
					$valid_sender_addresses = $blocked_senders !== null && $whitelisted_senders !== null;
					$sender_lists_overlap = $valid_sender_addresses && (bool) array_intersect( $blocked_senders, $whitelisted_senders );
					$vacation_enabled = isset( $_POST[ 'vacation_enabled' ] ) ? 1 : 0;
					$vacation_subject = is_string( $_POST[ 'vacation_subject' ] ?? null ) ? trim( $_POST[ 'vacation_subject' ] ) : '';
					$vacation_message = is_string( $_POST[ 'vacation_message' ] ?? null ) ? trim( $_POST[ 'vacation_message' ] ) : '';
					$vacation_start = ! empty( $_POST[ 'vacation_start' ] ) && is_string( $_POST[ 'vacation_start' ] ) ? date( 'Y-m-d H:i:s', strtotime( $_POST[ 'vacation_start' ] ) ) : null;
					$vacation_end = ! empty( $_POST[ 'vacation_end' ] ) && is_string( $_POST[ 'vacation_end' ] ) ? date( 'Y-m-d H:i:s', strtotime( $_POST[ 'vacation_end' ] ) ) : null;
					$valid_vacation = ! $vacation_enabled || $vacation_message !== '';
					$valid_vacation_dates = $vacation_start === null || $vacation_end === null || $vacation_start < $vacation_end;
					if ( ! $valid_inactivity_period || ! $valid_spam_settings || ! $valid_retention_settings ) {
						$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Please select valid mailbox settings.')).'</div>';
					} elseif ( ! $valid_sender_addresses ) {
						$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Please enter a valid email address on each line.')).'</div>';
					} elseif ( $sender_lists_overlap ) {
						$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('An email address cannot be both blocked and whitelisted.')).'</div>';
					} elseif ( ! $valid_vacation ) {
						$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Please enter a vacation message.')).'</div>';
					} elseif ( ! $valid_vacation_dates ) {
						$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('The end date must be after the start date.')).'</div>';
					} else {
						$alias_goto = '';
						if ( isset( $_POST[ 'alias_keep_copy' ] ) ) {
							$alias_goto .= $_POST[ 'user' ] . ',';
						}
						if ( ! empty( $_POST[ 'alias_to' ] ) ) {
							$additional = preg_split( "/[\s,]+/", $_POST[ 'alias_to' ] );
							$alias_goto .= validate_email_list( $additional, $msg );
						}
						$alias_goto = rtrim( $alias_goto, ',' );
						$stmt = $db->prepare( 'UPDATE alias SET goto = ?, enforce_tls_in = ?, active = ? WHERE address = ?;' );
						$stmt->execute( [ $alias_goto, ( isset( $_POST[ 'enforce_tls_in' ] ) ? 1 : 0 ), ( isset( $_POST[ 'active' ] ) ? 1 : 0 ), $_POST[ 'user' ] ] );
						$stmt = $db->prepare( 'UPDATE alias SET active = ? WHERE identity = ?;' );
						$stmt->execute( [ ( isset( $_POST[ 'active' ] ) ? 1 : 0 ), $_POST[ 'user' ] ] );
						$stmt = $db->prepare( 'UPDATE mailbox SET enforce_tls_in = ?, enforce_tls_out = ?, active = ?, trusted = ?, quota = ?, inactivity_period = ?, spam_reject_score = ?, mail_delete_sent_days = ?, mail_delete_inbox_days = ?, mail_delete_trash_days = ?, mail_delete_junk_days = ?, blocked_senders = ?, whitelisted_senders = ?, vacation_enabled = ?, vacation_subject = ?, vacation_message = ?, vacation_start = ?, vacation_end = ?, modified = NOW() WHERE username = ?;' );
						$stmt->execute( [ ( isset( $_POST[ 'enforce_tls_in' ] ) ? 1 : 0 ), ( isset( $_POST[ 'enforce_tls_out' ] ) ? 1 : 0 ), ( isset( $_POST[ 'active' ] ) ? 1 : 0 ), ( isset( $_POST[ 'trusted' ] ) ? 1 : 0 ), DEFAULT_QUOTA, $inactivity_period, $spam_reject_score, $mail_delete_sent_days, $mail_delete_inbox_days, $mail_delete_trash_days, $mail_delete_junk_days, implode( "\n", $blocked_senders ), implode( "\n", $whitelisted_senders ), $vacation_enabled, $vacation_subject, $vacation_message, $vacation_start, $vacation_end, $_POST[ 'user' ] ] );
						$stmt = $db->prepare( 'INSERT INTO vacation_sieve_queue (username, next_check) VALUES (?, NOW()) ON DUPLICATE KEY UPDATE next_check = NOW();' );
						$stmt->execute( [ $_POST[ 'user' ] ] );
						$msg .= '<div class="green" role="status">'.htmlspecialchars(_('Successfully updated mailbox.')).'</div>';
					}
				}
			} elseif ( $_POST[ 'action' ] === 'save_new_mailbox' && ! empty( $_POST[ 'user' ] ) ) {
				$email = mb_strtolower( $_POST[ 'user' ] );
				$ok = check_email_valid( $email, $msg );
				if ( $ok ) {
					$ok = check_domain_access( $email, $msg );
				}
				if ( $ok ) {
					$stmt = $db->prepare( 'SELECT null FROM mailbox WHERE username = ? UNION SELECT null FROM alias WHERE address = ?;' );
					$stmt->execute( [ $email, $email ] );
					if ( $stmt->fetch() ) {
						$ok = false;
						$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Sorry, this user already exists')).'</div>';
					}
					if ( $ok ) {
						$parser = new EmailParser( new EmailLexer() );
						$parser->parse( $email );
						$user = $parser->getLocalPart();
						$domain = $parser->getDomainPart();
						$hash = password_hash( $_POST[ 'pwd' ], PASSWORD_ARGON2ID );
						$alias_goto = '';
						if ( isset( $_POST[ 'alias_keep_copy' ] ) ) {
							$alias_goto .= $email . ',';
						}
						if ( ! empty( $_POST[ 'alias_to' ] ) ) {
							$additional = preg_split( "/[\s,]+/", $_POST[ 'alias_to' ] );
							$alias_goto .= validate_email_list( $additional, $msg );
						}
						$alias_goto = rtrim( $alias_goto, ',' );
						$db->beginTransaction();
						$stmt = $db->prepare( 'INSERT INTO alias (address, goto, domain, created, modified, enforce_tls_in, active) VALUES (?, ?, ?, NOW(), NOW(), ?, ?);' );
						$stmt->execute( [ $email, $alias_goto, $domain, ( isset( $_POST[ 'enforce_tls_in' ] ) ? 1 : 0 ), ( isset( $_POST[ 'active' ] ) ? 1 : 0 ) ] );
						$stmt = $db->prepare( 'INSERT INTO mailbox (username, password, quota, local_part, domain, created, modified, password_hash_type, openpgpkey_wkd, feedback_id, enforce_tls_in, enforce_tls_out, active) VALUES(?, ?, ?, ?, ?, NOW(), NOW(), ?, ?, ?, ?, ?, ?);' );
						$stmt->execute( [ $email, $hash, DEFAULT_QUOTA, $user, $domain, '{ARGON2ID}', z_base32_encode( hash( 'sha1', mb_strtolower( $user ), true ) ), generate_feedback_id( $db ), ( isset( $_POST[ 'enforce_tls_in' ] ) ? 1 : 0 ), ( isset( $_POST[ 'enforce_tls_out' ] ) ? 1 : 0 ), ( isset( $_POST[ 'active' ] ) ? 1 : 0 ) ] );
						if ( ! create_clearnet_onion_identity( $db, $email, $msg ) ) {
							$db->rollBack();
						} else {
							$db->commit();
							$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully created new mailbox!')).'</div>';
						}
					}
				}
			} elseif ( $_POST[ 'action' ] === 'save_password_mailbox' && ! empty( $_POST[ 'user' ] ) ) {
				$ok = check_email_valid( $_POST[ 'user' ], $msg );
				if ( $ok ) {
					$ok = check_domain_access( $_POST[ 'user' ], $msg );
				}
				if ( $ok ) {
					if ( empty( $_POST[ 'pass_update' ] ) || empty( $_POST[ 'pass_update2' ] ) || $_POST[ 'pass_update' ] !== $_POST[ 'pass_update2' ] ) {
						$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Passwords empty or don\'t match')).'</div>';
					} else {
						$hash = password_hash( $_POST[ 'pass_update' ], PASSWORD_ARGON2ID );
						$stmt = $db->prepare( 'UPDATE mailbox SET password_hash_type = "{ARGON2ID}", password = ? WHERE username = ?;' );
						$stmt->execute( [ $hash, $_POST[ 'user' ] ] );
						$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully updated password')).'</div>';
					}
				}
			} elseif ( $_POST[ 'action' ] === 'disable_tfa_mailbox' && ! empty( $_POST[ 'user' ] ) ) {
				$ok = check_email_valid( $_POST[ 'user' ], $msg );
				if ( $ok ) {
					$ok = check_domain_access( $_POST[ 'user' ], $msg );
				}
				if ( $ok ) {
					$stmt = $db->prepare( 'UPDATE mailbox SET tfa = 0, totp_secret = NULL WHERE username = ?;' );
					$stmt->execute( [ $_POST[ 'user' ] ] );
					$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully disabled two-factor authentication')).'</div>';
				}
			}
		}
	}
}
?>
<!DOCTYPE html>
    <html lang="<?php echo $language; ?>" dir="<?php echo $dir; ?>">
    <head>
        <title><?php echo htmlspecialchars(_('E-Mail and XMPP - Admin management')); ?></title>
        <meta http-equiv="Content-Type" content="text/html; charset=utf-8">
        <meta name="author" content="Daniel Winzen">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <meta name="description" content="<?php echo htmlspecialchars(_('Lets domain owners manage their email domain and user accounts.')); ?>">
        <link rel="canonical" href="<?php echo CANONICAL_URL; ?>admin.php">
        <link rel="alternate" href="<?php echo CANONICAL_URL; ?>admin.php" hreflang="x-default">
	    <?php alt_links(); ?>
        <meta property="og:type" content="website">
        <meta property="og:title" content="<?php echo htmlspecialchars(_('E-Mail and XMPP - Admin management')); ?>">
        <meta property="og:description" content="<?php echo htmlspecialchars(_('Lets domain owners manage their email domain and user accounts.')); ?>">
        <meta property="og:url" content="<?php echo CANONICAL_URL; ?>admin.php">
        <meta property="og:locale" content="<?php echo $locale; ?>">
        <script type="application/ld+json">{"@context":"https://schema.org","@type":"WebPage","name":"<?php echo htmlspecialchars(_('E-Mail and XMPP - Admin management')); ?>", "description": "<?php echo htmlspecialchars(_('Lets domain owners manage their email domain and user accounts.')); ?>"}</script>
    </head>
    <body>
	<main><h1><?php echo htmlspecialchars(_('E-Mail and XMPP - Admin management')); ?></h1>
        <?php
		if ( ! empty( $_SESSION[ 'email_admin_user' ] ) ) { ?>
        <form method="post"><input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
        <p><?php printf(htmlspecialchars(_('Logged in as %s')), htmlspecialchars( $_SESSION[ 'email_admin_user' ] ) ); ?> |
            <button name="action" value="logout" type="submit"><?php echo htmlspecialchars(_('Logout')); ?></button><?php
			if ( $_SESSION[ 'email_admin_superadmin' ] ) {
				?> | <a href="?action=admins"><?php echo htmlspecialchars(_('Manage admins')); ?></a><?php
				?> | <a href="?action=alias_domains"><?php echo htmlspecialchars(_('Manage alias domains')); ?></a><?php
			}
			if ( INVITE_CODES_ENABLED ) {
				?> | <a href="?action=invite_codes"><?php echo htmlspecialchars(_('Manage invite codes')); ?></a><?php
			}
			?> | <a href="?action=edit_admin"><?php echo htmlspecialchars(_('Manage your admin account')); ?></a><?php
			?> | <a href="?action=domains"><?php echo htmlspecialchars(_('Manage domains')); ?></a><?php
			?> | <a href="?action=alias"><?php echo htmlspecialchars(_('Manage aliases')); ?></a><?php
			?> | <a href="?action=mailbox"><?php echo htmlspecialchars(_('Manage mailboxes')); ?></a><?php
			?> | <a href="?action=reports"><?php echo htmlspecialchars(_('Reports')); ?></a><?php
			?></p></form><?php
	}
	echo "<p>$msg</p>";
	if ( ! empty( $_SESSION[ 'admin_totp_pending' ] ) ) { ?>
        <p><?php echo htmlspecialchars(_('Enter the current code from your authenticator app to finish logging in.')); ?></p>
        <form class="form_limit" action="admin.php" method="post">
            <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
            <input type="hidden" name="action" value="verify_admin_totp">
            <div class="row">
                <div class="col"><label for="totp_code"><?php echo htmlspecialchars(_('Authentication code')); ?></label></div>
                <div class="col"><input type="text" name="totp_code" id="totp_code" inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code" required autofocus></div>
            </div>
            <button type="submit"><?php echo htmlspecialchars(_('Confirm')); ?></button>
        </form>
	<?php } elseif ( empty( $_SESSION[ 'email_admin_user' ] ) ) { ?>
        <form class="form_limit" action="admin.php" method="post">
            <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
            <div class="row">
                <div class="col"><label for="user"><?php echo htmlspecialchars(_('Username')); ?></label></div>
                <div class="col"><input type="text" name="user" id="user" autocomplete="username" required autofocus></div>
            </div>
            <div class="row">
                <div class="col"><label for="pwd"><?php echo htmlspecialchars(_('Password')); ?></label></div>
                <div class="col"><input type="password" name="pwd" id="pwd" autocomplete="new-password" required></div>
            </div>
			<?php send_captcha(); ?>
            <div class="row">
                <div class="col">
                    <button name="action" value="login" type="submit"><?php echo htmlspecialchars(_('Login')); ?></button>
                </div>
            </div>
        </form>
        <form class="form_limit" id="passkey-login-form" data-passkey-url="admin.php">
            <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
            <div class="row">
                <div class="col">
                    <button type="button" id="passkey-login-btn"><?php echo htmlspecialchars(_('Sign in with passkey')); ?></button>
                </div>
            </div>
        </form>
        <script src="passkeys.js"></script>
		<?php if ( PUBLIC_ADMIN_REGISTRATION_ENABLED ) { ?>
        <h2><?php echo htmlspecialchars(_('Register admin account')); ?></h2>
        <p><?php echo htmlspecialchars(_('Register a new admin account with your own domain. The domain will be created as inactive until the required DNS records (SPF, DKIM, DMARC) are configured.')); ?></p>
        <form class="form_limit" action="admin.php" method="post">
            <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
            <div class="row">
                <div class="col"><label for="reg_admin"><?php echo htmlspecialchars(_('Username')); ?></label></div>
                <div class="col"><input type="text" name="admin" id="reg_admin" autocomplete="username" required></div>
            </div>
            <div class="row">
                <div class="col"><label for="reg_domain"><?php echo htmlspecialchars(_('Domain')); ?></label></div>
                <div class="col"><input type="text" name="domain" id="reg_domain" required></div>
            </div>
            <div class="row">
                <div class="col"><label for="reg_pass_update"><?php echo htmlspecialchars(_('Password')); ?></label></div>
                <div class="col"><input type="password" name="pass_update" id="reg_pass_update" autocomplete="new-password" required></div>
            </div>
            <div class="row">
                <div class="col"><label for="reg_pass_update2"><?php echo htmlspecialchars(_('Password again')); ?></label></div>
                <div class="col"><input type="password" name="pass_update2" id="reg_pass_update2" autocomplete="new-password" required></div>
            </div>
			<?php send_captcha(); ?>
            <div class="row">
                <div class="col">
                    <button name="action" value="save_public_admin_registration" type="submit"><?php echo htmlspecialchars(_('Register')); ?></button>
                </div>
            </div>
        </form>
		<?php } ?>
	<?php } else {
		if ( empty( $_REQUEST[ 'action' ] ) || in_array( $_REQUEST[ 'action' ], [ 'login', 'verify_admin_totp' ], true ) ) {
			?><p><?php echo htmlspecialchars(_('Welcome to the admin management interface. You can configure your domain(s) and accounts here. Please select an option from the menu.')); ?></p><?php
		} elseif ( INVITE_CODES_ENABLED && in_array( $_REQUEST[ 'action' ], [ 'invite_codes', 'create_admin_invite_code' ], true ) ) {
			send_manage_invite_codes();
		} elseif ( in_array( $_REQUEST[ 'action' ], [ 'admins', 'delete_admin2' ], true ) && $_SESSION[ 'email_admin_superadmin' ] ) {
			send_manage_admins();
		} elseif ( in_array( $_REQUEST[ 'action' ], [ 'domains', 'delete_domain2' ], true ) ) {
			send_manage_domains();
		} elseif ( in_array( $_REQUEST[ 'action' ], [ 'alias_domains', 'delete_alias_domain2' ], true ) && $_SESSION[ 'email_admin_superadmin' ] ) {
			send_manage_alias_domains();
		} elseif ( in_array( $_REQUEST[ 'action' ], [ 'alias', 'delete_alias2' ], true ) ) {
			send_manage_aliases();
		} elseif ( in_array( $_REQUEST[ 'action' ], [ 'mailbox', 'delete_mailbox2' ], true ) ) {
			send_manage_mailboxes();
		} elseif ( in_array( $_REQUEST[ 'action' ], [ 'reports' ], true ) ) {
			send_reports();
		} elseif ( in_array( $_REQUEST[ 'action' ], [ 'new_admin', 'save_new_admin' ], true ) && $_SESSION[ 'email_admin_superadmin' ] ) {
			send_new_admin();
		} elseif ( in_array( $_REQUEST[ 'action' ], [ 'new_domain', 'save_new_domain' ], true ) && $_SESSION[ 'email_admin_superadmin' ] ) {
			send_new_domain();
		} elseif ( in_array( $_REQUEST[ 'action' ], [ 'new_alias_domain', 'save_new_alias_domain' ], true ) && $_SESSION[ 'email_admin_superadmin' ] ) {
			send_new_alias_domain();
		} elseif ( in_array( $_REQUEST[ 'action' ], [ 'new_alias', 'save_new_alias' ], true ) ) {
			send_new_alias();
		} elseif ( in_array( $_REQUEST[ 'action' ], [ 'new_mailbox', 'save_new_mailbox' ], true ) ) {
			send_new_mailbox();
		} elseif ( in_array( $_REQUEST[ 'action' ], [ 'edit_admin', 'save_edit_admin', 'start_admin_totp_setup', 'enable_admin_totp', 'disable_admin_totp' ], true ) ) {
			send_edit_admin();
		} elseif ( in_array( $_REQUEST[ 'action' ], [ 'edit_domain', 'save_edit_domain', 'regenerate_dkim_key' ], true ) ) {
			send_edit_domain();
		} elseif ( in_array( $_REQUEST[ 'action' ], [ 'edit_alias_domain', 'save_edit_alias_domain' ], true ) && $_SESSION[ 'email_admin_superadmin' ] ) {
			send_edit_alias_domain();
		} elseif ( in_array( $_REQUEST[ 'action' ], [ 'edit_alias', 'save_edit_alias' ], true ) ) {
			send_edit_alias();
		} elseif ( in_array( $_REQUEST[ 'action' ], [ 'edit_mailbox', 'save_edit_mailbox', 'save_password_mailbox', 'disable_tfa_mailbox', 'add_mailbox_identity', 'delete_mailbox_identity' ], true ) ) {
			send_edit_mailbox();
		} elseif ( empty( $msg ) ) {
			?><p><?php echo htmlspecialchars(_('Oops, it looks like the page you tried to access does not exist or you do not have permission to access it.')) ?></p><?php
		}
	} ?>
    </main>
    </body>
</html>

<?php

function sync_admin_dkim_keys_alert(): string
{
	try {
		sync_rspamd_dkim_keys( get_db_instance() );
		return '';
	} catch ( PDOException | RuntimeException $exception ) {
		error_log( 'Failed to synchronize DKIM signing keys after domain update: ' . $exception->getMessage() );
		return '<div class="red" role="alert">' . htmlspecialchars(_('The domain was saved, but DKIM keys could not be synchronized to Redis. The scheduled sync will retry.')) . '</div>';
	}
}

function send_manage_invite_codes(): void
{
	if ( ! INVITE_CODES_ENABLED ) {
		return;
	}
	$db = get_db_instance();
	$page = get_admin_list_page();
	$search = get_admin_list_search();
	$offset = ( $page - 1 ) * ADMIN_LIST_PAGE_SIZE;
	$search_pattern = $search !== '' ? '%' . $search . '%' : null;
	$search_clause = $search !== '' ? ' WHERE code LIKE :code_search OR generated_by LIKE :user_search OR generated_by_admin LIKE :admin_search OR redeemed_by LIKE :redeemed_search' : '';
	$countStmt = $db->prepare( 'SELECT COUNT(*) FROM invite_codes' . $search_clause . ';' );
	if ( $search_pattern !== null ) {
		$countStmt->execute( [
			'code_search' => $search_pattern,
			'user_search' => $search_pattern,
			'admin_search' => $search_pattern,
			'redeemed_search' => $search_pattern,
		] );
	} else {
		$countStmt->execute();
	}
	$total = (int) $countStmt->fetchColumn();
	$totalPages = max( 1, (int) ceil( $total / ADMIN_LIST_PAGE_SIZE ) );
	$stmt = $db->prepare( 'SELECT code, generated_by, generated_by_admin, created_at, redeemed_by, redeemed_at FROM invite_codes' . $search_clause . ' ORDER BY created_at DESC, id DESC LIMIT :limit OFFSET :offset;' );
	if ( $search_pattern !== null ) {
		$stmt->bindValue( ':code_search', $search_pattern, PDO::PARAM_STR );
		$stmt->bindValue( ':user_search', $search_pattern, PDO::PARAM_STR );
		$stmt->bindValue( ':admin_search', $search_pattern, PDO::PARAM_STR );
		$stmt->bindValue( ':redeemed_search', $search_pattern, PDO::PARAM_STR );
	}
	$stmt->bindValue( ':limit', ADMIN_LIST_PAGE_SIZE, PDO::PARAM_INT );
	$stmt->bindValue( ':offset', $offset, PDO::PARAM_INT );
	$stmt->execute();
	?>
    <h2><?php echo htmlspecialchars(_('Invite codes')); ?></h2>
	<?php render_admin_search( 'invite_codes', $search ); ?>
    <form class="form_limit" action="admin.php" method="post">
        <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
        <button name="action" value="create_admin_invite_code" type="submit"><?php echo htmlspecialchars(_('Generate invite code')); ?></button>
    </form>
	<?php
	while ( $invite = $stmt->fetch( PDO::FETCH_ASSOC ) ) {
		$creator = $invite[ 'generated_by' ] ?? $invite[ 'generated_by_admin' ];
		?>
        <p><code><?php echo htmlspecialchars( $invite[ 'code' ] ); ?></code> —
			<?php echo htmlspecialchars(_('Created by')); ?> <?php echo htmlspecialchars( $creator ); ?> (<?php echo htmlspecialchars( $invite[ 'created_at' ] ); ?>)
			<?php if ( $invite[ 'redeemed_by' ] !== null ) { ?>
				— <?php echo htmlspecialchars(_('Used by')); ?> <?php echo htmlspecialchars( $invite[ 'redeemed_by' ] ); ?> (<?php echo htmlspecialchars( $invite[ 'redeemed_at' ] ); ?>)
			<?php } else { ?>
				— <?php echo htmlspecialchars(_('Not yet used')); ?>
			<?php } ?>
        </p>
		<?php
	}
	render_admin_pagination( 'invite_codes', $page, $totalPages, $search );
}

function get_admin_list_page(): int
{
	$page = isset( $_GET[ 'page' ] ) ? (int) $_GET[ 'page' ] : 1;
	return max( 1, $page );
}

function get_admin_list_search(): string
{
	return is_string( $_GET[ 'search' ] ?? null ) ? trim( $_GET[ 'search' ] ) : '';
}

function render_admin_search( string $action, string $search ): void
{
	?>
    <form action="admin.php" method="get">
        <input type="hidden" name="action" value="<?php echo htmlspecialchars( $action ); ?>">
        <label for="list_search"><?php echo htmlspecialchars(_('Search')); ?></label>
        <input type="search" name="search" id="list_search" value="<?php echo htmlspecialchars( $search ); ?>">
        <button type="submit"><?php echo htmlspecialchars(_('Search')); ?></button>
		<?php if ( $search !== '' ) { ?>
            <a href="?action=<?php echo rawurlencode( $action ); ?>"><?php echo htmlspecialchars(_('Clear search')); ?></a>
		<?php } ?>
    </form>
	<?php
}

function render_admin_pagination( string $action, int $page, int $totalPages, string $search = '' ): void
{
	if ( $totalPages <= 1 ) {
		return;
	}
	$base = '?action=' . rawurlencode( $action );
	if ( $search !== '' ) {
		$base .= '&search=' . rawurlencode( $search );
	}
	echo '<div class="row">';
	if ( $page > 1 ) {
		echo '<a href="' . $base . '&page=' . ( $page - 1 ) . '">' . htmlspecialchars( _('Previous') ) . '</a> ';
	}
	for ( $i = 1; $i <= $totalPages; ++$i ) {
		if ( $i === $page ) {
			echo '<strong> ' . $i . ' </strong>';
		} else {
			echo '<a href="' . $base . '&page=' . $i . '"> ' . $i . ' </a>';
		}
	}
	if ( $page < $totalPages ) {
		echo ' <a href="' . $base . '&page=' . ( $page + 1 ) . '">' . htmlspecialchars( _('Next') ) . '</a>';
	}
	echo '</div>';
}

function send_manage_admins(): void
{
	$db = get_db_instance();
	$page = get_admin_list_page();
	$search = get_admin_list_search();
	$offset = ( $page - 1 ) * ADMIN_LIST_PAGE_SIZE;
	$search_pattern = $search !== '' ? '%' . $search . '%' : null;
	$search_clause = $search !== '' ? ' WHERE username LIKE :search' : '';
	$countStmt = $db->prepare( 'SELECT COUNT(*) FROM admin' . $search_clause . ';' );
	if ( $search_pattern !== null ) {
		$countStmt->execute( [ 'search' => $search_pattern ] );
	} else {
		$countStmt->execute();
	}
	$total = (int) $countStmt->fetchColumn();
	$totalPages = max( 1, (int) ceil( $total / ADMIN_LIST_PAGE_SIZE ) );
	$stmt = $db->prepare( 'SELECT username, modified, active FROM admin' . $search_clause . ' ORDER BY username LIMIT :limit OFFSET :offset;' );
	if ( $search_pattern !== null ) {
		$stmt->bindValue( ':search', $search_pattern, PDO::PARAM_STR );
	}
	$stmt->bindValue( ':limit', ADMIN_LIST_PAGE_SIZE, PDO::PARAM_INT );
	$stmt->bindValue( ':offset', $offset, PDO::PARAM_INT );
	$stmt->execute();
	?>
    <p><a href="?action=new_admin"><?php echo htmlspecialchars(_('Create new admin')); ?></a></p>
	<?php render_admin_search( 'admins', $search ); ?>
    <form class="form_limit" action="admin.php" method="post">
        <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
        <input type="hidden" name="action" value="edit_admin">
        <div class="row">
            <div class="col"><?php echo htmlspecialchars(_('Admin')); ?></div>
            <div class="col"><?php echo htmlspecialchars(_('Active')); ?></div>
            <div class="col"><?php echo htmlspecialchars(_('Last modified')); ?></div>
            <div class="col"><?php echo htmlspecialchars(_('Edit account')); ?></div>
        </div>
		<?php
		while ( $tmp = $stmt->fetch( PDO::FETCH_ASSOC ) ) {
			$active = $tmp[ 'active' ] === 1 ? _('Active') : _('Disabled');
			echo '<div class="row"><div class="col">' . htmlspecialchars( $tmp[ 'username' ] ) . '</div><div class="col">' . htmlspecialchars($active) . '</div><div class="col">' . $tmp[ 'modified' ] . '</div><div class="col"><button type="submit" name="admin" value="' . htmlspecialchars( $tmp[ 'username' ] ) . '">'.htmlspecialchars(_('Edit')).'</button></div></div>';
		}
		?></form>
    <p><a href="?action=new_admin"><?php echo htmlspecialchars(_('Create new admin')); ?></a></p>
	<?php
	render_admin_pagination( 'admins', $page, $totalPages, $search );
}

function send_edit_admin(): void
{
	$db = get_db_instance();
	$admin = $_POST[ 'admin' ] ?? $_SESSION[ 'email_admin_user' ];
	$stmt = $db->prepare( 'SELECT username, superadmin, active, totp_secret FROM admin WHERE username = ?;' );
	$stmt->execute( [ $admin ] );
	if ( $admin = $stmt->fetch( PDO::FETCH_ASSOC ) ) {
		?>
        <h2><?php printf(htmlspecialchars(_('Edit admin account %s')), htmlspecialchars( $admin[ 'username' ] ) ); ?></h2>
        <form class="form_limit" action="admin.php" method="post">
            <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
            <input type="hidden" name="admin" value="<?php echo htmlspecialchars( $admin[ 'username' ] ); ?>"
                   autocomplete="username">
            <div class="row">
                <div class="col"><label for="pass_update"><?php echo htmlspecialchars(_('Password')); ?></label></div>
                <div class="col"><input type="password" name="pass_update" id="pass_update" autocomplete="new-password">
                </div>
            </div>
            <div class="row">
                <div class="col"><label for="pass_update2"><?php echo htmlspecialchars(_('Password again')); ?></label></div>
                <div class="col"><input type="password" name="pass_update2" id="pass_update2"
                                        autocomplete="new-password"></div>
            </div>
			<?php if ( $admin[ 'username' ] !== $_SESSION[ 'email_admin_user' ] ) { ?>
                <div class="row">
                    <div class="col"><label><input type="checkbox" name="superadmin"
                                                   value="1"<?php echo $admin[ 'superadmin' ] ? ' checked' : ''; ?>><?php echo htmlspecialchars(_('Superadmin')); ?></label>
                    </div>
                    <div class="col"><?php echo htmlspecialchars(_('Superadmins can manage other admins')); ?></div>
                </div>
                <div class="row">
                    <div class="col"><label><input type="checkbox" name="active"
                                                   value="1"<?php echo $admin[ 'active' ] ? ' checked' : ''; ?>><?php echo htmlspecialchars(_('Active')); ?></label>
                    </div>
                </div>
			<?php } else { ?>
                <div class="row">
                    <div class="col"><label><input type="checkbox" name="superadmin"
                                                   value="1"<?php echo $admin[ 'superadmin' ] ? ' checked' : ''; ?>
                                                   disabled><?php echo htmlspecialchars(_('Superadmin')); ?></label></div>
                    <div class="col"><?php echo htmlspecialchars(_('Superadmins can manage other admins')); ?></div>
                </div>
                <div class="row">
                    <div class="col"><label><input type="checkbox" name="active"
                                                   value="1"<?php echo $admin[ 'active' ] ? ' checked' : ''; ?>
                                                   disabled><?php echo htmlspecialchars(_('Active')); ?></label></div>
                </div>
			<?php } ?>
            <div class="row">
                <div class="col"><label for="domains"><?php echo htmlspecialchars(_('Managed domains')); ?></label></div>
                <div class="col"><select name="domains[]" id="domains" multiple><?php
						$domains = [];
						$managed_domains = [];
						$stmt = $db->query( 'SELECT domain FROM domain ORDER BY domain;' );
						while ( $tmp = $stmt->fetch( PDO::FETCH_ASSOC ) ) {
							$domains [] = $tmp[ 'domain' ];
						}
						$stmt = $db->prepare( 'SELECT domain FROM domain_admins WHERE username = ?;' );
						$stmt->execute( [ $admin[ 'username' ] ] );
						while ( $tmp = $stmt->fetch( PDO::FETCH_ASSOC ) ) {
							$managed_domains [] = $tmp[ 'domain' ];
						}
						foreach ( $domains as $domain ) {
							echo '<option value="' . htmlspecialchars( $domain ) . '"' . ( in_array( $domain, $managed_domains, true ) ? ' selected' : '' ) . '>' . htmlspecialchars( $domain ) . '</option>';
						}
						?></select></div>
            </div>
            <div class="row">
                <div class="col">
                    <button name="action" value="save_edit_admin" type="submit"><?php echo htmlspecialchars(_('Save changes')); ?></button>
                </div>
            </div>
			<?php if ( $admin[ 'username' ] !== $_SESSION[ 'email_admin_user' ] ) { ?>
                <div class="row">
                    <div class="col">
                        <button type="submit" name="action" value="delete_admin"><?php echo htmlspecialchars(_('Delete admin')); ?></button>
                    </div>
                </div>
			<?php } ?>
        </form>
		<?php if ( $admin[ 'username' ] === $_SESSION[ 'email_admin_user' ] ) { ?>
            <h2><?php echo htmlspecialchars(_('Authenticator app (TOTP) two-factor authentication')); ?></h2>
			<?php if ( ! empty( $admin[ 'totp_secret' ] ) ) { ?>
                <p class="green"><?php echo htmlspecialchars(_('TOTP two-factor authentication is enabled.')); ?></p>
                <form class="form_limit" action="admin.php" method="post">
                    <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
                    <input type="hidden" name="action" value="disable_admin_totp">
                    <div class="row">
                        <div class="col"><label for="disable_admin_totp_code"><?php echo htmlspecialchars(_('Current authentication code')); ?></label></div>
                        <div class="col"><input type="text" name="totp_code" id="disable_admin_totp_code" inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code" required></div>
                    </div>
                    <button type="submit"><?php echo htmlspecialchars(_('Disable TOTP')); ?></button>
                </form>
			<?php } elseif ( ! empty( $_SESSION[ 'admin_totp_setup' ] ) ) {
				$totp_uri = get_totp_provisioning_uri( $admin[ 'username' ], $_SESSION[ 'admin_totp_setup' ] );
				$totp_qr = get_totp_qr_data_uri( $totp_uri );
				?>
                <p><?php echo htmlspecialchars(_('Add this secret to your authenticator app, then enter the generated code to enable TOTP.')); ?></p>
                <p><img src="<?php echo htmlspecialchars( $totp_qr ); ?>" alt="<?php echo htmlspecialchars(_('TOTP setup QR code')); ?>" width="220" height="220"></p>
                <p><strong><?php echo htmlspecialchars($_SESSION[ 'admin_totp_setup' ]); ?></strong></p>
                <form class="form_limit" action="admin.php" method="post">
                    <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
                    <input type="hidden" name="action" value="enable_admin_totp">
                    <div class="row">
                        <div class="col"><label for="enable_admin_totp_code"><?php echo htmlspecialchars(_('Authentication code')); ?></label></div>
                        <div class="col"><input type="text" name="totp_code" id="enable_admin_totp_code" inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code" required></div>
                    </div>
                    <button type="submit"><?php echo htmlspecialchars(_('Enable TOTP')); ?></button>
                </form>
			<?php } else { ?>
                <form class="form_limit" action="admin.php" method="post">
                    <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
                    <input type="hidden" name="action" value="start_admin_totp_setup">
                    <button type="submit"><?php echo htmlspecialchars(_('Set up TOTP')); ?></button>
                </form>
			<?php } ?>
		<?php } ?>
		<?php if ( $admin[ 'username' ] === $_SESSION[ 'email_admin_user' ] ) { ?>
            <h2><?php echo htmlspecialchars(_('Passkeys')); ?></h2>
            <p><?php echo htmlspecialchars(_('Passkeys allow you to sign in using your device\'s biometric authentication or PIN instead of a password.')); ?></p>
			<?php
			$passkeys = passkeys_get_all( $db, 'admin', $admin[ 'username' ] );
			foreach ( $passkeys as $passkey ) {
				?>
            <form class="form_limit" action="admin.php" method="post">
                <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
                <input type="hidden" name="passkey_id" value="<?php echo (int) $passkey[ 'id' ]; ?>">
                <span><?php echo htmlspecialchars( $passkey[ 'name' ] !== '' ? $passkey[ 'name' ] : $passkey[ 'credential_id' ] ); ?></span>
                <span><?php echo htmlspecialchars(_('Added')); ?>: <?php echo htmlspecialchars( $passkey[ 'created_at' ] ); ?></span>
                <button type="submit" name="action" value="passkey_delete"><?php echo htmlspecialchars(_('Delete')); ?></button>
            </form>
				<?php
			}
			?>
            <form class="form_limit" id="passkey-register-form" data-passkey-url="admin.php">
                <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
                <div class="row">
                    <div class="col"><label for="passkey_name"><?php echo htmlspecialchars(_('Passkey name (optional)')); ?></label></div>
                    <div class="col"><input type="text" name="passkey_name" id="passkey_name"></div>
                </div>
                <div class="row">
                    <div class="col">
                        <button type="button" id="passkey-register-btn"><?php echo htmlspecialchars(_('Add passkey')); ?></button>
                    </div>
                </div>
            </form>
            <script src="passkeys.js"></script>
		<?php } ?>
		<?php
	} else {
		echo '<p>'.htmlspecialchars(_('Oops, this admin doesn\'t seem to exist.')) . '</p>';
	}
}

function send_new_admin(): void
{
	?>
    <h2><?php echo htmlspecialchars(_('Create new admin account')); ?></h2>
    <form class="form_limit" action="admin.php" method="post">
        <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
        <div class="row">
            <div class="col"><label for="admin"><?php echo htmlspecialchars(_('Username')); ?></label></div>
            <div class="col"><input type="text" name="admin" id="admin" autocomplete="username"></div>
        </div>
        <div class="row">
            <div class="col"><label for="pass_update"><?php echo htmlspecialchars(_('Password')); ?></label></div>
            <div class="col"><input type="password" name="pass_update" id="pass_update" autocomplete="new-password">
            </div>
        </div>
        <div class="row">
            <div class="col"><label for="pass_update2"><?php echo htmlspecialchars(_('Password again')); ?></label></div>
            <div class="col"><input type="password" name="pass_update2" id="pass_update2" autocomplete="new-password">
            </div>
        </div>
        <div class="row">
            <div class="col"><label><input type="checkbox" name="superadmin" value="1"><?php echo htmlspecialchars(_('Superadmin')); ?></label></div>
            <div class="col"><?php echo htmlspecialchars(_('Superadmins can manage other admins')); ?></div>
        </div>
        <div class="row">
            <div class="col"><label><input type="checkbox" name="active" value="1"><?php echo htmlspecialchars(_('Active')); ?></label></div>
        </div>
        <div class="row">
            <div class="col">
                <button name="action" value="save_new_admin" type="submit"><?php echo htmlspecialchars(_('Add admin')); ?></button>
            </div>
        </div>
    </form>
	<?php
}

function send_manage_domains(): void
{
	$db = get_db_instance();
	$page = get_admin_list_page();
	$search = get_admin_list_search();
	$offset = ( $page - 1 ) * ADMIN_LIST_PAGE_SIZE;
	$search_pattern = $search !== '' ? '%' . $search . '%' : null;
	$search_clause = $search !== '' ? ' WHERE domain LIKE :search' : '';
	$countStmt = $db->prepare( 'SELECT COUNT(*) FROM domain' . $search_clause . ';' );
	if ( $search_pattern !== null ) {
		$countStmt->execute( [ 'search' => $search_pattern ] );
	} else {
		$countStmt->execute();
	}
	$total = (int) $countStmt->fetchColumn();
	$totalPages = max( 1, (int) ceil( $total / ADMIN_LIST_PAGE_SIZE ) );
	$stmt = $db->prepare( 'SELECT domain, modified, active, send_only, public_registration FROM domain' . $search_clause . ' ORDER BY domain LIMIT :limit OFFSET :offset;' );
	if ( $search_pattern !== null ) {
		$stmt->bindValue( ':search', $search_pattern, PDO::PARAM_STR );
	}
	$stmt->bindValue( ':limit', ADMIN_LIST_PAGE_SIZE, PDO::PARAM_INT );
	$stmt->bindValue( ':offset', $offset, PDO::PARAM_INT );
	$stmt->execute();
	if ( $_SESSION[ 'email_admin_superadmin' ] ) {
		?>
        <p><a href="?action=new_domain"><?php echo htmlspecialchars(_('Create new domain')); ?></a></p>
	<?php } ?>
	<?php render_admin_search( 'domains', $search ); ?>
    <form class="form_limit" action="admin.php" method="post">
        <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
        <input type="hidden" name="action" value="edit_domain">
        <div class="row">
            <div class="col"><?php echo htmlspecialchars(_('Domain')); ?></div>
            <div class="col"><?php echo htmlspecialchars(_('Active')); ?></div>
            <div class="col"><?php echo htmlspecialchars(_('Public registration')); ?></div>
            <div class="col"><?php echo htmlspecialchars(_('Last modified')); ?></div>
            <div class="col"><?php echo htmlspecialchars(_('Edit domain')); ?></div>
        </div>
		<?php
		while ( $tmp = $stmt->fetch( PDO::FETCH_ASSOC ) ) {
			$active = _('Disabled');
			if ( $tmp[ 'active' ] === 1 ) {
				$active = ( (int) $tmp[ 'send_only' ] === 1 ) ? _('Active (send-only)') : _('Active');
			} elseif ( $tmp[ 'active' ] === -1 ) {
				$active = _('Deleting');
			}
			$public_registration = (int) $tmp[ 'public_registration' ] === 1 ? _('Enabled') : _('Disabled');
			echo '<div class="row"><div class="col">' . htmlspecialchars( $tmp[ 'domain' ] ) . '</div><div class="col">' . htmlspecialchars($active) . '</div><div class="col">' . htmlspecialchars( $public_registration ) . '</div><div class="col">' . $tmp[ 'modified' ] . '</div><div class="col"><button type="submit" name="domain" value="' . htmlspecialchars( $tmp[ 'domain' ] ) . '">'.htmlspecialchars(_('Edit')).'</button></div></div>';
		}
		?></form>
	<?php if ( $_SESSION[ 'email_admin_superadmin' ] ) { ?>
    <p><a href="?action=new_domain"><?php echo htmlspecialchars(_('Create new domain')); ?></a></p>
	<?php
}
	render_admin_pagination( 'domains', $page, $totalPages, $search );
}

function send_new_domain(): void
{
	?>
    <h2><?php echo htmlspecialchars(_('Create new domain')); ?></h2>
    <form class="form_limit" action="admin.php" method="post">
        <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
        <div class="row">
            <div class="col"><label for="domain"><?php echo htmlspecialchars(_('Domain')); ?></label></div>
            <div class="col"><input type="text" name="domain" id="domain"></div>
        </div>
        <div class="row">
            <div class="col"><label><input type="checkbox" name="active" value="1"><?php echo htmlspecialchars(_('Active')); ?></label></div>
        </div>
        <div class="row">
            <div class="col"><label><input type="checkbox" name="send_only" value="1"><?php echo htmlspecialchars(_('Send-only domain (deliver mail via MX records instead of local mailboxes)')); ?></label></div>
        </div>
        <div class="row">
            <div class="col"><label><input type="checkbox" name="public_registration" value="1" checked><?php echo htmlspecialchars(_('Allow public registration on this domain')); ?></label></div>
        </div>
        <div class="row">
            <div class="col">
                <button name="action" value="save_new_domain" type="submit"><?php echo htmlspecialchars(_('Add domain')); ?></button>
            </div>
        </div>
    </form>
	<?php
}

function validate_spf_record( string $record ): array
{
	$errors = [];
	$record = trim( $record );
	
	if ( stripos( $record, 'v=spf1' ) !== 0 ) {
		$errors[] = _('Record must start with "v=spf1"');
		return $errors;
	}
	
	// Remove version and split by spaces
	$parts = preg_split( '/\s+/', trim( substr( $record, 6 ) ) );
	$mechanisms = [];
	$modifiers = [];
	$has_all = false;
	$has_redirect = false;
	
	foreach ( $parts as $part ) {
		if ( $part === '' ) continue;
		
		// Check for modifiers (name=value)
		if ( strpos( $part, '=' ) !== false ) {
			list( $name, $value ) = explode( '=', $part, 2 );
			$name = strtolower( $name );
			if ( ! in_array( $name, [ 'redirect', 'exp' ], true ) ) {
				$errors[] = sprintf( _('Unknown modifier "%s"'), $name );
			}
			if ( $name === 'redirect' ) {
				$has_redirect = true;
			}
			$modifiers[] = $part;
			continue;
		}
		
		// Check for qualifier
		$qualifier = '+';
		if ( in_array( $part[0], [ '+', '-', '~', '?' ], true ) ) {
			$qualifier = $part[0];
			$part = substr( $part, 1 );
		}
		
		// Check mechanism
		$mechanism = $part;
		$mechanism_name = strtolower( preg_replace( '/:.*$/', '', $part ) );
		
		if ( ! in_array( $mechanism_name, [ 'ip4', 'ip6', 'a', 'mx', 'ptr', 'include', 'exists', 'all' ], true ) ) {
			$errors[] = sprintf( _('Unknown mechanism "%s"'), $mechanism_name );
		}
		
		if ( $mechanism_name === 'all' ) {
			$has_all = true;
			$mechanisms[] = $part;
		} else {
			$mechanisms[] = $qualifier . $part;
		}
	}
	
	if ( empty( $mechanisms ) && empty( $modifiers ) ) {
		$errors[] = _('No mechanisms or modifiers defined');
	}
	
	if ( $has_all && $has_redirect ) {
		$errors[] = _('Cannot have both "all" mechanism and "redirect" modifier');
	}
	
	if ( ! $has_all && ! $has_redirect ) {
		$errors[] = _('Must have either "all" mechanism or "redirect" modifier');
	}
	
	// Validate ip4 and ip6 mechanisms
	foreach ( $mechanisms as $mechanism ) {
		if ( preg_match( '/^[-+~?]?ip4:(.+)$/', $mechanism, $m ) ) {
			if ( ! filter_var( $m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) && strpos( $m[1], '/' ) === false ) {
				$errors[] = sprintf( _('Invalid IPv4 address or CIDR in "%s"'), $mechanism );
			}
		}
		if ( preg_match( '/^[-+~?]?ip6:(.+)$/', $mechanism, $m ) ) {
			if ( ! filter_var( $m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) && strpos( $m[1], '/' ) === false ) {
				$errors[] = sprintf( _('Invalid IPv6 address or CIDR in "%s"'), $mechanism );
			}
		}
	}
	
	return $errors;
}

function validate_dmarc_record( string $record ): array
{
	$errors = [];
	$record = trim( $record );
	
	if ( stripos( $record, 'v=DMARC1' ) !== 0 ) {
		$errors[] = _('Record must start with "v=DMARC1"');
		return $errors;
	}
	
	// Remove version and split by semicolons
	$parts = array_map( 'trim', explode( ';', substr( $record, 8 ) ) );
	$tags = [];
	
	foreach ( $parts as $part ) {
		if ( $part === '' ) continue;
		if ( strpos( $part, '=' ) === false ) {
			$errors[] = sprintf( _('Invalid tag format "%s" (expected name=value)'), $part );
			continue;
		}
		list( $name, $value ) = explode( '=', $part, 2 );
		$name = strtolower( trim( $name ) );
		$value = trim( $value );
		
		if ( isset( $tags[ $name ] ) ) {
			$errors[] = sprintf( _('Duplicate tag "%s"'), $name );
		}
		$tags[ $name ] = $value;
	}
	
	// Required tag: p
	if ( ! isset( $tags['p'] ) ) {
		$errors[] = _('Missing required tag "p" (policy)');
	} elseif ( ! in_array( $tags['p'], [ 'none', 'quarantine', 'reject' ], true ) ) {
		$errors[] = sprintf( _('Invalid value for "p": "%s" (must be none, quarantine, or reject)'), $tags['p'] );
	}
	
	// Optional tag validations
	if ( isset( $tags['sp'] ) && ! in_array( $tags['sp'], [ 'none', 'quarantine', 'reject' ], true ) ) {
		$errors[] = sprintf( _('Invalid value for "sp": "%s"'), $tags['sp'] );
	}
	if ( isset( $tags['adkim'] ) && ! in_array( $tags['adkim'], [ 'r', 's' ], true ) ) {
		$errors[] = sprintf( _('Invalid value for "adkim": "%s" (must be r or s)'), $tags['adkim'] );
	}
	if ( isset( $tags['aspf'] ) && ! in_array( $tags['aspf'], [ 'r', 's' ], true ) ) {
		$errors[] = sprintf( _('Invalid value for "aspf": "%s" (must be r or s)'), $tags['aspf'] );
	}
	if ( isset( $tags['pct'] ) ) {
		if ( ! is_numeric( $tags['pct'] ) || (int) $tags['pct'] < 0 || (int) $tags['pct'] > 100 ) {
			$errors[] = sprintf( _('Invalid value for "pct": "%s" (must be 0-100)'), $tags['pct'] );
		}
	}
	if ( isset( $tags['fo'] ) ) {
		$fo_values = str_split( $tags['fo'] );
		foreach ( $fo_values as $fo ) {
			if ( ! in_array( $fo, [ '0', '1', 'd', 's' ], true ) ) {
				$errors[] = sprintf( _('Invalid value for "fo": "%s" (must be 0, 1, d, or s)'), $fo );
			}
		}
	}
	if ( isset( $tags['ri'] ) && ( ! is_numeric( $tags['ri'] ) || (int) $tags['ri'] <= 0 ) ) {
		$errors[] = sprintf( _('Invalid value for "ri": "%s" (must be positive integer)'), $tags['ri'] );
	}
	if ( isset( $tags['rua'] ) ) {
		$uris = explode( ',', $tags['rua'] );
		foreach ( $uris as $uri ) {
			$uri = trim( $uri );
			if ( stripos( $uri, 'mailto:' ) !== 0 ) {
				$errors[] = sprintf( _('Invalid URI in "rua": "%s" (must start with mailto:)'), $uri );
			}
		}
	}
	if ( isset( $tags['ruf'] ) ) {
		$uris = explode( ',', $tags['ruf'] );
		foreach ( $uris as $uri ) {
			$uri = trim( $uri );
			if ( stripos( $uri, 'mailto:' ) !== 0 ) {
				$errors[] = sprintf( _('Invalid URI in "ruf": "%s" (must start with mailto:)'), $uri );
			}
		}
	}
	
	// Check for unknown tags
	$known_tags = [ 'p', 't', 'psd', 'sp', 'np', 'adkim', 'aspf', 'pct', 'rua', 'ruf', 'fo', 'ri', 'rf', 'v' ];
	foreach ( $tags as $name => $value ) {
		if ( ! in_array( $name, $known_tags, true ) ) {
			$errors[] = sprintf( _('Unknown tag "%s"'), $name );
		}
	}
	
	return $errors;
}

function validate_dkim_record( string $record ): array
{
	$errors = [];
	$record = trim( $record );
	
	if ( stripos( $record, 'v=DKIM1' ) !== 0 && stripos( $record, 'v=DKIM2' ) !== 0 ) {
		$errors[] = _('Record must start with "v=DKIM1"');
		return $errors;
	}
	
	// Remove version and split by semicolons
	$parts = array_map( 'trim', explode( ';', preg_replace( '/^v=DKIM[12]\s*;?\s*/i', '', $record ) ) );
	$tags = [];
	
	foreach ( $parts as $part ) {
		if ( $part === '' ) continue;
		if ( strpos( $part, '=' ) === false ) {
			$errors[] = sprintf( _('Invalid tag format "%s" (expected name=value)'), $part );
			continue;
		}
		list( $name, $value ) = explode( '=', $part, 2 );
		$name = strtolower( trim( $name ) );
		$value = trim( $value );
		
		if ( isset( $tags[ $name ] ) ) {
			$errors[] = sprintf( _('Duplicate tag "%s"'), $name );
		}
		$tags[ $name ] = $value;
	}
	
	// Required tag: p (can be empty for revocation)
	if ( ! isset( $tags['p'] ) ) {
		$errors[] = _('Missing required tag "p" (public key)');
	} elseif ( $tags['p'] !== '' && base64_decode( $tags['p'], true ) === false ) {
		$errors[] = _('Tag "p" must be valid base64');
	}
	
	// Optional tag validations
	if ( isset( $tags['h'] ) ) {
		$hashes = explode( ':', $tags['h'] );
		foreach ( $hashes as $hash ) {
			if ( ! in_array( strtolower( $hash ), [ 'sha256', 'sha1' ], true ) ) {
				$errors[] = sprintf( _('Invalid hash algorithm in "h": "%s"'), $hash );
			}
		}
	}
	if ( isset( $tags['k'] ) && ! in_array( strtolower( $tags['k'] ), [ 'rsa', 'ed25519' ], true ) ) {
		$errors[] = sprintf( _('Invalid key type in "k": "%s"'), $tags['k'] );
	}
	if ( isset( $tags['s'] ) && ! in_array( $tags['s'], [ 'email', '*' ], true ) ) {
		$errors[] = sprintf( _('Invalid service type in "s": "%s"'), $tags['s'] );
	}
	if ( isset( $tags['t'] ) ) {
		$flags = str_split( $tags['t'] );
		foreach ( $flags as $flag ) {
			if ( ! in_array( $flag, [ 'y', 's' ], true ) ) {
				$errors[] = sprintf( _('Invalid flag in "t": "%s"'), $flag );
			}
		}
	}
	if ( isset( $tags['x'] ) && ( ! is_numeric( $tags['x'] ) || (int) $tags['x'] <= 0 ) ) {
		$errors[] = sprintf( _('Invalid value for "x": "%s" (must be positive integer timestamp)'), $tags['x'] );
	}
	if ( isset( $tags['g'] ) && $tags['g'] !== '*' ) {
		// g tag should be dot-separated list of domain parts
		if ( preg_match( '/[^a-zA-Z0-9.*]/', $tags['g'] ) ) {
			$errors[] = sprintf( _('Invalid value for "g": "%s"'), $tags['g'] );
		}
	}
	
	// Check for unknown tags
	$known_tags = [ 'p', 'h', 'k', 's', 't', 'x', 'g', 'note' ];
	foreach ( $tags as $name => $value ) {
		if ( ! in_array( $name, $known_tags, true ) ) {
			$errors[] = sprintf( _('Unknown tag "%s"'), $name );
		}
	}
	
	return $errors;
}

function validate_aprf_record( string $record ): array
{
	$errors = [];
	$record = trim( $record );
	
	if ( stripos( $record, 'v=APRFv1' ) !== 0 ) {
		$errors[] = _('Record must start with "v=APRFv1"');
		return $errors;
	}
	
	// Remove version and split by semicolons
	$parts = array_map( 'trim', explode( ';', substr( $record, 8 ) ) );
	$tags = [];
	
	foreach ( $parts as $part ) {
		if ( $part === '' ) continue;
		if ( strpos( $part, '=' ) === false ) {
			$errors[] = sprintf( _('Invalid tag format "%s" (expected name=value)'), $part );
			continue;
		}
		list( $name, $value ) = explode( '=', $part, 2 );
		$name = strtolower( trim( $name ) );
		$value = trim( $value );
		
		if ( isset( $tags[ $name ] ) ) {
			$errors[] = sprintf( _('Duplicate tag "%s"'), $name );
		}
		$tags[ $name ] = $value;
	}
	
	// Optional tag: rua (report destination)
	if ( isset( $tags['rua'] ) ) {
		$uris = explode( ',', $tags['rua'] );
		foreach ( $uris as $uri ) {
			$uri = trim( $uri );
			if ( stripos( $uri, 'mailto:' ) !== 0 ) {
				$errors[] = sprintf( _('Invalid URI in "rua": "%s" (must start with mailto:)'), $uri );
			}
		}
	}
	
	// Optional tag: sdi (signer-defined identifier)
	if ( isset( $tags['sdi'] ) ) {
		$sdi_parts = explode( ',', $tags['sdi'] );
		if ( count( $sdi_parts ) !== 2 ) {
			$errors[] = _('Invalid "sdi" tag (expected "HeaderName,separator")');
		} else {
			$header_name = trim( $sdi_parts[0] );
			$separator = trim( $sdi_parts[1] );
			if ( $header_name === '' ) {
				$errors[] = _('Invalid "sdi" tag: header name cannot be empty');
			}
			if ( strlen( $separator ) !== 1 ) {
				$errors[] = _('Invalid "sdi" tag: separator must be a single character');
			} elseif ( in_array( $separator, [ ';', '=', ',' ], true ) ) {
				$errors[] = _('Invalid "sdi" tag: separator must not be ";", "=", or ","');
			} elseif ( ! preg_match( '/^[\x20-\x7E]$/', $separator ) ) {
				$errors[] = _('Invalid "sdi" tag: separator must be a printable ASCII character');
			}
		}
	}
	
	// Check for unknown tags
	$known_tags = [ 'v', 'rua', 'sdi' ];
	foreach ( $tags as $name => $value ) {
		if ( ! in_array( $name, $known_tags, true ) ) {
			$errors[] = sprintf( _('Unknown tag "%s"'), $name );
		}
	}
	
	return $errors;
}

/**
 * Check whether the critical DNS records (SPF, DMARC, DKIM) are correctly configured for a domain.
 * Returns true only if all three are found and valid.
 */
function check_critical_dns_records( string $domain, string $dkim_selector, string $dkim_public_key ): bool
{
	if ( $dkim_selector === '' || $dkim_public_key === '' ) {
		return false;
	}

	$postmaster_email = 'postmaster@' . $domain;

	// SPF record
	$spf_records = @dns_get_record( $domain, DNS_TXT );
	$spf_ok = false;
	if ( is_array( $spf_records ) ) {
		foreach ( $spf_records as $record ) {
			if ( isset( $record[ 'txt' ] ) && stripos( $record[ 'txt' ], 'v=spf1' ) === 0 ) {
				$errors = validate_spf_record( $record[ 'txt' ] );
				$has_ipv4 = stripos( $record[ 'txt' ], 'ip4:' . SERVER_IPV4 ) !== false;
				$has_ipv6 = stripos( $record[ 'txt' ], 'ip6:' . SERVER_IPV6 ) !== false;
				if ( empty( $errors ) && $has_ipv4 && $has_ipv6 ) {
					$spf_ok = true;
					break;
				}
			}
		}
	}
	if ( ! $spf_ok ) {
		return false;
	}

	// DMARC record
	$dmarc_records = @dns_get_record( '_dmarc.' . $domain, DNS_TXT );
	$dmarc_ok = false;
	if ( is_array( $dmarc_records ) ) {
		foreach ( $dmarc_records as $record ) {
			if ( isset( $record[ 'txt' ] ) && stripos( $record[ 'txt' ], 'v=DMARC1' ) === 0 ) {
				$errors = validate_dmarc_record( $record[ 'txt' ] );
				if ( empty( $errors ) ) {
					$dmarc_ok = true;
					break;
				}
			}
		}
	}
	if ( ! $dmarc_ok ) {
		return false;
	}

	// DKIM record
	$dkim_records = @dns_get_record( $dkim_selector . '._domainkey.' . $domain, DNS_TXT );
	$dkim_ok = false;
	if ( is_array( $dkim_records ) ) {
		foreach ( $dkim_records as $record ) {
			if ( isset( $record[ 'txt' ] ) && stripos( $record[ 'txt' ], 'v=DKIM1' ) === 0 ) {
				if ( stripos( $record[ 'txt' ], 'p=' . $dkim_public_key ) !== false ) {
					$errors = validate_dkim_record( $record[ 'txt' ] );
					if ( empty( $errors ) ) {
						$dkim_ok = true;
						break;
					}
				}
			}
		}
	}

	return $dkim_ok;
}

function render_dns_checks( string $domain, string $dkim_selector = '', string $dkim_public_key = '' ): void
{
	$checks = [];
	
	// Helper to query DNS and compare
	$check_dns = function( string $name, int $type, array $expected, string $label, ?callable $validator = null, ?string $record_identifier = null, ?string $expected_display = null, bool $require_all = false ) use ( &$checks ): void {
		$type_names = [
			DNS_A => 'A',
			DNS_AAAA => 'AAAA',
			DNS_MX => 'MX',
			DNS_TXT => 'TXT',
			DNS_SRV => 'SRV',
			DNS_CNAME => 'CNAME',
			DNS_NS => 'NS',
			DNS_PTR => 'PTR',
		];
		$type_name = $type_names[ $type ] ?? 'UNKNOWN';
		$records = @dns_get_record( $name, $type );
		$found = false;
		$actual_values = [];
		$validation_errors = [];
		if ( is_array( $records ) ) {
			foreach ( $records as $record ) {
				if ( $type === DNS_TXT && isset( $record[ 'txt' ] ) ) {
					// Only process records matching the expected identifier
					if ( $record_identifier !== null && stripos( $record[ 'txt' ], $record_identifier ) === false ) {
						continue;
					}
					$actual_values[] = $record[ 'txt' ];
					if ( $require_all ) {
						// Require ALL expected values to be present
						$all_found = true;
						foreach ( $expected as $exp ) {
							if ( stripos( $record[ 'txt' ], $exp ) === false ) {
								$all_found = false;
								break;
							}
						}
						if ( $all_found ) {
							$found = true;
						}
					} else {
						foreach ( $expected as $exp ) {
							if ( stripos( $record[ 'txt' ], $exp ) !== false ) {
								$found = true;
							}
						}
					}
					// Run validator if provided
					if ( $validator !== null ) {
						$errors = $validator( $record[ 'txt' ] );
						if ( ! empty( $errors ) ) {
							$validation_errors = array_merge( $validation_errors, $errors );
						}
					}
				} elseif ( $type === DNS_MX && isset( $record[ 'target' ] ) ) {
					$actual_values[] = $record[ 'target' ] . ' (priority: ' . $record[ 'pri' ] . ')';
					foreach ( $expected as $exp ) {
						$exp_normalized = rtrim( $exp, '.' );
						$target_normalized = rtrim( $record[ 'target' ], '.' );
						if ( strcasecmp( $target_normalized, $exp_normalized ) === 0 ) {
							$found = true;
						}
					}
				} elseif ( $type === DNS_SRV && isset( $record[ 'target' ] ) ) {
					$actual_values[] = $record[ 'target' ] . ':' . $record[ 'port' ];
					foreach ( $expected as $exp ) {
						if ( is_array( $exp ) ) {
							$exp_target = rtrim( $exp[ 'target' ], '.' );
							$record_target = rtrim( $record[ 'target' ], '.' );
							if ( strcasecmp( $record_target, $exp_target ) === 0 && (int) $record[ 'port' ] === (int) $exp[ 'port' ] ) {
								$found = true;
							}
						}
					}
				} elseif ( $type === DNS_A && isset( $record[ 'ip' ] ) ) {
					$actual_values[] = $record[ 'ip' ];
					if ( in_array( $record[ 'ip' ], $expected, true ) ) {
						$found = true;
					}
				} elseif ( $type === DNS_AAAA && isset( $record[ 'ipv6' ] ) ) {
					$actual_values[] = $record[ 'ipv6' ];
					if ( in_array( $record[ 'ipv6' ], $expected, true ) ) {
						$found = true;
					}
				}
			}
		}
		$checks[] = [
			'label' => $label,
			'name' => $name,
			'type_name' => $type_name,
			'expected' => $expected,
			'expected_display' => $expected_display,
			'actual' => $actual_values,
			'found' => $found,
			'validation_errors' => $validation_errors,
		];
	};
	
	$postmaster_email = 'postmaster@' . $domain;
	
	// TXT records
	$check_dns( $domain, DNS_TXT, [ 'v=spf1', 'ip4:' . SERVER_IPV4, 'ip6:' . SERVER_IPV6, '-all' ], 'SPF record', 'validate_spf_record', 'v=spf1', 'v=spf1 ip4:' . SERVER_IPV4 . ' ip6:' . SERVER_IPV6 . ' -all', true );
	$check_dns( '_dmarc.' . $domain, DNS_TXT, [ 'v=DMARC1', 'rua=mailto:' . $postmaster_email ], 'DMARC record', 'validate_dmarc_record', 'v=DMARC1', 'v=DMARC1; p=quarantine; adkim=r; aspf=r; fo=1; rua=mailto:' . $postmaster_email . '; ruf=mailto:' . $postmaster_email );
	$check_dns( '_adsp._domainkey.' . $domain, DNS_TXT, [ 'dkim=all' ], 'ADSP record', null, 'dkim=', 'dkim=all;' );
	$check_dns( '_domainkey.' . $domain, DNS_TXT, [ 'o=-', 'r=' . $postmaster_email ], 'DKIM policy record', null, 'o=', 'o=-; r=' . $postmaster_email );
	$check_dns( '_mta-sts.' . $domain, DNS_TXT, [ 'v=STSv1' ], 'MTA-STS record', null, 'v=STSv1', 'v=STSv1; id='.date('Ymdh') );
	$check_dns( '_smtp._tls.' . $domain, DNS_TXT, [ 'v=TLSRPTv1', 'rua=mailto:' . $postmaster_email ], 'TLSRPT record', null, 'v=TLSRPTv1', 'v=TLSRPTv1; rua=mailto:' . $postmaster_email );
	
	// APRF record: valid if either the wildcard or the selector-specific record is set
	$aprf_names = [ '_aprf._domainkey.' . $domain ];
	$aprf_expected_displays = [ '_aprf._domainkey.' . $domain . ': v=APRFv1; rua=mailto:' . $postmaster_email . '; sdi=Feedback-ID,^' ];
	if ( $dkim_selector !== '' ) {
		$aprf_names[] = $dkim_selector . '._aprf._domainkey.' . $domain;
		$aprf_expected_displays[] = $dkim_selector . '._aprf._domainkey.' . $domain . ': v=APRFv1; rua=mailto:' . $postmaster_email . '; sdi=Feedback-ID,^';
	}
	$aprf_found = false;
	$aprf_actual = [];
	$aprf_validation_errors = [];
	foreach ( $aprf_names as $aprf_name ) {
		$aprf_records = @dns_get_record( $aprf_name, DNS_TXT );
		if ( is_array( $aprf_records ) ) {
			foreach ( $aprf_records as $aprf_record ) {
				if ( isset( $aprf_record[ 'txt' ] ) && stripos( $aprf_record[ 'txt' ], 'v=APRFv1' ) === 0 ) {
					$aprf_actual[] = $aprf_name . ': ' . $aprf_record[ 'txt' ];
					$errors = validate_aprf_record( $aprf_record[ 'txt' ] );
					if ( empty( $errors ) ) {
						$aprf_found = true;
					} else {
						$aprf_validation_errors = array_merge( $aprf_validation_errors, $errors );
					}
				}
			}
		}
	}
	$checks[] = [
		'label' => 'APRF record',
		'name' => implode( '<br> OR <br>', array_map( 'htmlspecialchars', $aprf_names ) ),
		'type_name' => 'TXT',
		'expected' => [ 'v=APRFv1', 'rua=mailto:' . $postmaster_email ],
		'expected_display' => implode( '<br> OR <br>', array_map( 'htmlspecialchars', $aprf_expected_displays ) ),
		'actual' => $aprf_actual,
		'found' => $aprf_found,
		'validation_errors' => $aprf_validation_errors,
		'name_is_html' => true,
		'expected_display_is_html' => true,
	];
	
	// SRV records
	$check_dns( '_imap._tcp.' . $domain, DNS_SRV, [ [ 'target' => SERVER_MX, 'port' => 143 ] ], 'IMAP SRV record', null, null, '0 0 143 ' . SERVER_MX . '.' );
	$check_dns( '_imaps._tcp.' . $domain, DNS_SRV, [ [ 'target' => SERVER_MX, 'port' => 993 ] ], 'IMAPS SRV record', null, null, '0 0 993 ' . SERVER_MX . '.' );#
	$check_dns( '_pop3._tcp.' . $domain, DNS_SRV, [ [ 'target' => SERVER_MX, 'port' => 110 ] ], 'POP3 SRV record', null, null, '0 0 110 ' . SERVER_MX . '.' );
	$check_dns( '_pop3s._tcp.' . $domain, DNS_SRV, [ [ 'target' => SERVER_MX, 'port' => 995 ] ], 'POP3S SRV record', null, null, '0 0 995 ' . SERVER_MX . '.' );
	$check_dns( '_submission._tcp.' . $domain, DNS_SRV, [ [ 'target' => SERVER_MX, 'port' => 587 ] ], 'Submission SRV record', null, null, '0 0 587 ' . SERVER_MX . '.' );
	$check_dns( '_submissions._tcp.' . $domain, DNS_SRV, [ [ 'target' => SERVER_MX, 'port' => 465 ] ], 'Submission SRV record', null, null, '0 0 465 ' . SERVER_MX . '.' );
	$check_dns( '_autodiscover._tcp.' . $domain, DNS_SRV, [ [ 'target' => 'autodiscover.' . $domain, 'port' => 443 ] ], 'Autodiscover SRV record', null, null, '0 0 443 ' . 'autodiscover.' . $domain . '.' );
	
	// MX record
	$check_dns( $domain, DNS_MX, [ SERVER_MX ], 'MX record', null, null, '0 ' . SERVER_MX . '.' );
	
	// MTA-STS records
	$check_dns( 'mta-sts.' . $domain, DNS_A, [ SERVER_IPV4 ], 'A record (mta-sts)', null, null, SERVER_IPV4 );
	$check_dns( 'mta-sts.' . $domain, DNS_AAAA, [ SERVER_IPV6 ], 'AAAA record (mta-sts)', null, null, SERVER_IPV6 );
	
	// DKIM record
	if ( $dkim_selector !== '' && $dkim_public_key !== '' ) {
		$check_dns( $dkim_selector . '._domainkey.' . $domain, DNS_TXT, [ 'v=DKIM1', 'p=' . $dkim_public_key ], 'DKIM public key', 'validate_dkim_record', 'v=DKIM1', 'v=DKIM1; k=rsa; p=' . $dkim_public_key );
	}

	// Autoconfiguration records
	$check_dns( 'autoconfig.' . $domain, DNS_A, [ SERVER_IPV4 ], 'Autoconfig A record', null, null, SERVER_IPV4 );
	$check_dns( 'autoconfig.' . $domain, DNS_AAAA, [ SERVER_IPV6 ], 'Autoconfig AAAA record', null, null, SERVER_IPV6 );
	$check_dns( 'autodiscover.' . $domain, DNS_A, [ SERVER_IPV4 ], 'Autodiscover A record', null, null, SERVER_IPV4 );
	$check_dns( 'autodiscover.' . $domain, DNS_AAAA, [ SERVER_IPV6 ], 'Autodiscover AAAA record', null, null, SERVER_IPV6 );
	
	// HTTP fetch checks: if the A/AAAA records for mta-sts, autodiscover, or autoconfig
	// resolve to our server, verify the webserver actually serves the expected content.
	$http_targets = [
		'mta-sts' => [
			'host' => 'mta-sts.' . $domain,
			'url' => 'https://mta-sts.' . $domain . '/.well-known/mta-sts.txt',
			'label' => 'MTA-STS HTTPS fetch',
			'expect' => 'version: STSv1',
		],
		'autodiscover' => [
			'host' => 'autodiscover.' . $domain,
			'url' => 'https://autodiscover.' . $domain . '/autodiscover/autodiscover.xml',
			'label' => 'Autodiscover HTTPS fetch',
			'expect' => '<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006">',
		],
		'autoconfig' => [
			'host' => 'autoconfig.' . $domain,
			'url' => 'https://autoconfig.' . $domain . '/mail/config-v1.1.xml',
			'label' => 'Autoconfig HTTPS fetch',
			'expect' => '<clientConfig version="1.1">',
		],
	];
	foreach ( $http_targets as $target ) {
		$dns_found = false;
		foreach ( $checks as $check ) {
			if ( $check[ 'name' ] === $target[ 'host' ]
				&& in_array( $check[ 'type_name' ], [ 'A', 'AAAA' ], true )
				&& $check[ 'found' ] ) {
				$dns_found = true;
				break;
			}
		}
		if ( ! $dns_found ) {
			continue;
		}
		$context = stream_context_create( [
			'http' => [
				'timeout' => 10,
				'follow_location' => 1,
				'max_redirects' => 3,
				'ignore_errors' => true,
			],
			'ssl' => [
				'verify_peer' => true,
				'verify_peer_name' => true,
			],
		] );
		$body = @file_get_contents( $target[ 'url' ], false, $context );
		$http_status = 0;
		$http_error = '';
		$response_headers = http_get_last_response_headers();
		if ( is_array( $response_headers ) ) {
			foreach ( $response_headers as $header ) {
				if ( preg_match( '#^HTTP/\S+\s+(\d+)#', $header, $m ) ) {
					$http_status = (int) $m[ 1 ];
				}
			}
		}
		$found = false;
		$actual = [];
		$validation_errors = [];
		if ( $body === false ) {
			$error = error_get_last();
			$http_error = $error[ 'message' ] ?? _('Failed to fetch URL');
			$validation_errors[] = $http_error;
		} else {
			$actual[] = 'HTTP ' . $http_status;
			if ( $http_status >= 200 && $http_status < 300 ) {
				if ( stripos( $body, $target[ 'expect' ] ) !== false ) {
					$found = true;
				} else {
					$validation_errors[] = sprintf( _('Response does not contain expected content "%s"'), $target[ 'expect' ] );
				}
			} else {
				$validation_errors[] = sprintf( _('Unexpected HTTP status: %d'), $http_status );
			}
		}
		$checks[] = [
			'label' => $target[ 'label' ],
			'name' => $target[ 'url' ],
			'type_name' => 'HTTPS',
			'expected' => [],
			'expected_display' => $target[ 'url' ],
			'actual' => $actual,
			'found' => $found,
			'validation_errors' => $validation_errors,
		];
	}
	
	?>
    <h3><?php echo htmlspecialchars(_('DNS Record Checks')); ?></h3>
    <p><?php echo htmlspecialchars(_('The following DNS records should be configured for this domain:')); ?></p>
    <style>
		.dns-check-table { border-collapse:collapse; width:100%; table-layout:fixed; }
		.dns-check-table th, .dns-check-table td { padding:8px; border:1px solid #ddd; vertical-align:top; overflow-wrap:break-word; word-wrap:break-word; }
		.dns-check-table th:nth-child(1), .dns-check-table td:nth-child(1) { width:20%; }
		.dns-check-table th:nth-child(2), .dns-check-table td:nth-child(2) { width:25%; }
		.dns-check-table th:nth-child(3), .dns-check-table td:nth-child(3) { width:15%; }
		.dns-check-table th:nth-child(4), .dns-check-table td:nth-child(4) { width:40%; }
		.dns-check-table code { display:block; white-space:normal; word-break:break-all; }
		.dns-status-ok { color:#4CAF50; font-weight:bold; }
		.dns-status-missing { color:#f44336; font-weight:bold; }
		.dns-status-invalid { color:#f44336; font-weight:bold; }
		.dns-expected { color:#2196F3; }
		.dns-muted { color:#999; }
		.dns-validation-error { color:#f44336; margin-top:5px; }
    </style>
    <table class="dns-check-table">
        <thead>
            <tr>
                <th><?php echo htmlspecialchars(_('Record')); ?></th>
                <th><?php echo htmlspecialchars(_('Name')); ?></th>
                <th><?php echo htmlspecialchars(_('Status')); ?></th>
                <th><?php echo htmlspecialchars(_('Details')); ?></th>
            </tr>
        </thead>
        <tbody>
			<?php foreach ( $checks as $check ) { ?>
            <tr>
                <td><?php echo htmlspecialchars( $check[ 'label' ] ); ?></td>
                <td><code><?php echo ! empty( $check[ 'name_is_html' ] ) ? $check[ 'name' ] : htmlspecialchars( $check[ 'name' ] ); ?></code></td>
                <td>
					<?php if ( ! empty( $check[ 'validation_errors' ] ) ) { ?>
                        <span class="dns-status-invalid">✗ <?php echo htmlspecialchars(_('Invalid')); ?></span>
					<?php } elseif ( $check[ 'found' ] ) { ?>
                        <span class="dns-status-ok">✓ <?php echo htmlspecialchars(_('OK')); ?></span>
					<?php } else { ?>
                        <span class="dns-status-missing">✗ <?php echo htmlspecialchars(_('Missing')); ?></span>
					<?php } ?>
                </td>
                <td>
					<?php if ( ! empty( $check[ 'actual' ] ) ) { ?>
                        <small>Actual: <?php echo htmlspecialchars( implode( '; ', $check[ 'actual' ] ) ); ?></small>
						<?php if ( ! $check[ 'found' ] && ! empty( $check[ 'expected_display' ] ) ) { ?>
                        <br><small class="dns-expected"><?php echo htmlspecialchars(_('Expected')); ?>: <code><?php echo ! empty( $check[ 'expected_display_is_html' ] ) ? $check[ 'expected_display' ] : htmlspecialchars( $check[ 'expected_display' ] ); ?></code></small>
						<?php } ?>
					<?php } elseif ( ! empty( $check[ 'expected_display' ] ) ) { ?>
                        <small class="dns-expected">
							<?php echo htmlspecialchars(_('Expected')); ?> (<?php echo htmlspecialchars( $check[ 'type_name' ] ); ?>):
							<code><?php echo ! empty( $check[ 'expected_display_is_html' ] ) ? $check[ 'expected_display' ] : htmlspecialchars( $check[ 'expected_display' ] ); ?></code>
						</small>
					<?php } else { ?>
                        <small class="dns-muted"><?php echo htmlspecialchars(_('No records found')); ?></small>
					<?php } ?>
					<?php if ( ! empty( $check[ 'validation_errors' ] ) ) { ?>
                        <div class="dns-validation-error">
							<?php foreach ( $check[ 'validation_errors' ] as $error ) { ?>
                                <div>• <?php echo htmlspecialchars( $error ); ?></div>
							<?php } ?>
                        </div>
					<?php } ?>
                </td>
            </tr>
			<?php } ?>
        </tbody>
    </table>
	<?php
}

function send_edit_domain(): void
{
	$db = get_db_instance();
	$stmt = $db->prepare( 'SELECT domain, active, send_only, public_registration, dkim_key, dkim_selector FROM domain WHERE domain = ?;' );
	$stmt->execute( [ $_POST[ 'domain' ] ] );
	if ( $admin = $stmt->fetch( PDO::FETCH_ASSOC ) ) {
		?>
        <h2><?php printf(htmlspecialchars(_('Edit domain %s')), htmlspecialchars( $_POST[ 'domain' ] ) ); ?></h2>
        <form class="form_limit" action="admin.php" method="post">
            <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
            <input type="hidden" name="domain" value="<?php echo htmlspecialchars( $_POST[ 'domain' ] ); ?>">
            <div class="row">
                <div class="col"><label><input type="checkbox" name="active"
                                               value="1"<?php echo $admin[ 'active' ] ? ' checked' : ''; ?>><?php echo htmlspecialchars(_('Active')); ?></label>
                </div>
            </div>
            <div class="row">
                <div class="col"><label><input type="checkbox" name="send_only"
                                               value="1"<?php echo $admin[ 'send_only' ] ? ' checked' : ''; ?>><?php echo htmlspecialchars(_('Send-only domain (deliver mail via MX records instead of local mailboxes)')); ?></label>
                </div>
            </div>
            <div class="row">
                <div class="col"><label><input type="checkbox" name="public_registration"
                                               value="1"<?php echo $admin[ 'public_registration' ] ? ' checked' : ''; ?>><?php echo htmlspecialchars(_('Allow public registration on this domain')); ?></label>
                </div>
            </div>
			<?php if(!str_ends_with( $admin[ 'domain' ], '.onion' )) { ?>
				<?php if ( $_SESSION[ 'email_admin_superadmin' ] ) { ?>
				<div class="row">
					<div class="col"><?php echo htmlspecialchars(_('DKIM selector')); ?></div>
					<div class="col"><?php echo htmlspecialchars( $admin[ 'dkim_selector' ] ); ?></div>
				</div>
				<?php
				$public_key = get_rsa_dkim_public_key_base64( $admin[ 'dkim_key' ] );
				if ( $public_key === null ) {
					error_log( 'Invalid RSA DKIM key configured for ' . $admin[ 'domain' ] );
				}
				?>
				<div class="row">
					<div class="col"><?php echo htmlspecialchars(_('DKIM DNS TXT record')); ?></div>
					<div class="col">
						<?php echo htmlspecialchars( $admin[ 'dkim_selector' ] . '._domainkey.' . $admin[ 'domain' ] ); ?>
						<textarea rows="4" readonly><?php echo htmlspecialchars( $public_key === null ? '' : 'v=DKIM1; k=rsa; p=' . $public_key ); ?></textarea>
					</div>
				</div>
				<?php }
				?>
				<?php render_dns_checks( $admin[ 'domain' ], $admin[ 'dkim_selector' ], $public_key ?? '' ); ?>
				<?php if ( $_SESSION[ 'email_admin_superadmin' ] ) { ?>
				<div class="row">
					<div class="col">
						<button type="submit" name="action" value="confirm_regenerate_dkim_key"><?php echo htmlspecialchars(_('Regenerate DKIM key')); ?></button>
					</div>
				</div>
				<?php }
			} ?>
            <div class="row">
                <div class="col">
                    <button name="action" value="save_edit_domain" type="submit"><?php echo htmlspecialchars(_('Save changes')); ?></button>
                </div>
            </div>
			<div class="row">
                <div class="col">
                    <button type="submit" name="action" value="delete_domain"><?php echo htmlspecialchars(_('Delete domain')); ?></button>
                </div>
            </div>
        </form>
		<?php
	} else {
		echo '<p>'.htmlspecialchars(_('Oops, this admin doesn\'t seem to exist.')).'</p>';
	}
}

function send_manage_alias_domains(): void
{
	$db = get_db_instance();
	$page = get_admin_list_page();
	$search = get_admin_list_search();
	$offset = ( $page - 1 ) * ADMIN_LIST_PAGE_SIZE;
	$search_pattern = $search !== '' ? '%' . $search . '%' : null;
	$search_clause = $search !== '' ? ' WHERE alias_domain LIKE :alias_search OR target_domain LIKE :target_search' : '';
	$countStmt = $db->prepare( 'SELECT COUNT(*) FROM alias_domain' . $search_clause . ';' );
	if ( $search_pattern !== null ) {
		$countStmt->execute( [ 'alias_search' => $search_pattern, 'target_search' => $search_pattern ] );
	} else {
		$countStmt->execute();
	}
	$total = (int) $countStmt->fetchColumn();
	$totalPages = max( 1, (int) ceil( $total / ADMIN_LIST_PAGE_SIZE ) );
	$stmt = $db->prepare( 'SELECT alias_domain, target_domain, modified, active FROM alias_domain' . $search_clause . ' ORDER BY alias_domain LIMIT :limit OFFSET :offset;' );
	if ( $search_pattern !== null ) {
		$stmt->bindValue( ':alias_search', $search_pattern, PDO::PARAM_STR );
		$stmt->bindValue( ':target_search', $search_pattern, PDO::PARAM_STR );
	}
	$stmt->bindValue( ':limit', ADMIN_LIST_PAGE_SIZE, PDO::PARAM_INT );
	$stmt->bindValue( ':offset', $offset, PDO::PARAM_INT );
	$stmt->execute();
	if ( $_SESSION[ 'email_admin_superadmin' ] ) {
		?>
        <p><a href="?action=new_alias_domain"><?php echo htmlspecialchars(_('Create new alias domain')); ?></a></p>
	<?php } ?>
	<?php render_admin_search( 'alias_domains', $search ); ?>
    <form class="form_limit" action="admin.php" method="post">
        <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
        <input type="hidden" name="action" value="edit_alias_domain">
        <div class="row">
            <div class="col"><?php echo htmlspecialchars(_('Alias Domain')); ?></div>
            <div class="col"><?php echo htmlspecialchars(_('Target Domain')); ?></div>
            <div class="col"><?php echo htmlspecialchars(_('Active')); ?></div>
            <div class="col"><?php echo htmlspecialchars(_('Last modified')); ?></div>
            <div class="col"><?php echo htmlspecialchars(_('Edit alias domain')); ?></div>
        </div>
		<?php
		while ( $tmp = $stmt->fetch( PDO::FETCH_ASSOC ) ) {
			$active = $tmp[ 'active' ] === 1 ? _('Active') : _('Disabled');
			echo '<div class="row"><div class="col">' . htmlspecialchars( $tmp[ 'alias_domain' ] ) . '</div><div class="col">' . htmlspecialchars( $tmp[ 'target_domain' ] ) . '</div><div class="col">' . htmlspecialchars($active) . '</div><div class="col">' . $tmp[ 'modified' ] . '</div><div class="col"><button type="submit" name="alias_domain" value="' . htmlspecialchars( $tmp[ 'alias_domain' ] ) . '">'.htmlspecialchars(_('Edit')).'</button></div></div>';
		}
		?></form>
	<?php if ( $_SESSION[ 'email_admin_superadmin' ] ) { ?>
    <p><a href="?action=new_alias_domain"><?php echo htmlspecialchars(_('Create new alias domain')); ?></a></p>
	<?php
}
	render_admin_pagination( 'alias_domains', $page, $totalPages, $search );
}

function send_new_alias_domain(): void
{
	?>
    <h2><?php echo htmlspecialchars(_('Create new alias domain')); ?></h2>
    <form class="form_limit" action="admin.php" method="post">
        <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
        <div class="row">
            <div class="col"><label for="alias_domain"><?php echo htmlspecialchars(_('Alias Domain')); ?></label></div>
            <div class="col"><input type="text" name="alias_domain" id="alias_domain"></div>
        </div>
        <div class="row">
            <div class="col"><label for="target_domain"><?php echo htmlspecialchars(_('Target Domain')); ?></label></div>
            <div class="col"><input type="text" name="target_domain" id="target_domain"></div>
        </div>
        <div class="row">
            <div class="col"><label><input type="checkbox" name="active" value="1"><?php echo htmlspecialchars(_('Active')); ?></label></div>
        </div>
        <div class="row">
            <div class="col">
                <button name="action" value="save_new_alias_domain" type="submit"><?php echo htmlspecialchars(_('Add alias domain')); ?></button>
            </div>
        </div>
    </form>
	<?php
}

function send_edit_alias_domain(): void
{
	$db = get_db_instance();
	$stmt = $db->prepare( 'SELECT alias_domain, target_domain, active FROM alias_domain WHERE alias_domain = :alias_domain;' );
	$stmt->bindValue( ':alias_domain', $_POST[ 'alias_domain' ], PDO::PARAM_STR );
	$stmt->execute();
	if ( $alias = $stmt->fetch( PDO::FETCH_ASSOC ) ) {
		?>
        <h2><?php printf(htmlspecialchars(_('Edit alias domain %s')), htmlspecialchars( $_POST[ 'alias_domain' ] ) ); ?></h2>
        <form class="form_limit" action="admin.php" method="post">
            <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
            <input type="hidden" name="alias_domain"
                   value="<?php echo htmlspecialchars( $_POST[ 'alias_domain' ] ); ?>">
            <div class="row">
                <div class="col"><label for="target_domain"><?php echo htmlspecialchars(_('Target Domain')); ?></label></div>
                <div class="col"><input type="text" name="target_domain" id="target_domain"
                                        value="<?php echo htmlspecialchars( $alias[ 'target_domain' ] ); ?>"></div>
            </div>
            <div class="row">
                <div class="col"><label><input type="checkbox" name="active"
                                               value="1"<?php echo $alias[ 'active' ] ? ' checked' : ''; ?>><?php echo htmlspecialchars(_('Active')); ?></label>
                </div>
            </div>
            <div class="row">
                <div class="col">
                    <button name="action" value="save_edit_alias_domain" type="submit"><?php echo htmlspecialchars(_('Save changes')); ?></button>
                </div>
            </div>
            <div class="row">
                <div class="col">
                    <button type="submit" name="action" value="delete_alias_domain"><?php echo htmlspecialchars(_('Delete alias domain')); ?></button>
                </div>
            </div>
        </form>
		<?php
	} else {
		echo '<p>'.htmlspecialchars(_('Oops, this alias domain doesn\'t seem to exist.')).'</p>';
	}
}

function send_manage_aliases(): void
{
	$db = get_db_instance();
	$page = get_admin_list_page();
	$search = get_admin_list_search();
	$offset = ( $page - 1 ) * ADMIN_LIST_PAGE_SIZE;
	$search_pattern = $search !== '' ? '%' . $search . '%' : null;
	$search_clause = $search !== '' ? ' AND (a.address LIKE :address_search OR a.goto LIKE :goto_search)' : '';
	$countStmt = $db->prepare( 'SELECT COUNT(*) FROM alias AS a LEFT JOIN mailbox AS m ON (m.username=a.address AND m.active=1) WHERE a.domain IN (SELECT domain FROM domain_admins WHERE username = :username) AND isnull(m.username) AND a.identity IS NULL' . $search_clause . ';' );
	$countStmt->bindValue( ':username', $_SESSION[ 'email_admin_user' ], PDO::PARAM_STR );
	if ( $search_pattern !== null ) {
		$countStmt->bindValue( ':address_search', $search_pattern, PDO::PARAM_STR );
		$countStmt->bindValue( ':goto_search', $search_pattern, PDO::PARAM_STR );
	}
	$countStmt->execute();
	$total = (int) $countStmt->fetchColumn();
	$totalPages = max( 1, (int) ceil( $total / ADMIN_LIST_PAGE_SIZE ) );
	$stmt = $db->prepare( 'SELECT a.address, a.goto, a.modified, a.active FROM alias AS a LEFT JOIN mailbox AS m ON (m.username=a.address AND m.active=1) WHERE a.domain IN (SELECT domain FROM domain_admins WHERE username = :username) AND isnull(m.username) AND a.identity IS NULL' . $search_clause . ' ORDER BY a.address LIMIT :limit OFFSET :offset;' );
	$stmt->bindValue( ':username', $_SESSION[ 'email_admin_user' ], PDO::PARAM_STR );
	if ( $search_pattern !== null ) {
		$stmt->bindValue( ':address_search', $search_pattern, PDO::PARAM_STR );
		$stmt->bindValue( ':goto_search', $search_pattern, PDO::PARAM_STR );
	}
	$stmt->bindValue( ':limit', ADMIN_LIST_PAGE_SIZE, PDO::PARAM_INT );
	$stmt->bindValue( ':offset', $offset, PDO::PARAM_INT );
	$stmt->execute();
	?>
    <p><a href="?action=new_alias"><?php echo htmlspecialchars(_('Create new alias')); ?></a></p>
	<?php render_admin_search( 'alias', $search ); ?>
    <form class="form_limit" action="admin.php" method="post">
        <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
        <input type="hidden" name="action" value="edit_alias">
        <div class="row">
            <div class="col"><?php echo htmlspecialchars(_('Alias')); ?></div>
            <div class="col"><?php echo htmlspecialchars(_('Target')); ?></div>
            <div class="col"><?php echo htmlspecialchars(_('Active')); ?></div>
            <div class="col"><?php echo htmlspecialchars(_('Last modified')); ?></div>
            <div class="col"><?php echo htmlspecialchars(_('Edit alias')); ?></div>
        </div>
		<?php
		while ( $tmp = $stmt->fetch( PDO::FETCH_ASSOC ) ) {
			$active = _('Disabled');
			if ( $tmp[ 'active' ] === 1 ) {
				$active = _('Active');
			}
			$is_postmaster = stripos( $tmp[ 'address' ], 'postmaster@' ) === 0;
			$can_edit = $_SESSION[ 'email_admin_superadmin' ] || ! $is_postmaster;
			echo '<div class="row"><div class="col">' . htmlspecialchars( $tmp[ 'address' ] ) . '</div><div class="col">' . htmlspecialchars( $tmp[ 'goto' ] ) . '</div><div class="col">' . htmlspecialchars($active) . '</div><div class="col">' . $tmp[ 'modified' ] . '</div><div class="col">';
			if ( $can_edit ) {
				echo '<button type="submit" name="alias" value="' . htmlspecialchars( $tmp[ 'address' ] ) . '">'.htmlspecialchars(_('Edit')).'</button>';
			}
			echo '</div></div>';
		}
		?></form>
    <p><a href="?action=new_alias"><?php echo htmlspecialchars(_('Create new alias')); ?></a></p>
	<?php
	render_admin_pagination( 'alias', $page, $totalPages, $search );
}

function send_new_alias(): void
{
	?>
    <h2><?php echo htmlspecialchars(_('Create new alias')); ?></h2>
    <form class="form_limit" action="admin.php" method="post">
        <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
        <div class="row">
            <div class="col"><label for="alias"><?php echo htmlspecialchars(_('Alias')); ?></label></div>
            <div class="col"><input type="text" name="alias" id="alias"></div>
        </div>
        <div class="row">
            <div class="col"><label for="target"><?php echo htmlspecialchars(_('Target')); ?></label></div>
            <div class="col"><input type="text" name="target" id="target"></div>
        </div>
        <div class="row">
            <div class="col"><label><input type="checkbox" name="active" value="1"><?php echo htmlspecialchars(_('Active')); ?></label></div>
        </div>
        <div class="row">
            <div class="col"><label><input type="checkbox" name="enforce_tls_in" value="1"><?php echo htmlspecialchars(_('Enforce encryption')); ?></label>
            </div>
        </div>
        <div class="row">
            <div class="col">
                <button name="action" value="save_new_alias" type="submit"><?php echo htmlspecialchars(_('Add alias')); ?></button>
            </div>
        </div>
    </form>
	<?php
}

function send_edit_alias(): void
{
	$db = get_db_instance();
	$stmt = $db->prepare( 'SELECT a.address, a.goto, a.active, a.enforce_tls_in FROM alias AS a LEFT JOIN mailbox AS m ON (m.username=a.address AND m.active=1) WHERE a.address = :alias AND isnull(m.username) AND a.identity IS NULL;' );
	$stmt->bindValue( ':alias', $_POST[ 'alias' ], PDO::PARAM_STR );
	$stmt->execute();
	if ( $alias = $stmt->fetch( PDO::FETCH_ASSOC ) ) {
		$is_postmaster = stripos( $alias[ 'address' ], 'postmaster@' ) === 0;
		$is_readonly = $is_postmaster && ! $_SESSION[ 'email_admin_superadmin' ];
		?>
        <h2><?php printf(htmlspecialchars(_('Edit alias %s')), htmlspecialchars( $_POST[ 'alias' ] ) ); ?></h2>
		<?php if ( $is_readonly ) { ?>
        <p class="red"><?php echo htmlspecialchars(_('This is the postmaster alias for your domain. It cannot be modified or deleted by domain admins.')); ?></p>
		<?php } ?>
        <form class="form_limit" action="admin.php" method="post">
            <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
            <input type="hidden" name="alias" value="<?php echo htmlspecialchars( $_POST[ 'alias' ] ); ?>">
            <div class="row">
                <div class="col"><label for="target"><?php echo htmlspecialchars(_('Target')); ?></label></div>
                <div class="col"><textarea name="target"
                                           id="target"<?php echo $is_readonly ? ' readonly' : ''; ?>><?php echo str_replace( ',', "\n", htmlspecialchars( $alias[ 'goto' ] ) ); ?></textarea>
                </div>
            </div>
            <div class="row">
                <div class="col"><label><input type="checkbox" name="active"
                                               value="1"<?php echo $alias[ 'active' ] ? ' checked' : ''; ?><?php echo $is_readonly ? ' disabled' : ''; ?>><?php echo htmlspecialchars(_('Active')); ?></label>
                </div>
            </div>
            <div class="row">
                <div class="col"><label><input type="checkbox" name="enforce_tls_in"
                                               value="1"<?php echo $alias[ 'enforce_tls_in' ] ? ' checked' : ''; ?><?php echo $is_readonly ? ' disabled' : ''; ?>><?php echo htmlspecialchars(_('Enforce encryption')); ?></label></div>
            </div>
			<?php if ( ! $is_readonly ) { ?>
            <div class="row">
                <div class="col">
                    <button name="action" value="save_edit_alias" type="submit"><?php echo htmlspecialchars(_('Save changes')); ?></button>
                </div>
            </div>
			<?php } ?>
			<?php if ( ! $is_readonly ) { ?>
            <div class="row">
                <div class="col">
                    <button type="submit" name="action" value="delete_alias"><?php echo htmlspecialchars(_('Delete alias')); ?></button>
                </div>
            </div>
			<?php } ?>
        </form>
		<?php
	} else {
		echo '<p>'.htmlspecialchars(_('Oops, this alias doesn\'t seem to exist.')).'</p>';
	}
}

function send_manage_mailboxes(): void
{
	$db = get_db_instance();
	$page = get_admin_list_page();
	$search = get_admin_list_search();
	$offset = ( $page - 1 ) * ADMIN_LIST_PAGE_SIZE;
	$search_pattern = $search !== '' ? '%' . $search . '%' : null;
	$search_clause = $search !== '' ? ' AND username LIKE :search' : '';
	$countStmt = $db->prepare( 'SELECT COUNT(*) FROM mailbox WHERE domain IN (SELECT domain FROM domain_admins WHERE username = :username)' . $search_clause . ';' );
	$countStmt->bindValue( ':username', $_SESSION[ 'email_admin_user' ], PDO::PARAM_STR );
	if ( $search_pattern !== null ) {
		$countStmt->bindValue( ':search', $search_pattern, PDO::PARAM_STR );
	}
	$countStmt->execute();
	$total = (int) $countStmt->fetchColumn();
	$totalPages = max( 1, (int) ceil( $total / ADMIN_LIST_PAGE_SIZE ) );
	$stmt = $db->prepare( 'SELECT username, modified, active FROM mailbox WHERE domain IN (SELECT domain FROM domain_admins WHERE username = :username)' . $search_clause . ' ORDER BY username LIMIT :limit OFFSET :offset;' );
	$stmt->bindValue( ':limit', ADMIN_LIST_PAGE_SIZE, PDO::PARAM_INT );
	$stmt->bindValue( ':offset', $offset, PDO::PARAM_INT );
	$stmt->bindValue( ':username', $_SESSION[ 'email_admin_user' ], PDO::PARAM_STR );
	if ( $search_pattern !== null ) {
		$stmt->bindValue( ':search', $search_pattern, PDO::PARAM_STR );
	}
	$stmt->execute();
	?>
    <p><a href="?action=new_mailbox"><?php echo htmlspecialchars(_('Create new mailbox')); ?></a></p>
	<?php render_admin_search( 'mailbox', $search ); ?>
    <form class="form_limit" action="admin.php" method="post">
        <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
        <input type="hidden" name="action" value="edit_mailbox">
        <div class="row">
            <div class="col"><?php echo htmlspecialchars(_('Username')); ?></div>
            <div class="col"><?php echo htmlspecialchars(_('Active')); ?></div>
            <div class="col"><?php echo htmlspecialchars(_('Last modified')); ?></div>
            <div class="col"><?php echo htmlspecialchars(_('Edit mailbox')); ?></div>
        </div>
		<?php
		while ( $tmp = $stmt->fetch( PDO::FETCH_ASSOC ) ) {
			$active = 'Disabled';
			if ( $tmp[ 'active' ] === 1 ) {
				$active = _('Active');
			} elseif ( $tmp[ 'active' ] === -1 ) {
				$active = _('Disabling');
			} elseif ( $tmp[ 'active' ] === -2 ) {
				$active = _('Deleting');
			}
			echo '<div class="row"><div class="col">' . htmlspecialchars( $tmp[ 'username' ] ) . '</div><div class="col">' . htmlspecialchars($active) . '</div><div class="col">' . $tmp[ 'modified' ] . '</div><div class="col"><button type="submit" name="user" value="' . htmlspecialchars( $tmp[ 'username' ] ) . '">'.htmlspecialchars(_('Edit')).'</button></div></div>';
		}
		?></form>
    <p><a href="?action=new_mailbox"><?php echo htmlspecialchars(_('Create new mailbox')); ?></a></p>
	<?php
	render_admin_pagination( 'mailbox', $page, $totalPages, $search );
}

function send_new_mailbox(): void
{
	?>
    <h2><?php echo htmlspecialchars(_('Create new mailbox')); ?></h2>
    <form class="form_limit" action="admin.php" method="post">
        <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
        <div class="row">
            <div class="col"><label for="user"><?php echo htmlspecialchars(_('Username')); ?></label></div>
            <div class="col"><input type="text" name="user" id="user"></div>
        </div>
        <div class="row">
            <div class="col"><label for="pwd"><?php echo htmlspecialchars(_('Password')); ?></label></div>
            <div class="col"><input type="password" name="pwd" id="pwd" autocomplete="new-password" required></div>
        </div>
        <div class="row">
            <div class="col"><label for="pwd2"><?php echo htmlspecialchars(_('Password again')); ?></label></div>
            <div class="col"><input type="password" name="pwd2" id="pwd2" autocomplete="new-password" required></div>
        </div>
        <div class="row">
            <div class="col"><label for="alias_to"><?php echo htmlspecialchars(_('Forward to')); ?></label></div>
            <div class="col"><textarea name="alias_to" id="alias_to"></textarea></div>
        </div>
        <div class="row">
            <div class="col"><label for="alias_keep_copy"><?php echo htmlspecialchars(_('Keep a local copy')); ?></label></div>
            <div class="col"><input type="checkbox" name="alias_keep_copy" id="alias_keep_copy" checked></div>
        </div>
        <div class="row">
            <div class="col"><label><input type="checkbox" name="active" value="1" checked><?php echo htmlspecialchars(_('Active')); ?></label></div>
        </div>
        <div class="row">
            <div class="col"><label><input type="checkbox" name="enforce_tls_in" value="1" checked><?php echo htmlspecialchars(_('Enforce encryption for incoming mail')); ?></label>
            </div>
        </div>
        <div class="row">
            <div class="col"><label><input type="checkbox" name="enforce_tls_out" value="1" checked><?php echo htmlspecialchars(_('Enforce encryption for outgoing mail')); ?></label>
            </div>
        </div>
        <div class="row">
            <div class="col">
                <button name="action" value="save_new_mailbox" type="submit"><?php echo htmlspecialchars(_('Add mailbox')); ?></button>
            </div>
        </div>
    </form>
	<?php
}

function send_edit_mailbox(): void
{
	$db = get_db_instance();
	$stmt = $db->prepare( 'SELECT a.goto, m.active, m.trusted, m.enforce_tls_in, m.enforce_tls_out, m.inactivity_period, m.spam_reject_score, m.mail_delete_sent_days, m.mail_delete_inbox_days, m.mail_delete_trash_days, m.mail_delete_junk_days, m.blocked_senders, m.whitelisted_senders, m.vacation_enabled, m.vacation_subject, m.vacation_message, m.vacation_start, m.vacation_end, m.feedback_id FROM alias AS a INNER JOIN mailbox AS m ON (m.username=a.address) WHERE m.username = ?;' );
	$stmt->execute( [ $_REQUEST[ 'user' ] ] );
	if ( $email = $stmt->fetch( PDO::FETCH_ASSOC ) ) {
		$aliases = explode( ',', $email[ 'goto' ] );
		$aliases_to = implode( "\n", array_diff( $aliases, [ $_REQUEST[ 'user' ] ] ) );
		?>
        <h2><?php printf(htmlspecialchars(_('Edit mailbox %s')), htmlspecialchars( $_REQUEST[ 'user' ] ) ); ?></h2>
        <p><?php echo htmlspecialchars(_('Google Feedback Loop ID')); ?>: <code>:::<?php echo htmlspecialchars( $email[ 'feedback_id' ] ); ?></code></p>
        <form class="form_limit" action="admin.php" method="post">
            <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
            <input type="hidden" name="user" value="<?php echo htmlspecialchars( $_REQUEST[ 'user' ] ); ?>">
            <div class="row">
                <div class="col"><label for="alias_to"><?php echo htmlspecialchars(_('Forward to')); ?></label></div>
                <div class="col"><textarea name="alias_to"
                                           id="alias_to"><?php echo htmlspecialchars( $aliases_to ); ?></textarea></div>
            </div>
            <div class="row">
                <div class="col"><label for="alias_keep_copy"><?php echo htmlspecialchars(_('Keep a local copy')); ?></label></div>
                <div class="col"><input type="checkbox" name="alias_keep_copy"
                                        id="alias_keep_copy"<?php echo in_array( $_REQUEST[ 'user' ], $aliases, true ) ? ' checked' : ''; ?>>
                </div>
            </div>
            <div class="row">
                <div class="col"><label><input type="checkbox" name="active"
                                               value="1"<?php echo $email[ 'active' ] === 1 ? ' checked' : ''; ?>><?php echo htmlspecialchars(_('Active')); ?></label>
                </div>
            </div>
            <div class="row">
                <div class="col"><label><input type="checkbox" name="trusted"
                                               value="1"<?php echo (int) $email[ 'trusted' ] === 1 ? ' checked' : ''; ?>><?php echo htmlspecialchars(_('Trusted sender (higher sending limits)')); ?></label>
                </div>
            </div>
            <div class="row">
                <div class="col"><label><input type="checkbox" name="enforce_tls_in"
                                               value="1"<?php echo $email[ 'enforce_tls_in' ] === 1 ? ' checked' : ''; ?>><?php echo htmlspecialchars(_('Enforce encryption for incoming mail')); ?></label>
                </div>
            </div>
            <div class="row">
                <div class="col"><label><input type="checkbox" name="enforce_tls_out"
                                               value="1"<?php echo $email[ 'enforce_tls_out' ] === 1 ? ' checked' : ''; ?>><?php echo htmlspecialchars(_('Enforce encryption for outgoing mail')); ?></label>
                </div>
            </div>
            <div class="row">
                <div class="col"><label for="inactivity_period"><?php echo htmlspecialchars(_('Delete after inactivity')); ?></label></div>
                <div class="col">
                    <select name="inactivity_period" id="inactivity_period">
						<?php if ( ALLOW_ACCOUNT_NEVER_DELETE ) { ?>
                            <option value="0"<?php echo (int) $email[ 'inactivity_period' ] === 0 ? ' selected' : ''; ?>><?php echo htmlspecialchars(_('Never')); ?></option>
						<?php } ?>
						<?php foreach ( get_inactivity_period_options() as $months => $label ) { ?>
                            <option value="<?php echo $months; ?>"<?php echo (int) $email[ 'inactivity_period' ] === $months ? ' selected' : ''; ?>><?php echo htmlspecialchars($label); ?></option>
						<?php } ?>
                    </select>
                </div>
            </div>
            <div class="row">
                <div class="col"><label for="spam_reject_score"><?php echo htmlspecialchars(_('Spam reject score for incoming mail')); ?></label></div>
                <div class="col">
                    <select name="spam_reject_score" id="spam_reject_score">
						<?php foreach ( SPAM_REJECT_SCORE_OPTIONS as $score ) { ?>
                            <option value="<?php echo $score; ?>"<?php echo (int) $email[ 'spam_reject_score' ] === $score ? ' selected' : ''; ?>><?php echo $score === 0 ? htmlspecialchars(_('Disabled')) : sprintf(htmlspecialchars(_('%d points')), $score); ?></option>
						<?php } ?>
                    </select>
                </div>
            </div>
            <p><?php echo htmlspecialchars(_('Disabling spam filtering by setting the score to 0 bypasses all spam checks for incoming mail. The higher the score, the more spam you may receive.')); ?></p>
            <h3><?php echo htmlspecialchars(_('Automatic data deletion')); ?></h3>
            <p><?php echo htmlspecialchars(_('Optionally delete older messages automatically. Set to "Never" to disable automatic deletion.')); ?></p>
            <div class="row">
                <div class="col"><label for="mail_delete_sent_days"><?php echo htmlspecialchars(_('Mail: Delete Sent older than')); ?></label></div>
                <div class="col">
                    <select name="mail_delete_sent_days" id="mail_delete_sent_days">
						<?php foreach ( RETENTION_PERIOD_DAYS as $days ) { ?>
                            <option value="<?php echo $days; ?>"<?php echo (int) $email[ 'mail_delete_sent_days' ] === $days ? ' selected' : ''; ?>><?php echo $days === 0 ? htmlspecialchars(_('Never')) : htmlspecialchars( sprintf( _('%d days'), $days ) ); ?></option>
						<?php } ?>
                    </select>
                </div>
            </div>
            <div class="row">
                <div class="col"><label for="mail_delete_inbox_days"><?php echo htmlspecialchars(_('Mail: Delete Inbox older than')); ?></label></div>
                <div class="col">
                    <select name="mail_delete_inbox_days" id="mail_delete_inbox_days">
						<?php foreach ( RETENTION_PERIOD_DAYS as $days ) { ?>
                            <option value="<?php echo $days; ?>"<?php echo (int) $email[ 'mail_delete_inbox_days' ] === $days ? ' selected' : ''; ?>><?php echo $days === 0 ? htmlspecialchars(_('Never')) : htmlspecialchars( sprintf( _('%d days'), $days ) ); ?></option>
						<?php } ?>
                    </select>
                </div>
            </div>
            <div class="row">
                <div class="col"><label for="mail_delete_trash_days"><?php echo htmlspecialchars(_('Mail: Delete Trash older than')); ?></label></div>
                <div class="col">
                    <select name="mail_delete_trash_days" id="mail_delete_trash_days">
						<?php foreach ( RETENTION_PERIOD_DAYS as $days ) { ?>
                            <option value="<?php echo $days; ?>"<?php echo (int) $email[ 'mail_delete_trash_days' ] === $days ? ' selected' : ''; ?>><?php echo $days === 0 ? htmlspecialchars(_('Never')) : htmlspecialchars( sprintf( _('%d days'), $days ) ); ?></option>
						<?php } ?>
                    </select>
                </div>
            </div>
            <div class="row">
                <div class="col"><label for="mail_delete_junk_days"><?php echo htmlspecialchars(_('Mail: Delete Junk older than')); ?></label></div>
                <div class="col">
                    <select name="mail_delete_junk_days" id="mail_delete_junk_days">
						<?php foreach ( RETENTION_PERIOD_DAYS as $days ) { ?>
                            <option value="<?php echo $days; ?>"<?php echo (int) $email[ 'mail_delete_junk_days' ] === $days ? ' selected' : ''; ?>><?php echo $days === 0 ? htmlspecialchars(_('Never')) : htmlspecialchars( sprintf( _('%d days'), $days ) ); ?></option>
						<?php } ?>
                    </select>
                </div>
            </div>
            <h3><?php echo htmlspecialchars(_('Sender rules')); ?></h3>
            <p><?php echo htmlspecialchars(_('Enter one exact sender email address per line. Blocking a sender rejects matching incoming mail. Whitelisting a sender bypasses all spam checks, for matching mail.')); ?></p>
            <div class="row">
                <div class="col"><label for="blocked_senders"><?php echo htmlspecialchars(_('Blocked senders')); ?></label></div>
                <div class="col"><textarea name="blocked_senders" id="blocked_senders"><?php echo htmlspecialchars( $email[ 'blocked_senders' ] ?? '' ); ?></textarea></div>
            </div>
            <div class="row">
                <div class="col"><label for="whitelisted_senders"><?php echo htmlspecialchars(_('Whitelisted senders')); ?></label></div>
                <div class="col"><textarea name="whitelisted_senders" id="whitelisted_senders"><?php echo htmlspecialchars( $email[ 'whitelisted_senders' ] ?? '' ); ?></textarea></div>
            </div>
            <h3><?php echo htmlspecialchars(_('Vacation auto-responder')); ?></h3>
            <p><?php echo htmlspecialchars(_('Send an automatic reply to incoming emails while the mailbox owner is away. You can set a start and end date/time to automatically activate and deactivate the responder.')); ?></p>
            <div class="row">
                <div class="col"><label for="vacation_enabled"><?php echo htmlspecialchars(_('Enable vacation responder')); ?></label></div>
                <div class="col"><input type="checkbox" name="vacation_enabled"
                                        id="vacation_enabled"<?php echo ! empty( $email[ 'vacation_enabled' ] ) ? ' checked' : ''; ?>>
                </div>
            </div>
            <div class="row">
                <div class="col"><label for="vacation_subject"><?php echo htmlspecialchars(_('Subject')); ?></label></div>
                <div class="col"><input type="text" name="vacation_subject" id="vacation_subject"
                                        value="<?php echo htmlspecialchars( $email[ 'vacation_subject' ] ?? '' ); ?>"
                                        placeholder="<?php echo htmlspecialchars(_('Out of office')); ?>"></div>
            </div>
            <div class="row">
                <div class="col"><label for="vacation_message"><?php echo htmlspecialchars(_('Message')); ?></label></div>
                <div class="col"><textarea name="vacation_message" id="vacation_message"
                                           rows="5"><?php echo htmlspecialchars( $email[ 'vacation_message' ] ?? '' ); ?></textarea></div>
            </div>
            <div class="row">
                <div class="col"><label for="vacation_start"><?php echo htmlspecialchars(_('Start date/time (optional)')); ?></label></div>
                <div class="col"><input type="datetime-local" name="vacation_start" id="vacation_start"
                                        data-utc="<?php echo ! empty( $email[ 'vacation_start' ] ) ? htmlspecialchars( str_replace( ' ', 'T', $email[ 'vacation_start' ] ) . '+00:00' ) : ''; ?>"
                                        value="<?php echo ! empty( $email[ 'vacation_start' ] ) ? htmlspecialchars( date( 'Y-m-d\TH:i', strtotime( $email[ 'vacation_start' ] ) ) ) : ''; ?>"></div>
            </div>
            <div class="row">
                <div class="col"><label for="vacation_end"><?php echo htmlspecialchars(_('End date/time (optional)')); ?></label></div>
                <div class="col"><input type="datetime-local" name="vacation_end" id="vacation_end"
                                        data-utc="<?php echo ! empty( $email[ 'vacation_end' ] ) ? htmlspecialchars( str_replace( ' ', 'T', $email[ 'vacation_end' ] ) . '+00:00' ) : ''; ?>"
                                        value="<?php echo ! empty( $email[ 'vacation_end' ] ) ? htmlspecialchars( date( 'Y-m-d\TH:i', strtotime( $email[ 'vacation_end' ] ) ) ) : ''; ?>"></div>
            </div>
            <div class="row">
                <div class="col">
                    <button name="action" value="save_edit_mailbox" type="submit"><?php echo htmlspecialchars(_('Save mailbox')); ?></button>
                </div>
            </div>
        </form>
        <script src="vacation_datetime.js"></script>
        <h2><?php echo htmlspecialchars(_('Identity addresses')); ?></h2>
        <p><?php echo htmlspecialchars(_('Identity addresses receive mail in this mailbox and can be used as a sender by this mailbox owner.')); ?></p>
		<?php
		$identityStmt = $db->prepare( 'SELECT address FROM alias WHERE identity = ? ORDER BY address;' );
		$identityStmt->execute( [ $_REQUEST[ 'user' ] ] );
		while ( $identity = $identityStmt->fetch( PDO::FETCH_ASSOC ) ) {
			?>
            <form class="form_limit" action="admin.php" method="post">
                <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
                <input type="hidden" name="user" value="<?php echo htmlspecialchars( $_REQUEST[ 'user' ] ); ?>">
                <input type="hidden" name="identity_address" value="<?php echo htmlspecialchars( $identity[ 'address' ] ); ?>">
                <span><?php echo htmlspecialchars( $identity[ 'address' ] ); ?></span>
                <button name="action" value="delete_mailbox_identity" type="submit"><?php echo htmlspecialchars(_('Remove identity')); ?></button>
            </form>
			<?php
		}
		?>
        <form class="form_limit" action="admin.php" method="post">
            <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
            <input type="hidden" name="user" value="<?php echo htmlspecialchars( $_REQUEST[ 'user' ] ); ?>">
            <div class="row">
                <div class="col"><label for="identity_address"><?php echo htmlspecialchars(_('New identity address')); ?></label></div>
                <div class="col"><input type="email" name="identity_address" id="identity_address" required></div>
            </div>
            <button name="action" value="add_mailbox_identity" type="submit"><?php echo htmlspecialchars(_('Add identity')); ?></button>
        </form>
        <h2><?php echo htmlspecialchars(_('Change password')); ?></h2>
        <form class="form_limit" action="admin.php" method="post">
            <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
            <input type="hidden" name="user" value="<?php echo htmlspecialchars( $_POST[ 'user' ] ); ?>">
            <div class="row">
                <div class="col"><label for="pass_update"><?php echo htmlspecialchars(_('Password')); ?></label></div>
                <div class="col"><input type="password" name="pass_update" id="pass_update" autocomplete="new-password"
                                        required></div>
            </div>
            <div class="row">
                <div class="col"><label for="pass_update2"><?php echo htmlspecialchars(_('Password again')); ?></label></div>
                <div class="col"><input type="password" name="pass_update2" id="pass_update2"
                                        autocomplete="new-password" required></div>
            </div>
            <div class="row">
                <div class="col">
                    <button name="action" value="save_password_mailbox" type="submit"><?php echo htmlspecialchars(_('Change password')); ?></button>
                </div>
            </div>
        </form>
        <h2><?php echo htmlspecialchars(_('Delete mailbox / Disable two-factor authentication')); ?></h2>
        <form class="form_limit" action="admin.php" method="post">
            <input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ]; ?>">
            <input type="hidden" name="user" value="<?php echo htmlspecialchars( $_POST[ 'user' ] ); ?>">
            <div class="row">
                <div class="col">
                    <button type="submit" name="action" value="disable_tfa_mailbox"><?php echo htmlspecialchars(_('Disable two-factor authentication')); ?></button>
                </div>
            </div>
            <div class="row">
                <div class="col">
                    <button type="submit" name="action" value="delete_mailbox"><?php echo htmlspecialchars(_('Delete mailbox')); ?></button>
                </div>
            </div>
        </form>
		<?php
	} else {
		echo '<p>'.htmlspecialchars(_('Oops, this mailbox doesn\'t seem to exist.')).'</p>';
	}
}

function send_reports(): void
{
	$db = get_db_instance();
	$days = isset( $_GET[ 'days' ] ) ? (int) $_GET[ 'days' ] : 30;
	if ( ! in_array( $days, [ 7, 30, 90 ], true ) ) {
		$days = 30;
	}
	$date_from = date( 'Y-m-d H:i:s', strtotime( "-$days days" ) );
	// Get managed domains for current user
	$managed_domains_stmt = $db->prepare( "SELECT domain FROM domain_admins WHERE username = :username ORDER BY domain;" );
	$managed_domains_stmt->bindValue( ':username', $_SESSION[ 'email_admin_user' ], PDO::PARAM_STR );
	$managed_domains_stmt->execute();
	$managed_domains = [];
	while ( $row = $managed_domains_stmt->fetch( PDO::FETCH_ASSOC ) ) {
		$managed_domains[] = $row[ 'domain' ];
	}
	if ( empty( $managed_domains ) ) {
		echo '<p>' . htmlspecialchars(_('You are not managing any domains.')) . '</p>';
		return;
	}
	$selected_domain = $_GET[ 'domain' ] ?? $managed_domains[0];
	if ( ! in_array( $selected_domain, $managed_domains, true ) ) {
		$selected_domain = $managed_domains[0];
	}
	?>
    <h2><?php echo htmlspecialchars(_('DMARC, TLS & APRF Reports')); ?></h2>
    <form action="admin.php" method="get">
        <input type="hidden" name="action" value="reports">
        <div class="row">
            <div class="col"><label for="domain"><?php echo htmlspecialchars(_('Domain')); ?></label></div>
            <div class="col">
                <select name="domain" id="domain">
					<?php foreach ( $managed_domains as $domain ) { ?>
                    <option value="<?php echo htmlspecialchars( $domain ); ?>"<?php echo $selected_domain === $domain ? ' selected' : ''; ?>><?php echo htmlspecialchars( $domain ); ?></option>
					<?php } ?>
                </select>
            </div>
        </div>
        <div class="row">
            <div class="col"><label for="days"><?php echo htmlspecialchars(_('Timeframe')); ?></label></div>
            <div class="col">
                <select name="days" id="days">
					<?php foreach ( [ 7, 30, 90 ] as $d ) { ?>
                    <option value="<?php echo $d; ?>"<?php echo $days === $d ? ' selected' : ''; ?>><?php echo sprintf( htmlspecialchars(_('%d days')), $d ); ?></option>
					<?php } ?>
                </select>
            </div>
            <div class="col">
                <button type="submit"><?php echo htmlspecialchars(_('Update')); ?></button>
            </div>
        </div>
    </form>
	<?php
	// Fetch per-day DMARC statistics
	$stmt = $db->prepare( "SELECT 
		DATE(dr.begin) as day,
		SUM(CASE WHEN r.policy_evaluated_dkim = 'pass' THEN r.count ELSE 0 END) as dkim_pass,
		SUM(CASE WHEN r.policy_evaluated_spf = 'pass' THEN r.count ELSE 0 END) as spf_pass,
		SUM(CASE WHEN r.policy_evaluated_disposition = 'none' THEN r.count ELSE 0 END) as dmarc_pass,
		SUM(r.count) as total
	FROM dmarc_report dr
	INNER JOIN dmarc_report_records r ON dr.id = r.report_id
	WHERE dr.domain = ? AND dr.begin >= ?
	GROUP BY DATE(dr.begin)
	ORDER BY day;" );
	$stmt->execute( [ $selected_domain, $date_from ] );
	$daily_by_day = [];
	while ( $row = $stmt->fetch( PDO::FETCH_ASSOC ) ) {
		$total = (int) $row[ 'total' ];
		if ( $total > 0 ) {
			$daily_by_day[ $row[ 'day' ] ] = [
				'day' => $row[ 'day' ],
				'dkim_rate' => round( ( (int) $row[ 'dkim_pass' ] / $total ) * 100, 2 ),
				'spf_rate' => round( ( (int) $row[ 'spf_pass' ] / $total ) * 100, 2 ),
				'dmarc_rate' => round( ( (int) $row[ 'dmarc_pass' ] / $total ) * 100, 2 ),
				'tls_rate' => null,
				'total_outgoing' => $total,
				'total_incoming' => 0,
			];
		}
	}
	// Fetch per-day TLS report statistics
	$tls_stmt = $db->prepare( "SELECT
		DATE(tr.start) as day,
		SUM(p.success) as tls_success,
		SUM(p.success + p.failure) as tls_total
	FROM tls_report tr
	INNER JOIN tls_report_policy p ON tr.id = p.report_id
	WHERE p.policy_domain = ? AND tr.start >= ?
	GROUP BY DATE(tr.start)
	ORDER BY day;" );
	$tls_stmt->execute( [ $selected_domain, $date_from ] );
	while ( $row = $tls_stmt->fetch( PDO::FETCH_ASSOC ) ) {
		$tls_total = (int) $row[ 'tls_total' ];
		if ( $tls_total > 0 ) {
			$day = $row[ 'day' ];
			if ( ! isset( $daily_by_day[ $day ] ) ) {
				$daily_by_day[ $day ] = [
					'day' => $day,
					'dkim_rate' => null,
					'spf_rate' => null,
					'dmarc_rate' => null,
					'tls_rate' => null,
					'total_outgoing' => 0,
					'total_incoming' => 0,
				];
			}
			$daily_by_day[ $day ][ 'tls_rate' ] = round( ( (int) $row[ 'tls_success' ] / $tls_total ) * 100, 2 );
			$daily_by_day[ $day ][ 'total_incoming' ] = $tls_total;
		}
	}
	ksort( $daily_by_day );
	$daily_data = array_values( $daily_by_day );
	
	// Fetch APRF reports for the selected domain
	$aprf_stmt = $db->prepare( "SELECT 
		ar.id, ar.report_id, ar.version, ar.source, ar.dkim_domain, ar.dkim_selector, 
		ar.report_start, ar.report_end, ar.contact_info, ar.sdi_used, ar.extra_info
	FROM aprf_report ar
	WHERE ar.dkim_domain = ? AND ar.report_start >= ?
	ORDER BY ar.report_start DESC;" );
	$aprf_stmt->execute( [ $selected_domain, $date_from ] );
	$aprf_reports = [];
	while ( $row = $aprf_stmt->fetch( PDO::FETCH_ASSOC ) ) {
		// Fetch segments for this report
		$seg_stmt = $db->prepare( "SELECT segment, classification, engagement FROM aprf_report_segment WHERE report_id = ?;" );
		$seg_stmt->execute( [ $row[ 'id' ] ] );
		$segments = [];
		$classification_totals = [];
		$engagement_totals = [];
		while ( $seg = $seg_stmt->fetch( PDO::FETCH_ASSOC ) ) {
			$segments[] = $seg;
			if ( ! empty( $seg[ 'classification' ] ) ) {
				$class_data = json_decode( $seg[ 'classification' ], true );
				if ( is_array( $class_data ) ) {
					foreach ( $class_data as $key => $val ) {
						if ( is_numeric( $val ) ) {
							$classification_totals[ $key ] = ( $classification_totals[ $key ] ?? 0 ) + (int) $val;
						}
					}
				}
			}
			if ( ! empty( $seg[ 'engagement' ] ) ) {
				$eng_data = json_decode( $seg[ 'engagement' ], true );
				if ( is_array( $eng_data ) ) {
					foreach ( $eng_data as $key => $val ) {
						if ( is_numeric( $val ) ) {
							$engagement_totals[ $key ] = ( $engagement_totals[ $key ] ?? 0 ) + (int) $val;
						}
					}
				}
			}
		}
		$row[ 'segments' ] = $segments;
		$row[ 'classification_totals' ] = $classification_totals;
		$row[ 'engagement_totals' ] = $engagement_totals;
		$aprf_reports[] = $row;
	}
	
	if ( empty( $daily_data ) && empty( $aprf_reports ) ) {
		echo '<p>' . htmlspecialchars(_('No DMARC, TLS, or APRF reports found for the selected timeframe.')) . '</p>';
		return;
	}
	?>
    <h3><?php echo htmlspecialchars( $selected_domain ); ?></h3>
	<?php
	if ( ! empty( $daily_data ) ) {
	?>
	<?php
	// Generate SVG line graph
	$width = 800;
	$height = 400;
	$padding = 50;
	$graph_width = $width - 2 * $padding;
	$graph_height = $height - 2 * $padding;
	$num_days = count( $daily_data );
	$x_step = $num_days > 1 ? $graph_width / ( $num_days - 1 ) : 0;
	?>
    <style>
		.report-graph { border:1px solid #ccc; margin:20px 0; }
		.report-legend { margin:10px 0; }
		.report-legend-item { display:inline-block; margin-right:20px; }
		.report-legend-color { display:inline-block; width:12px; height:12px; margin-right:5px; }
		.report-legend-color-dmarc { background:#1a73e8; }
		.report-legend-color-dkim { background:#ea4335; }
		.report-legend-color-spf { background:#f9ab00; }
		.report-legend-color-tls { background:#34a853; }
		.report-table { border-collapse:collapse; width:100%; margin-top:20px; }
		.report-table th, .report-table td { padding:8px; border:1px solid #ddd; }
    </style>
    <svg class="report-graph" width="<?php echo $width; ?>" height="<?php echo $height; ?>">
		<?php
		// Grid lines and y-axis labels
		for ( $i = 0; $i <= 10; $i++ ) {
			$y = $padding + $graph_height - ( $i * $graph_height / 10 );
			?>
        <line x1="<?php echo $padding; ?>" y1="<?php echo $y; ?>" x2="<?php echo $width - $padding; ?>" y2="<?php echo $y; ?>" stroke="#e0e0e0" stroke-width="1"/>
        <text x="<?php echo $padding - 10; ?>" y="<?php echo $y + 5; ?>" text-anchor="end" font-size="12" fill="#666"><?php echo $i * 10; ?>%</text>
			<?php
		}
		// X-axis labels (dates)
		$label_interval = max( 1, (int) ( $num_days / 6 ) );
		foreach ( $daily_data as $idx => $data ) {
			if ( $idx % $label_interval === 0 || $idx === $num_days - 1 ) {
				$x = $padding + $idx * $x_step;
				?>
        <text x="<?php echo $x; ?>" y="<?php echo $height - $padding + 20; ?>" text-anchor="middle" font-size="11" fill="#666"><?php echo date( 'M j', strtotime( $data[ 'day' ] ) ); ?></text>
				<?php
			}
		}
		// Draw lines for each metric
		$colors = [
			'dmarc_rate' => '#1a73e8', // blue
			'dkim_rate' => '#ea4335',  // red
			'spf_rate' => '#f9ab00',   // orange/yellow
			'tls_rate' => '#34a853',   // green
		];
		$labels = [
			'dmarc_rate' => 'DMARC',
			'dkim_rate' => 'DKIM',
			'spf_rate' => 'SPF',
			'tls_rate' => 'TLS',
		];
		$color_classes = [
			'dmarc_rate' => 'report-legend-color-dmarc',
			'dkim_rate' => 'report-legend-color-dkim',
			'spf_rate' => 'report-legend-color-spf',
			'tls_rate' => 'report-legend-color-tls',
		];
		foreach ( $colors as $key => $color ) {
			$points = [];
			foreach ( $daily_data as $idx => $data ) {
				if ( $data[ $key ] === null ) {
					continue;
				}
				$x = $padding + $idx * $x_step;
				$y = $padding + $graph_height - ( $data[ $key ] / 100 ) * $graph_height;
				$points[] = "$x,$y";
			}
			if ( ! empty( $points ) ) {
				?>
        <polyline points="<?php echo implode( ' ', $points ); ?>" fill="none" stroke="<?php echo $color; ?>" stroke-width="2"/>
				<?php
				// Draw data points
				foreach ( $daily_data as $idx => $data ) {
					if ( $data[ $key ] === null ) {
						continue;
					}
					$x = $padding + $idx * $x_step;
					$y = $padding + $graph_height - ( $data[ $key ] / 100 ) * $graph_height;
					?>
        <circle cx="<?php echo $x; ?>" cy="<?php echo $y; ?>" r="3" fill="<?php echo $color; ?>"/>
					<?php
				}
			}
		}
		?>
    </svg>
	<?php
	// Legend
	?>
    <div class="report-legend">
		<?php foreach ( $labels as $key => $label ) { ?>
        <span class="report-legend-item">
            <span class="report-legend-color <?php echo $color_classes[ $key ]; ?>"></span>
			<?php echo htmlspecialchars( $label ); ?>
        </span>
		<?php } ?>
    </div>
	<?php
	// Per-day table
	?>
    <table class="report-table">
        <thead>
            <tr>
                <th><?php echo htmlspecialchars(_('Date')); ?></th>
                <th><?php echo htmlspecialchars(_('DKIM success rate')); ?></th>
                <th><?php echo htmlspecialchars(_('SPF success rate')); ?></th>
                <th><?php echo htmlspecialchars(_('DMARC success rate')); ?></th>
                <th><?php echo htmlspecialchars(_('TLS success rate')); ?></th>
                <th><?php echo htmlspecialchars(_('Total outgoing')); ?></th>
                <th><?php echo htmlspecialchars(_('Total incoming')); ?></th>
            </tr>
        </thead>
        <tbody>
			<?php foreach ( array_reverse( $daily_data ) as $data ) { ?>
            <tr>
                <td><?php echo htmlspecialchars( date( 'd M Y', strtotime( $data[ 'day' ] ) ) ); ?></td>
                <td><?php echo $data[ 'dkim_rate' ] !== null ? $data[ 'dkim_rate' ] . '%' : '-'; ?></td>
                <td><?php echo $data[ 'spf_rate' ] !== null ? $data[ 'spf_rate' ] . '%' : '-'; ?></td>
                <td><?php echo $data[ 'dmarc_rate' ] !== null ? $data[ 'dmarc_rate' ] . '%' : '-'; ?></td>
                <td><?php echo $data[ 'tls_rate' ] !== null ? $data[ 'tls_rate' ] . '%' : '-'; ?></td>
                <td><?php echo $data[ 'total_outgoing' ]; ?></td>
                <td><?php echo $data[ 'total_incoming' ]; ?></td>
            </tr>
			<?php } ?>
        </tbody>
    </table>
	<?php
	}
	
	// APRF Reports section
	if ( ! empty( $aprf_reports ) ) {
		?>
    <h3><?php echo htmlspecialchars(_('APRF Reports')); ?></h3>
		<?php foreach ( $aprf_reports as $aprf ) { ?>
    <div class="aprf-report">
        <h4>
			<?php 
				echo htmlspecialchars( $aprf[ 'source' ] );
				if ( ! empty( $aprf[ 'dkim_selector' ] ) ) {
					echo ' (' . htmlspecialchars( $aprf[ 'dkim_selector' ] ) . ')';
				}
			?>
        </h4>
        <p>
			<?php 
				echo htmlspecialchars( sprintf( _('Period: %s to %s'), date( 'Y-m-d', strtotime( $aprf[ 'report_start' ] ) ), date( 'Y-m-d', strtotime( $aprf[ 'report_end' ] ) ) ) );
			?>
			<?php if ( ! empty( $aprf[ 'version' ] ) ) { ?>
            | <?php echo htmlspecialchars( sprintf( _('Version: %s'), $aprf[ 'version' ] ) ); ?>
			<?php } ?>
			<?php if ( ! empty( $aprf[ 'sdi_used' ] ) && $aprf[ 'sdi_used' ] !== 'N/A' && $aprf[ 'sdi_used' ] !== 'N/F' ) { ?>
            | <?php echo htmlspecialchars( sprintf( _('SDI: %s'), $aprf[ 'sdi_used' ] ) ); ?>
			<?php } ?>
        </p>
			<?php if ( ! empty( $aprf[ 'contact_info' ] ) ) { ?>
        <p><?php echo htmlspecialchars( sprintf( _('Contact: %s'), $aprf[ 'contact_info' ] ) ); ?></p>
			<?php } ?>
			<?php if ( ! empty( $aprf[ 'extra_info' ] ) ) { ?>
        <p><?php echo htmlspecialchars( $aprf[ 'extra_info' ] ); ?></p>
			<?php } ?>
			<?php if ( ! empty( $aprf[ 'classification_totals' ] ) ) { ?>
        <p><strong><?php echo htmlspecialchars(_('Classification')); ?>:</strong>
			<?php 
				$class_parts = [];
				foreach ( $aprf[ 'classification_totals' ] as $key => $val ) {
					$class_parts[] = htmlspecialchars( $key ) . ': ' . number_format( $val );
				}
				echo implode( ', ', $class_parts );
			?>
        </p>
			<?php } ?>
			<?php if ( ! empty( $aprf[ 'engagement_totals' ] ) ) { ?>
        <p><strong><?php echo htmlspecialchars(_('Engagement')); ?>:</strong>
			<?php 
				$eng_parts = [];
				foreach ( $aprf[ 'engagement_totals' ] as $key => $val ) {
					$eng_parts[] = htmlspecialchars( $key ) . ': ' . number_format( $val );
				}
				echo implode( ', ', $eng_parts );
			?>
        </p>
			<?php } ?>
			<?php if ( ! empty( $aprf[ 'segments' ] ) ) { ?>
        <details>
            <summary><?php echo htmlspecialchars( sprintf( _('Segments (%d)'), count( $aprf[ 'segments' ] ) ) ); ?></summary>
            <table class="report-table">
                <thead>
                    <tr>
                        <th><?php echo htmlspecialchars(_('Segment')); ?></th>
                        <th><?php echo htmlspecialchars(_('Classification')); ?></th>
                        <th><?php echo htmlspecialchars(_('Engagement')); ?></th>
                    </tr>
                </thead>
                <tbody>
					<?php foreach ( $aprf[ 'segments' ] as $seg ) { ?>
        <tr>
            <td><?php 
							if ( ! empty( $seg[ 'segment' ] ) ) {
								$seg_data = json_decode( $seg[ 'segment' ], true );
								if ( is_array( $seg_data ) ) {
									echo htmlspecialchars( implode( ' / ', $seg_data ) );
								}
							}
						?>
            </td>
            <td><code><?php echo htmlspecialchars( $seg[ 'classification' ] ?? '' ); ?></code></td>
            <td><code><?php echo htmlspecialchars( $seg[ 'engagement' ] ?? '' ); ?></code></td>
        </tr>
					<?php } ?>
                </tbody>
            </table>
        </details>
			<?php } ?>
    </div>
		<?php } ?>
	<?php
	}
}
