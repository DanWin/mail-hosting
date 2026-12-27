<?php

use Egulias\EmailValidator\EmailValidator;
use Egulias\EmailValidator\Validation\NoRFCWarningsValidation;

require_once( '../common_config.php' );
global $language, $dir, $locale;
session_start();
if ( empty( $_SESSION[ 'csrf_token' ] ) || $_SESSION[ 'UA' ] !== $_SERVER[ 'HTTP_USER_AGENT' ] ) {
	$_SESSION[ 'csrf_token' ] = sha1( uniqid() );
	$_SESSION[ 'UA' ] = $_SERVER[ 'HTTP_USER_AGENT' ];
}
$msg = '';
if ( isset( $_POST[ 'user' ] ) ) {
	$ok = true;
	if( ! REGISTRATION_ENABLED ) {
		$ok = false;
		$msg .= '<div class="red" role="alert">'.sprintf(htmlspecialchars(_('Registration is disabled due to too many violations of the %s')), '<a href="'.ROOT_URL.'terms.php" target="_blank">'.htmlspecialchars(_('Terms of Service')).'</a>').'</div>';
	}
	if ( $_SESSION[ 'csrf_token' ] !== $_POST[ 'csrf_token' ] ?? '' ) {
		$ok = false;
		$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Invalid CSRF token')).'</div>';
	}
	if ( ! check_captcha( $_POST[ 'challenge' ] ?? '', $_POST[ 'captcha' ] ?? '' ) ) {
		$ok = false;
		$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Invalid captcha')).'</div>';
	}
	$db = get_db_instance();
	$invite_code = is_string( $_POST[ 'invite_code' ] ?? null ) ? strtolower( trim( $_POST[ 'invite_code' ] ) ) : '';
	if ( INVITE_CODES_ENABLED ) {
		if ( $invite_code === '' ) {
			$ok = false;
			$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('A valid invite code is required.')).'</div>';
		} else {
			$stmt = $db->prepare( 'SELECT code FROM invite_codes WHERE code = ? AND redeemed_by IS NULL;' );
			$stmt->execute( [ $invite_code ] );
			if ( ! $stmt->fetchColumn() ) {
				$ok = false;
				$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('The invite code is invalid or has already been used.')).'</div>';
			}
		}
	}
	if ( ! preg_match( '/^([^+\/\'"]+?)(@([^@]+))?$/iu', $_POST[ 'user' ], $match ) ) {
		$ok = false;
		$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Invalid username. It may not contain a +, \', " or /.')).'</div>';
	}
	$user = mb_strtolower( $match[ 1 ] ?? '' );
	$domain = $match[ 3 ] ?? ( is_string( $_POST[ 'domain' ] ?? null ) ? $_POST[ 'domain' ] : CLEARNET_SERVER );
	if ( $ok && ( empty( $_POST[ 'pwd' ] ) || empty( $_POST[ 'pwd2' ] ) || $_POST[ 'pwd' ] !== $_POST[ 'pwd2' ] ) ) {
		$ok = false;
		$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Passwords empty or don\'t match')).'</div>';
	} elseif ( $ok ) {
		$stmt = $db->prepare( 'SELECT target_domain FROM alias_domain WHERE alias_domain = ? AND active=1;' );
		$stmt->execute( [ $domain ] );
		if ( $tmp = $stmt->fetch( PDO::FETCH_ASSOC ) ) {
			$domain = $tmp[ 'target_domain' ];
		}
		$stmt = $db->prepare( 'SELECT public_registration FROM domain WHERE domain = ? AND active = 1 AND send_only = 0;' );
		$stmt->execute( [ $domain ] );
		if ( $tmp = $stmt->fetch( PDO::FETCH_ASSOC ) ) {
			if ( (int) $tmp[ 'public_registration' ] !== 1 ) {
				$ok = false;
				$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Public registration is disabled for this domain. Please contact the domain administrator.')).'</div>';
			}
		} else {
			$ok = false;
			$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('The domain you specified is not allowed')).'</div>';
		}
		if ( $ok ) {
			$validator = new EmailValidator();
			if ( ! $validator->isValid( "$user@$domain", new NoRFCWarningsValidation() ) ) {
				$ok = false;
				$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('The email address you specified is not valid')).'</div>';
			} elseif(in_array($user, RESERVED_USERNAMES, true)){
				$ok = false;
				$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('The username you specified is reserved')).'</div>';
			}

		}
	}
	if ( $ok ) {
		$stmt = $db->prepare( 'SELECT null FROM mailbox WHERE username = ? UNION SELECT null FROM alias WHERE address = ?;' );
		$stmt->execute( [ "$user@$domain", "$user@$domain" ] );
		if ( $stmt->fetch() ) {
			$ok = false;
			$msg .= '<div class="red" role="alert">'._('Sorry, this user already exists').'</div>';
		}
		if ( $ok ) {
			$hash = password_hash( $_POST[ 'pwd' ], PASSWORD_ARGON2ID );
			if ( INVITE_CODES_ENABLED ) {
				$db->beginTransaction();
				$stmt = $db->prepare( 'SELECT id FROM invite_codes WHERE code = ? AND redeemed_by IS NULL FOR UPDATE;' );
				$stmt->execute( [ $invite_code ] );
				$invite_id = $stmt->fetchColumn();
				if ( ! $invite_id ) {
					$db->rollBack();
					$ok = false;
					$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('The invite code is invalid or has already been used.')).'</div>';
				}
			} else {
				$db->beginTransaction();
			}
		}
		if ( $ok ) {
			$stmt = $db->prepare( 'INSERT INTO alias (address, goto, domain, created, modified) VALUES (?, ?, ?, NOW(), NOW());' );
			$stmt->execute( [ "$user@$domain", "$user@$domain", $domain ] );
			$stmt = $db->prepare( 'INSERT INTO mailbox (username, password, quota, local_part, domain, created, modified, password_hash_type, openpgpkey_wkd, feedback_id) VALUES(?, ?, ?, ?, ?, NOW(), NOW(), ?, ?, ?);' );
			$stmt->execute( [ "$user@$domain", $hash, DEFAULT_QUOTA, $user, $domain, '{ARGON2ID}', z_base32_encode( hash( 'sha1', mb_strtolower( $user ), true ) ), generate_feedback_id( $db ) ] );
			if ( ! create_clearnet_onion_identity( $db, "$user@$domain", $msg ) ) {
				$db->rollBack();
			} else {
				if ( INVITE_CODES_ENABLED ) {
					$stmt = $db->prepare( 'UPDATE invite_codes SET redeemed_by = ?, redeemed_at = NOW() WHERE id = ? AND redeemed_by IS NULL;' );
					$stmt->execute( [ "$user@$domain", $invite_id ] );
					if ( $stmt->rowCount() !== 1 ) {
						$db->rollBack();
						$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('The invite code is invalid or has already been used.')).'</div>';
					} else {
						$db->commit();
						$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully created new mailbox!')).'</div>';
					}
				} else {
					$db->commit();
					$msg .= '<div class="green" role="alert">'.htmlspecialchars(_('Successfully created new mailbox!')).'</div>';
				}
			}
		}
	}
}
?>
<!DOCTYPE html>
<html lang="<?php echo $language; ?>" dir="<?php echo $dir; ?>">
<head>
    <title><?php echo htmlspecialchars(_('E-Mail and XMPP - Register')); ?></title>
    <meta http-equiv="Content-Type" content="text/html; charset=utf-8">
    <meta name="author" content="Daniel Winzen">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="description" content="<?php echo htmlspecialchars(_('Register for a free and anonymous E-Mail address and an XMPP/Jabber account')); ?>">
    <link rel="canonical" href="<?php echo CANONICAL_URL; ?>register.php">
    <link rel="alternate" href="<?php echo CANONICAL_URL; ?>register.php" hreflang="x-default">
	<?php alt_links(); ?>
    <meta property="og:type" content="website">
    <meta property="og:title" content="<?php echo htmlspecialchars(_('E-Mail and XMPP - Register')); ?>">
    <meta property="og:description" content="<?php echo htmlspecialchars(_('Register for a free and anonymous E-Mail address and an XMPP/Jabber account')); ?>">
    <meta property="og:url" content="<?php echo CANONICAL_URL; ?>register.php">
    <meta property="og:locale" content="<?php echo $locale; ?>">
    <script type="application/ld+json">{"@context":"https://schema.org","@type":"WebPage","name":"<?php echo htmlspecialchars(_('E-Mail and XMPP - Register')); ?>", "description": "<?php echo htmlspecialchars(_('Register for a free and anonymous E-Mail address and an XMPP/Jabber account')); ?>"}</script>
</head>
<body>
<main>
<p><a href="<?php echo ROOT_URL; ?>"><?php echo htmlspecialchars(_('Info')); ?></a> | <?php echo htmlspecialchars(_('Register')); ?> | <a href="<?php echo ROOT_URL; ?>manage_account.php"><?php echo htmlspecialchars(_('Manage account')); ?></a> | <a href="<?php echo ROOT_URL; ?>squirrelmail/src/login.php" target="_blank"><?php echo htmlspecialchars(_('SquirrelMail')); ?></a>  | <a href="<?php echo ROOT_URL; ?>snappymail/" target="_blank"><?php echo htmlspecialchars(_('SnappyMail')); ?></a> | <a href="<?php echo WEB_XMPP_URL; ?>" target="_blank" rel="noopener"><?php echo htmlspecialchars(_('Web-XMPP')); ?></a>
</p>
<?php echo "<p>$msg</p>";
if( ! REGISTRATION_ENABLED ) {
	echo '<p>'.sprintf(htmlspecialchars(_('Registration is disabled due to too many violations of the %s')), '<a href="'.ROOT_URL.'terms.php" target="_blank">'.htmlspecialchars(_('Terms of Service')).'</a>').'</p>';
} else {
?>
	<form class="form_limit" action="register.php" method="post"><input type="hidden" name="csrf_token" value="<?php echo $_SESSION[ 'csrf_token' ] ?>">
		<div class="row">
			<div class="col"><label for="user"><?php echo htmlspecialchars(_('Username')); ?></label></div>
			<div class="col"><input type="text" name="user" id="user" autocomplete="username" required value="<?php echo htmlspecialchars( $_POST[ 'user' ] ?? '' ); ?>" autofocus></div>
		</div>
		<div class="row">
			<div class="col"><label for="domain"><?php echo htmlspecialchars(_('Domain')); ?></label></div>
			<div class="col">
				<select name="domain" id="domain" required>
					<?php
					$db = get_db_instance();
					$stmt = $db->query( 'SELECT domain FROM domain WHERE active = 1 AND public_registration = 1 AND send_only = 0 ORDER BY domain;' );
					$domains = $stmt->fetchAll( PDO::FETCH_COLUMN );
					$selected_domain = is_string( $_POST[ 'domain' ] ?? null ) ? $_POST[ 'domain' ] : CLEARNET_SERVER;
					if ( ! in_array( $selected_domain, $domains, true ) && ! empty( $domains ) ) {
						$selected_domain = $domains[ 0 ];
					}
					foreach ( $domains as $domain_option ) {
						$selected = ( $domain_option === $selected_domain ) ? ' selected' : '';
						echo '<option value="' . htmlspecialchars( $domain_option ) . '"' . $selected . '>' . htmlspecialchars( $domain_option ) . '</option>';
					}
					?>
				</select>
			</div>
		</div>
		<?php if ( INVITE_CODES_ENABLED ) { ?>
		<div class="row">
			<div class="col"><label for="invite_code"><?php echo htmlspecialchars(_('Invite code')); ?></label></div>
			<div class="col"><input type="text" name="invite_code" id="invite_code" autocomplete="off" required value="<?php echo htmlspecialchars( $_POST[ 'invite_code' ] ?? '' ); ?>"></div>
		</div>
		<?php } ?>
		<div class="row">
			<div class="col"><label for="pwd"><?php echo htmlspecialchars(_('Password')); ?></label></div>
			<div class="col"><input type="password" name="pwd" id="pwd" autocomplete="new-password" required></div>
		</div>
		<div class="row">
			<div class="col"><label for="pwd2"><?php echo htmlspecialchars(_('Password again')); ?></label></div>
			<div class="col"><input type="password" name="pwd2" id="pwd2" autocomplete="new-password" required></div>
		</div>
		<div class="row">
			<div class="col"><label for="accept_privacy"><?php printf(htmlspecialchars(_('I have read and agreed to the %s')), '<a href="'.PRIVACY_POLICY_URL.'" target="_blank">'.htmlspecialchars(_('Privacy Policy')).'</a>'); ?></label></div>
			<div class="col"><input type="checkbox" id="accept_privacy" name="accept_privacy" required></div>
		</div>
		<div class="row">
			<div class="col"><label for="accept_terms"><?php printf(htmlspecialchars(_('I have read and agreed to the %s')), '<a href="'.ROOT_URL.'terms.php" target="_blank">'.htmlspecialchars(_('Terms of Service')).'</a>'); ?></label></div>
			<div class="col"><input type="checkbox" id="accept_terms" name="accept_terms" required></div>
		</div>
		<?php send_captcha(); ?>
		<div class="row">
			<div class="col">
				<button type="submit"><?php echo htmlspecialchars(_('Register')); ?></button>
			</div>
		</div>
	</form>
<?php } ?>
</main>
</body>
</html>
