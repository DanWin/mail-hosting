<?php

use Egulias\EmailValidator\EmailLexer;
use Egulias\EmailValidator\EmailParser;
use Egulias\EmailValidator\EmailValidator;
use Egulias\EmailValidator\Validation\NoRFCWarningsValidation;

const DBHOST = 'localhost'; // Database host
const DBUSER = 'postfix'; // Database user
const DBPASS = 'YOUR_PASSWORD'; // Database password
const DBNAME = 'postfix'; // Database
const DBVERSION = 19; // Database schema version
const INACTIVITY_PERIOD_MONTHS = [1, 6, 12, 24]; // Allowed inactivity periods in months - don't forget to update get_inactivity_period_options on changes here and if an option is removed, you should also update accounts in the database mailbox table
const DEFAULT_INACTIVITY_PERIOD = 12; // Default inactivity period in months
const ALLOW_ACCOUNT_NEVER_DELETE = false; // Whether to allow users to set their inactivity period to "never delete"
const RSPAMD_SETTINGS_MAP_TOKEN = 'CHANGE_ME_TO_A_LONG_RANDOM_SECRET'; // Token used to authenticate requests to the Rspamd settings map endpoint
const RSPAMD_REDIS_HOST = '127.0.0.1'; // Redis server used by Rspamd
const RSPAMD_REDIS_PORT = 6379; // Redis port used by Rspamd
const SPAM_REJECT_SCORE_OPTIONS = [0, 5, 8, 10, 12, 15, 20, 25, 30]; // Allowed spam reject scores
const DEFAULT_SPAM_REJECT_SCORE = 15; // Default spam reject score
const CUSTOM_RSPAMD_SETTINGS = ''; // Custom Rspamd settings to be added to the Rspamd settings map
const PERSISTENT = true; // persistent database connection
const CAPTCHA_DIFFICULTY = 1; // captcha difficulty from 0 to 4
const RESERVED_USERNAMES = ['about', 'abuse', 'admin', 'administrator', 'billing', 'contact', 'daemon', 'ftp', 'help', 'hostmaster', 'info', 'legal', 'list', 'list-request', 'lists', 'maildaemon', 'mailerdaemon', 'mailer-daemon', 'marketing', 'media', 'news', 'newsletter', 'nobody', 'noc', 'noreply', 'no-reply', 'notification', 'notifications', 'notify', 'offer', 'offers', 'office', 'official', 'order', 'orders', 'phish', 'phishing', 'postmaster', 'root', 'sale', 'sales', 'security', 'service', 'services', 'shop', 'shopping', 'spam', 'staff', 'support', 'survey', 'system', 'team', 'teams', 'unsubscribe', 'uucp', 'usenet', 'user', 'username', 'users', 'web', 'webmail', 'webmaster', 'webmasters', 'welcome', 'www']; // list of reserved usernames that can not be used on public registration
const CANONICAL_URL = 'https://mail.danwin1210.de/'; // our preferred URL prefix for search engines
const PRIVACY_POLICY_URL = '/privacy.php'; // URL to privacy policy
const WEB_XMPP_URL = 'https://danwin1210.de:5281/conversejs'; // URL to Web-XMPP
const XMPP_BOSH_URL = 'https://danwin1210.de:5281/http-bind'; // XMPP BOSH URL
const XMPP_FILE_PROXY = 'proxy.danwin1210.de'; // File proxy domain
const ROOT_URL = '/'; // Relative root URL under which the mail hosting is installed
const CONTACT_URL = '/contact.php'; // URL to get in contact with you
const CLEARNET_SERVER = 'danwin1210.de'; // Clearnet domain of the mail server
const ONION_SERVER = 'danielas3rtn54uwmofdo3x2bsdifr47huasnmbgqzfrec5ubupvtpid.onion'; // Onion domain of the mail server
const SERVER_IPV4 = 'YOUR_IPV4_ADDRESS'; // Proxy server IPv4 address for DNS records
const SERVER_IPV6 = 'YOUR_IPV6_ADDRESS'; // Proxy server IPv6 address for DNS records
const SERVER_MX = 'YOUR_MX_ADDRESS'; // Proxy server MX address for DNS records
const DBHOST_PROSODY = 'localhost'; // Database host
const DBUSER_PROSODY = 'prosody'; // Database user
const DBPASS_PROSODY = 'YOUR_PASSWORD'; // Database password
const DBNAME_PROSODY = 'prosody'; // Database
const REGISTRATION_ENABLED = true; // Whether registration is enabled
const DEFAULT_QUOTA = 50 * 1024 * 1024; // Default mailbox quota in bytes
const RETENTION_PERIOD_DAYS = [0, 7, 30, 90, 180, 365]; // Allowed per-mailbox data retention periods in days (0 = disabled)
const POSTMASTER_EMAIL = 'postmaster@danwin1210.de'; // Email address of the postmaster account receiving TLS and DMARC reports
const POSTMASTER_PASSWORD = 'YOUR_PASSWORD'; // Password of the postmaster account receiving TLS and DMARC reports
const ADMIN_LIST_PAGE_SIZE = 50; // Number of entries per page in the admin list
const WEBAUTHN_RP_ID = ''; // Relying Party ID for passkeys (WebAuthn) - leave empty to auto-detect from HTTP_HOST
const WEBAUTHN_ORIGIN = ''; // Expected origin for passkeys (WebAuthn) - leave empty to auto-detect from scheme + HTTP_HOST
const INVITE_CODES_ENABLED = false; // Require invite codes for public registration and enable invite management
const PUBLIC_ADMIN_REGISTRATION_ENABLED = false; // Allow public admin registration for bring-your-own-domain setup
const INVITE_CODE_LIMIT = 3; // Number of invite codes a user may have generated before replacements become available
const INVITE_WAIT_PERIOD_MONTHS = 1; // Months to wait after account creation and invite redemption
const INVITE_CODE_EXPIRATION_MONTHS = 6; // Months after which an invite code expires and is removed from the database
const DEAD_MAN_SWITCH_ENABLED = false; // Enable staged inactivity notifications
const DEAD_MAN_SWITCH_MAILBOX = 'admin@example.com'; // Mailbox whose account activity resets the switch
const DEAD_MAN_SWITCH_TRUSTED_CONTACTS = ['trusted@example.com', 'trusted2@example.com']; // Email addresses of trusted contacts to be notified
const DEAD_MAN_SWITCH_CUSTOMER_CONTACTS = ['customer@example.com', 'customer2@example.com']; // Customer email addresses to be notified
const DEAD_MAN_SWITCH_STAGES = [
	1 => [
		'after' => 24 * 60 * 60,
		'recipients' => [ DEAD_MAN_SWITCH_MAILBOX ],
		'subject' => 'Dead man switch: please check in',
		'body' => "No account activity has been recorded for 24 hours. Please sign in to your monitored mailbox to reset the dead man switch.\n",
	],
	2 => [
		'after' => 48 * 60 * 60,
		'recipients' => DEAD_MAN_SWITCH_TRUSTED_CONTACTS,
		'subject' => 'Dead man switch: please contact me',
		'body' => "No account activity has been recorded for 48 hours. Please try to contact me directly. If I am okay, signing in to " . DEAD_MAN_SWITCH_MAILBOX . " will reset the switch.\n",
	],
	3 => [
		'after' => 72 * 60 * 60,
		'recipients' => DEAD_MAN_SWITCH_TRUSTED_CONTACTS,
		'subject' => 'Dead man switch: project handover instructions',
		'body' => "No account activity has been recorded for 72 hours. The following are my instructions for taking over my projects:\n\nEDIT_ME\n",
	],
	4 => [
		'after' => 96 * 60 * 60,
		'recipients' => DEAD_MAN_SWITCH_CUSTOMER_CONTACTS,
		'subject' => 'Important: your contact has changed',
		'body' => "I have been unavailable for an extended period and something may have happened to me. For ongoing matters, please contact EDIT_ME.\n",
	],
];

const LANGUAGES = [
	'cs' => ['name' => 'čeština', 'locale' => 'cs_CZ', 'flag' => '🇨🇿', 'show_in_menu' => true, 'dir' => 'ltr'],
	'de' => ['name' => 'Deutsch', 'locale' => 'de_DE', 'flag' => '🇩🇪', 'show_in_menu' => true, 'dir' => 'ltr'],
	'en' => ['name' => 'English', 'locale' => 'en_GB', 'flag' => '🇬🇧', 'show_in_menu' => true, 'dir' => 'ltr'],
	'pl' => ['name' => 'Polski', 'locale' => 'pl_PL', 'flag' => '🇵🇱', 'show_in_menu' => true, 'dir' => 'ltr'],
	'ru' => ['name' => 'Русский', 'locale' => 'ru_RU', 'flag' => '🇷🇺', 'show_in_menu' => true, 'dir' => 'ltr'],
	'tr' => ['name' => 'Türkçe', 'locale' => 'tr_TR', 'flag' => '🇹🇷', 'show_in_menu' => true, 'dir' => 'ltr'],
	'uk' => ['name' => 'Українська', 'locale' => 'uk_UA', 'flag' => '🇺🇦', 'show_in_menu' => true, 'dir' => 'ltr'],
];
$language = 'en';
$locale = 'en_GB';
$dir = 'ltr';

if(isset($_REQUEST['lang']) && isset(LANGUAGES[$_REQUEST['lang']])){
	$locale = LANGUAGES[$_REQUEST['lang']]['locale'];
	$language = $_REQUEST['lang'];
	$dir = LANGUAGES[$_REQUEST['lang']]['dir'];
	setcookie('language', $_REQUEST['lang'], ['expires' => 0, 'path' => '/', 'domain' => '', 'secure' => ($_SERVER['HTTPS'] ?? '' === 'on'), 'httponly' => true, 'samesite' => 'Strict']);
}elseif(isset($_COOKIE['language']) && isset(LANGUAGES[$_COOKIE['language']])){
	$locale = LANGUAGES[$_COOKIE['language']]['locale'];
	$language = $_COOKIE['language'];
	$dir = LANGUAGES[$_COOKIE['language']]['dir'];
}elseif(!empty($_SERVER['HTTP_ACCEPT_LANGUAGE'])){
	$prefLocales = array_reduce(
		explode(',', $_SERVER['HTTP_ACCEPT_LANGUAGE']),
		function (array $res, string $el) {
			list($l, $q) = array_merge(explode(';q=', $el), [1]);
			$res[$l] = (float) $q;
			return $res;
		}, []);
	arsort($prefLocales);
	foreach($prefLocales as $l => $q){
		$lang = locale_lookup(array_keys(LANGUAGES), $l);
		if(!empty($lang)){
			$locale = LANGUAGES[$lang]['locale'];
			$language = $lang;
			$dir = LANGUAGES[$lang]['dir'];
			setcookie('language', $lang, ['expires' => 0, 'path' => '/', 'domain' => '', 'secure' => ($_SERVER['HTTPS'] ?? '' === 'on'), 'httponly' => true, 'samesite' => 'Strict']);
			break;
		}
	}

}
putenv('LC_ALL='.$locale);
setlocale(LC_ALL, $locale);

bindtextdomain('mail-hosting', __DIR__.'/locale');
bind_textdomain_codeset('mail-hosting', 'UTF-8');
textdomain('mail-hosting');

require_once( __DIR__ . '/vendor/autoload.php' );
require_once( __DIR__ . '/passkeys.php' );

function get_inactivity_period_options(): array
{
	return [
		1 => _('1 month'),
		6 => _('6 months'),
		12 => _('1 year'),
		24 => _('2 years'),
	];
}

function generate_feedback_id( PDO $db ): string
{
	$stmt = $db->prepare( 'SELECT 1 FROM mailbox WHERE feedback_id = ? LIMIT 1;' );
	do {
		$feedback_id = substr( bin2hex( random_bytes( 8 ) ), 0, 15 );
		$stmt->execute( [ $feedback_id ] );
	} while ( $stmt->fetchColumn() );
	return $feedback_id;
}

function get_user_invite_status( PDO $db, string $username ): array
{
	if ( ! INVITE_CODES_ENABLED || INVITE_CODE_LIMIT <= 0 ) {
		return [ 'available' => 0, 'eligible' => false ];
	}
	$stmt = $db->prepare( 'SELECT created <= DATE_SUB(NOW(), INTERVAL ' . (int) INVITE_WAIT_PERIOD_MONTHS . ' MONTH) FROM mailbox WHERE username = ? AND active = 1;' );
	$stmt->execute( [ $username ] );
	$eligible = (bool) $stmt->fetchColumn();
	if ( $eligible === false ) {
		return [ 'available' => 0, 'eligible' => false ];
	}

	$stmt = $db->prepare( 'SELECT COUNT(*), SUM(redeemed_at <= DATE_SUB(NOW(), INTERVAL ' . (int) INVITE_WAIT_PERIOD_MONTHS . ' MONTH)) FROM invite_codes WHERE generated_by = ?;' );
	$stmt->execute( [ $username ] );
	$counts = $stmt->fetch( PDO::FETCH_NUM );
	$total = (int) $counts[ 0 ];
	$matured_redemptions = (int) ( $counts[ 1 ] ?? 0 );

	return [
		'available' => $eligible ? max( 0, INVITE_CODE_LIMIT + $matured_redemptions - $total ) : 0,
		'eligible' => $eligible,
	];
}

function create_user_invite_code( PDO $db, string $username ): ?string
{
	if ( ! INVITE_CODES_ENABLED || INVITE_CODE_LIMIT <= 0 ) {
		return null;
	}
	$status = get_user_invite_status( $db, $username );
	if( ! $status[ 'eligible' ] || $status[ 'available' ] <= 0 ) {
		return null;
	}
	$code = bin2hex( random_bytes( 24 ) );
	$stmt = $db->prepare( 'INSERT INTO invite_codes (code, generated_by, created_at) VALUES (?, ?, NOW());' );
	$stmt->execute( [ $code, $username ] );
	return $code;
}

function create_admin_invite_code( PDO $db, string $admin ): ?string
{
	if ( ! INVITE_CODES_ENABLED ) {
		return null;
	}
	$code = bin2hex( random_bytes( 24 ) );
	$stmt = $db->prepare( 'INSERT INTO invite_codes (code, generated_by_admin, created_at) VALUES (?, ?, NOW());' );
	$stmt->execute( [ $code, $admin ] );
	return $code;
}

function get_db_instance(): PDO
{
	static $db = null;
	if ( $db !== null ) {
		return $db;
	}
	try {
		$db = new PDO( 'mysql:host=' . DBHOST . ';dbname=' . DBNAME, DBUSER, DBPASS, [ PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_PERSISTENT => PERSISTENT ] );
	} catch ( PDOException ) {
		http_response_code( 500 );
		die( _('No Connection to MySQL database!') );
	}
	return $db;
}

function get_rsa_dkim_private_key_base64_der( string $private_key ): ?string
{
	$key = openssl_pkey_get_private( $private_key );
	if ( $key === false ) {
		return null;
	}
	$details = openssl_pkey_get_details( $key );
	if ( ! is_array( $details ) || $details[ 'type' ] !== OPENSSL_KEYTYPE_RSA ) {
		return null;
	}
	if ( ! openssl_pkey_export( $key, $normalized_key ) ) {
		return null;
	}
	$encoded_key = preg_replace( '/-----BEGIN [^-]+-----|-----END [^-]+-----|\s+/', '', $normalized_key );
	if ( ! is_string( $encoded_key ) || $encoded_key === '' || base64_decode( $encoded_key, true ) === false ) {
		return null;
	}
	return $encoded_key;
}

function get_rsa_dkim_public_key_base64( string $private_key ): ?string
{
	$key = openssl_pkey_get_private( $private_key );
	if ( $key === false ) {
		return null;
	}
	$details = openssl_pkey_get_details( $key );
	if ( ! is_array( $details ) || $details[ 'type' ] !== OPENSSL_KEYTYPE_RSA ) {
		return null;
	}
	$encoded_key = preg_replace( '/-----BEGIN [^-]+-----|-----END [^-]+-----|\s+/', '', $details[ 'key' ] );
	if ( ! is_string( $encoded_key ) || $encoded_key === '' || base64_decode( $encoded_key, true ) === false ) {
		return null;
	}
	return $encoded_key;
}

function generate_rsa_dkim_key(): array
{
	$key = openssl_pkey_new( [
		'private_key_type' => OPENSSL_KEYTYPE_RSA,
		'private_key_bits' => 4096,
	] );
	if ( $key === false || ! openssl_pkey_export( $key, $private_key ) ) {
		throw new RuntimeException( 'Unable to generate RSA DKIM private key.' );
	}
	return [
		'key' => $private_key,
		'selector' => date( 'Ymd' ) . '-rsa',
	];
}

function z_base32_encode( string $input ): string
{
	$map = [
		'y', 'b', 'n', 'd', 'r', 'f', 'g', '8', //  7
		'e', 'j', 'k', 'm', 'c', 'p', 'q', 'x', // 15
		'o', 't', '1', 'u', 'w', 'i', 's', 'z', // 23
		'a', '3', '4', '5', 'h', '7', '6', '9', // 31
	];
	if ( empty( $input ) ) {
		return '';
	}
	$input = str_split( $input );
	$binaryString = '';
	$c = count( $input );
	for ( $i = 0; $i < $c; ++$i ) {
		$binaryString .= str_pad( decbin( ord( $input[ $i ] ) ), 8, '0', STR_PAD_LEFT );
	}
	$fiveBitBinaryArray = str_split( $binaryString, 5 );
	$base32 = '';
	$i = 0;
	$c = count( $fiveBitBinaryArray );
	while ( $i < $c ) {
		$base32 .= $map[ bindec( $fiveBitBinaryArray[ $i ] ) ];
		++$i;
	}
	return $base32;
}

function totp_base32_encode( string $input ): string
{
	$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
	$encoded = '';
	$buffer = 0;
	$bits = 0;
	for ( $i = 0, $length = strlen( $input ); $i < $length; ++$i ) {
		$buffer = ( $buffer << 8 ) | ord( $input[ $i ] );
		$bits += 8;
		while ( $bits >= 5 ) {
			$bits -= 5;
			$encoded .= $alphabet[ ( $buffer >> $bits ) & 31 ];
		}
		$buffer &= ( 1 << $bits ) - 1;
	}
	if ( $bits > 0 ) {
		$encoded .= $alphabet[ ( $buffer << ( 5 - $bits ) ) & 31 ];
	}
	return $encoded;
}

function totp_base32_decode( string $input ): string|false
{
	$input = strtoupper( rtrim( $input, '=' ) );
	if ( $input === '' || ! preg_match( '/^[A-Z2-7]+$/', $input ) ) {
		return false;
	}
	$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
	$decoded = '';
	$buffer = 0;
	$bits = 0;
	for ( $i = 0, $length = strlen( $input ); $i < $length; ++$i ) {
		$buffer = ( $buffer << 5 ) | strpos( $alphabet, $input[ $i ] );
		$bits += 5;
		if ( $bits >= 8 ) {
			$bits -= 8;
			$decoded .= chr( ( $buffer >> $bits ) & 255 );
		}
		$buffer &= ( 1 << $bits ) - 1;
	}
	return $decoded === '' ? false : $decoded;
}

function generate_totp_secret(): string
{
	return totp_base32_encode( random_bytes( 20 ) );
}

function get_totp_provisioning_uri( string $account, string $secret ): string
{
	$issuer = 'Mail Hosting';
	$label = rawurlencode( "$issuer:$account" );
	return "otpauth://totp/$label?secret=" . rawurlencode( $secret ) . '&issuer=' . rawurlencode( $issuer ) . '&algorithm=SHA1&digits=6&period=30';
}

function get_totp_qr_data_uri( string $totp_uri ): string
{
	$qrCode = new \Endroid\QrCode\QrCode(
		$totp_uri,
		new \Endroid\QrCode\Encoding\Encoding( 'UTF-8' ),
		\Endroid\QrCode\ErrorCorrectionLevel::Low,
		220,
		8
	);
	return ( new \Endroid\QrCode\Writer\PngWriter() )->write( $qrCode )->getDataUri();
}

function verify_totp_code( string $secret, mixed $code, ?int $time = null ): bool
{
	if ( ! is_string( $code ) || ! preg_match( '/^[0-9]{6}$/', $code ) ) {
		return false;
	}
	$key = totp_base32_decode( $secret );
	if ( $key === false ) {
		return false;
	}
	$time ??= time();
	$counter = intdiv( $time, 30 );
	for ( $offset = -1; $offset <= 1; ++$offset ) {
		$step = $counter + $offset;
		$counter_bytes = pack( 'N2', ( $step >> 32 ) & 0xffffffff, $step & 0xffffffff );
		$hash = hash_hmac( 'sha1', $counter_bytes, $key, true );
		$offset_byte = ord( $hash[ 19 ] ) & 0x0f;
		$binary = ( ( ord( $hash[ $offset_byte ] ) & 0x7f ) << 24 )
			| ( ( ord( $hash[ $offset_byte + 1 ] ) & 0xff ) << 16 )
			| ( ( ord( $hash[ $offset_byte + 2 ] ) & 0xff ) << 8 )
			| ( ord( $hash[ $offset_byte + 3 ] ) & 0xff );
		$expected = str_pad( (string) ( $binary % 1000000 ), 6, '0', STR_PAD_LEFT );
		if ( hash_equals( $expected, $code ) ) {
			return true;
		}
	}
	return false;
}

function send_captcha(): void
{
	if ( CAPTCHA_DIFFICULTY === 0 || ! extension_loaded( 'gd' ) ) {
		return;
	}
	$db = get_db_instance();
	$captchachars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
	$length = strlen( $captchachars ) - 1;
	$code = '';
	for ( $i = 0; $i < 5; ++$i ) {
		$code .= $captchachars[ mt_rand( 0, $length ) ];
	}
	$randid = mt_rand();
	$time = time();
	$stmt = $db->prepare( 'INSERT INTO captcha (id, time, code) VALUES (?, ?, ?);' );
	$stmt->execute( [ $randid, $time, $code ] );
	echo '<div class="row"><div class="col"><td>'._('Copy:').'<br>';
	if ( CAPTCHA_DIFFICULTY === 1 ) {
		$im = imagecreatetruecolor( 55, 24 );
		$bg = imagecolorallocate( $im, 0, 0, 0 );
		$fg = imagecolorallocate( $im, 255, 255, 255 );
		imagefill( $im, 0, 0, $bg );
		imagestring( $im, 5, 5, 5, $code, $fg );
		echo '<img alt="" width="55" height="24" src="data:image/gif;base64,';
	} elseif ( CAPTCHA_DIFFICULTY === 2 ) {
		$im = imagecreatetruecolor( 55, 24 );
		$bg = imagecolorallocate( $im, 0, 0, 0 );
		$fg = imagecolorallocate( $im, 255, 255, 255 );
		imagefill( $im, 0, 0, $bg );
		imagestring( $im, 5, 5, 5, $code, $fg );
		$line = imagecolorallocate( $im, 255, 255, 255 );
		for ( $i = 0; $i < 2; ++$i ) {
			imageline( $im, 0, mt_rand( 0, 24 ), 55, mt_rand( 0, 24 ), $line );
		}
		$dots = imagecolorallocate( $im, 255, 255, 255 );
		for ( $i = 0; $i < 100; ++$i ) {
			imagesetpixel( $im, mt_rand( 0, 55 ), mt_rand( 0, 24 ), $dots );
		}
		echo '<img alt="" width="55" height="24" src="data:image/gif;base64,';
	} elseif (CAPTCHA_DIFFICULTY === 3){
		$im = imagecreatetruecolor(55, 24);
		$bg = imagecolorallocatealpha($im, 0, 0, 0, 127);
		$fg = imagecolorallocate($im, 255, 255, 255);
		$cc = imagecolorallocate($im, 200, 200, 200);
		$cb = imagecolorallocatealpha($im, 0, 0, 0, 127);
		imagefill($im, 0, 0, $bg);
		$line = imagecolorallocate($im, 255, 255, 255);
		$deg = (mt_rand(0,1)*2-1)*mt_rand(10, 20);

		$background = imagecreatetruecolor(120, 80);
		imagefill($background, 0, 0, $cb);

		for ($i=0; $i<20; ++$i) {
			$char = imagecreatetruecolor(12, 16);
			imagestring($char, 5, 2, 2, $captchachars[mt_rand(0, $length)], $cc);
			$char = imagerotate($char, (mt_rand(0,1)*2-1)*mt_rand(10, 20), $cb);
			$char = imagescale($char, 24, 32);
			imagefilter($char, IMG_FILTER_SMOOTH, 0.6);
			imagecopy($background, $char, rand(0, 100), rand(0, 60), 0, 0, 24, 32);
		}

		imagestring($im, 5, 5, 5, $code, $fg);
		$im = imagescale($im, 110, 48);
		imagefilter($im, IMG_FILTER_SMOOTH, 0.5);
		imagefilter($im, IMG_FILTER_GAUSSIAN_BLUR);
		$im = imagerotate($im, $deg, $bg);
		$im = imagecrop($im, array('x'=>0, 'y'=>0, 'width'=>120, 'height'=>80));
		imagecopy($background, $im, 0, 0, 0, 0, 110, 80);
		$im = $background;

		for($i=0; $i<1000; ++$i){
			$c = mt_rand(100,230);
			$dots = imagecolorallocate($im, $c, $c, $c);
			imagesetpixel($im, mt_rand(0, 120), mt_rand(0, 80), $dots);
		}
		echo '<img width="120" height="80" src="data:image/png;base64,';
	} else {
		$im = imagecreatetruecolor( 150, 200 );
		$bg = imagecolorallocate( $im, 0, 0, 0 );
		$fg = imagecolorallocate( $im, 255, 255, 255 );
		imagefill( $im, 0, 0, $bg );
		$chars = [];
		$x = $y = 0;
		for ( $i = 0; $i < 10; ++$i ) {
			$found = false;
			while ( ! $found ) {
				$x = mt_rand( 10, 140 );
				$y = mt_rand( 10, 180 );
				$found = true;
				foreach ( $chars as $char ) {
					if ( $char[ 'x' ] >= $x && ( $char[ 'x' ] - $x ) < 25 ) {
						$found = false;
					} elseif ( $char[ 'x' ] < $x && ( $x - $char[ 'x' ] ) < 25 ) {
						$found = false;
					}
					if ( ! $found ) {
						if ( $char[ 'y' ] >= $y && ( $char[ 'y' ] - $y ) < 25 ) {
							break;
						} elseif ( $char[ 'y' ] < $y && ( $y - $char[ 'y' ] ) < 25 ) {
							break;
						} else {
							$found = true;
						}
					}
				}
			}
			$chars[] = [ 'x', 'y' ];
			$chars[ $i ][ 'x' ] = $x;
			$chars[ $i ][ 'y' ] = $y;
			if ( $i < 5 ) {
				imagechar( $im, 5, $chars[ $i ][ 'x' ], $chars[ $i ][ 'y' ], $captchachars[ mt_rand( 0, $length ) ], $fg );
			} else {
				imagechar( $im, 5, $chars[ $i ][ 'x' ], $chars[ $i ][ 'y' ], $code[ $i - 5 ], $fg );
			}
		}
		$follow = imagecolorallocate( $im, 200, 0, 0 );
		imagearc( $im, $chars[ 5 ][ 'x' ] + 4, $chars[ 5 ][ 'y' ] + 8, 16, 16, 0, 360, $follow );
		for ( $i = 5; $i < 9; ++$i ) {
			imageline( $im, $chars[ $i ][ 'x' ] + 4, $chars[ $i ][ 'y' ] + 8, $chars[ $i + 1 ][ 'x' ] + 4, $chars[ $i + 1 ][ 'y' ] + 8, $follow );
		}
		$line = imagecolorallocate( $im, 255, 255, 255 );
		for ( $i = 0; $i < 5; ++$i ) {
			imageline( $im, 0, mt_rand( 0, 200 ), 150, mt_rand( 0, 200 ), $line );
		}
		$dots = imagecolorallocate( $im, 255, 255, 255 );
		for ( $i = 0; $i < 1000; ++$i ) {
			imagesetpixel( $im, mt_rand( 0, 150 ), mt_rand( 0, 200 ), $dots );
		}
		echo '<img alt="" width="150" height="200" src="data:image/gif;base64,';
	}
	ob_start();
	imagegif( $im );
	echo base64_encode( ob_get_clean() ) . '">';
	echo '</div><div class="col"><input type="hidden" name="challenge" value="' . $randid . '"><input type="text" name="captcha" size="15" autocomplete="off" required></div></div>';
}

function check_captcha( string $challenge, string $captcha_code ): bool
{
	$db = get_db_instance();
	if ( CAPTCHA_DIFFICULTY > 0 ) {
		if ( empty( $challenge ) ) {
			return false;
		}
		$code = '';
		$stmt = $db->prepare( 'SELECT code FROM captcha WHERE id=?;' );
		$stmt->execute( [ $challenge ] );
		$stmt->bindColumn( 1, $code );
		if ( ! $stmt->fetch( PDO::FETCH_BOUND ) ) {
			return false;
		}
		$time = time();
		$stmt = $db->prepare( 'DELETE FROM captcha WHERE id=? OR time < ?;' );
		$stmt->execute( [ $challenge, $time - 600 ] );
		if ( $captcha_code !== $code ) {
			if ( CAPTCHA_DIFFICULTY !== 3 || strrev( $captcha_code ) !== $code ) {
				return false;
			}
		}
	}
	return true;
}

function validate_email_list( array $targets, string &$msg = '' ): string
{
	$alias_goto = '';
	$targets = array_unique( $targets );
	foreach ( $targets as $email ) {
		$validator = new EmailValidator();
		if ( $validator->isValid( $email, new NoRFCWarningsValidation() ) ) {
			$alias_goto .= ",$email";
		} else {
			$msg .= '<div class="red" role="alert">'.sprintf(htmlspecialchars(_('Oops, the email "%s" doesn\' look like a valid email address and thus wasn\'t added to the forwarding list.')), htmlspecialchars( $email ) ) . '</div>';
		}
	}
	return ltrim( $alias_goto, ',' );
}

function check_domain_access( string &$email, string &$msg = '' ): bool
{
	$db = get_db_instance();
	$parser = new EmailParser( new EmailLexer() );
	$parser->parse( $email );
	$domain = $parser->getDomainPart();
	if ( ! $_SESSION[ 'email_admin_superadmin' ] ) {
		$stmt = $db->prepare( 'SELECT target_domain FROM alias_domain WHERE alias_domain = ? AND active=1;' );
		$stmt->execute( [ $domain ] );
		if ( $tmp = $stmt->fetch( PDO::FETCH_ASSOC ) ) {
			$domain = $tmp[ 'target_domain' ];
			$email = preg_replace( '~@[^@+]+$~iu', "@$domain", $email );
		}
		$managed_domains = [];
		$stmt = $db->prepare( 'SELECT domain FROM domain_admins WHERE username = ?;' );
		$stmt->execute( [ $_SESSION[ 'email_admin_user' ] ] );
		while ( $tmp = $stmt->fetch( PDO::FETCH_ASSOC ) ) {
			$managed_domains [] = $tmp[ 'domain' ];
		}
		if ( ! in_array( $domain, $managed_domains, true ) ) {
			$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('You are not allowed to manage this domain.')).'</div>';
			return false;
		}
		return true;
	}
	// check domain exists for superadmin
	$utf8_domain = idn_to_utf8( $domain, IDNA_NONTRANSITIONAL_TO_UNICODE );
	$ascii_domain = idn_to_ascii( $domain, IDNA_NONTRANSITIONAL_TO_ASCII );
	if ( ! is_string( $utf8_domain ) || ! is_string( $ascii_domain ) ) {
		return false;
	}
	$stmt = $db->prepare( 'SELECT domain FROM domain WHERE domain = ?;' );
	$stmt->execute( [ $utf8_domain ] );
	$existing_domain = $stmt->fetchColumn();
	if ( is_string( $existing_domain ) ) {
		return true;
	}
	$stmt = $db->prepare( 'SELECT d.domain FROM alias_domain AS ad INNER JOIN domain AS d ON d.domain = ad.target_domain WHERE ad.alias_domain IN (?, ?) AND ad.active = 1 LIMIT 1;' );
	$stmt->execute( [ $utf8_domain, $ascii_domain ] );
	$existing_domain = $stmt->fetchColumn();
	return is_string( $existing_domain );
}

function check_email_valid( string $email, string &$msg = '' ): bool
{
	$validator = new EmailValidator();
	if ( ! $validator->isValid( $email, new NoRFCWarningsValidation() ) ) {
		$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('Invalid email address.')).'</div>';
		return false;
	}
	return true;
}

function create_mailbox_identity( PDO $db, string $identityAddress, string $mailboxUsername, string &$msg = '', bool $allowOtherDomains = false ): bool
{
	$identityAddress = mb_strtolower( trim( $identityAddress ) );
	$stmt = $db->prepare( 'SELECT username, domain, active FROM mailbox WHERE username = ?;' );
	$stmt->execute( [ $mailboxUsername ] );
	$mailbox = $stmt->fetch( PDO::FETCH_ASSOC );
	if ( ! $mailbox || (int) $mailbox[ 'active' ] < 0 ) {
		$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('The mailbox does not exist or is being deleted.')).'</div>';
		return false;
	}
	$mailboxUsername = $mailbox[ 'username' ];
	$mailboxDomain = $mailbox[ 'domain' ];
	if ( ! check_email_valid( $identityAddress, $msg ) ) {
		return false;
	}
	$parser = new EmailParser( new EmailLexer() );
	$parser->parse( $identityAddress );
	$identityDomain = $parser->getDomainPart();
	if ( ! $allowOtherDomains && mb_strtolower( $identityDomain ) !== mb_strtolower( $mailboxDomain ) ) {
		$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('An identity address must use the mailbox domain.')).'</div>';
		return false;
	}
	$stmt = $db->prepare( 'SELECT domain FROM domain WHERE domain = ? AND active = 1;' );
	$stmt->execute( [ $identityDomain ] );
	$identityDomain = $stmt->fetchColumn();
	if ( ! is_string( $identityDomain ) ) {
		$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('The identity address must use an active mail domain.')).'</div>';
		return false;
	}
	$stmt = $db->prepare( 'SELECT username FROM mailbox WHERE username = ? UNION SELECT address FROM alias WHERE address = ?;' );
	$stmt->execute( [ $identityAddress, $identityAddress ] );
	if ( $stmt->fetch() ) {
		$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('This email address is already in use.')).'</div>';
		return false;
	}
	$stmt = $db->prepare( 'INSERT INTO alias (address, goto, domain, created, modified, active, enforce_tls_in, identity) VALUES (?, ?, ?, NOW(), NOW(), ?, 1, ?);' );
	$stmt->execute( [ $identityAddress, $mailboxUsername, $identityDomain, ( (int) $mailbox[ 'active' ] === 1 ? 1 : 0 ), $mailboxUsername ] );
	return true;
}

function create_clearnet_onion_identity( PDO $db, string $mailboxUsername, string &$msg = '' ): bool
{
	$stmt = $db->prepare( 'SELECT local_part, domain FROM mailbox WHERE username = ?;' );
	$stmt->execute( [ $mailboxUsername ] );
	$mailbox = $stmt->fetch( PDO::FETCH_ASSOC );
	if ( ! $mailbox ) {
		$msg .= '<div class="red" role="alert">'.htmlspecialchars(_('The mailbox does not exist.')).'</div>';
		return false;
	}
	if ( $mailbox[ 'domain' ] !== CLEARNET_SERVER ) {
		return true;
	}
	return create_mailbox_identity( $db, $mailbox[ 'local_part' ] . '@' . ONION_SERVER, $mailboxUsername, $msg, true );
}

function parse_sender_address_list( string $value ): ?array
{
	$validator = new EmailValidator();
	$addresses = [];
	foreach ( preg_split( '/\R/', $value ) as $address ) {
		$address = trim( $address );
		if ( $address === '' ) {
			continue;
		}
		if ( ! $validator->isValid( $address, new NoRFCWarningsValidation() ) ) {
			return null;
		}
		$addresses[] = mb_strtolower( $address );
	}
	return array_values( array_unique( $addresses ) );
}

function sieve_escape_string( string $value ): string
{
	return addcslashes( $value, "\\\"" );
}

function update_vacation_sieve_script( PDO $db, string $username ): void
{
	$stmt = $db->prepare( 'SELECT local_part, domain, vacation_enabled, vacation_subject, vacation_message, vacation_start, vacation_end FROM mailbox WHERE username = ?;' );
	$stmt->execute( [ $username ] );
	$mailbox = $stmt->fetch( PDO::FETCH_ASSOC );
	if ( ! $mailbox ) {
		return;
	}
	$domainDir = '/var/mail/vmail/' . basename( $mailbox[ 'domain' ] ) . '/';
	$homeDir = $domainDir . basename( $mailbox[ 'local_part' ] );
	$activeScript = $homeDir . '/.dovecot.sieve';
	$now = time();
	$start = $mailbox[ 'vacation_start' ] !== null ? strtotime( $mailbox[ 'vacation_start' ] ) : null;
	$end = $mailbox[ 'vacation_end' ] !== null ? strtotime( $mailbox[ 'vacation_end' ] ) : null;
	$isActive = (int) $mailbox[ 'vacation_enabled' ] === 1
		&& $mailbox[ 'vacation_message' ] !== ''
		&& ( $start === null || $now >= $start )
		&& ( $end === null || $now <= $end );
	$content = is_file( $activeScript ) ? (string) file_get_contents( $activeScript ) : '';
	$content = preg_replace( '/# BEGIN VACATION RESPONDER.*?# END VACATION RESPONDER\n?/s', '', $content );
	$content = trim( $content );
	if ( $isActive ) {
		foreach( [ $domainDir, $homeDir ] as $dir ) {
			if ( ! is_dir( $dir ) ) {
				mkdir( $dir, 0700, true );
				chgrp( $dir, 'vmail' );
				chown( $dir, 'vmail' );
			}
		}
		$subject = sieve_escape_string( $mailbox[ 'vacation_subject' ] !== '' ? $mailbox[ 'vacation_subject' ] : 'Out of office' );
		$message = sieve_escape_string( $mailbox[ 'vacation_message' ] );
		$block = "# BEGIN VACATION RESPONDER\nrequire [\"vacation\"];\nvacation :days 7 :subject \"$subject\" \"$message\";\n# END VACATION RESPONDER\n";
		$content = $content !== '' ? $block . "\n" . $content : $block;
	}
	if ( $content !== '' ) {
		file_put_contents( $activeScript, $content . "\n" );
		chown( $activeScript, 'vmail' );
	} else {
		@unlink( $activeScript );
	}
}

function process_vacation_sieve_queue( PDO $db ): int
{
	$stmt = $db->query( 'SELECT q.username, m.vacation_enabled, m.vacation_start, m.vacation_end FROM vacation_sieve_queue q INNER JOIN mailbox m ON m.username = q.username AND m.active = 1 WHERE q.next_check <= NOW();' );
	$processed = 0;
	while ( $row = $stmt->fetch( PDO::FETCH_ASSOC ) ) {
		update_vacation_sieve_script( $db, $row[ 'username' ] );
		$nextCheck = null;
		if ( (int) $row[ 'vacation_enabled' ] === 1 ) {
			$now = time();
			$start = $row[ 'vacation_start' ] !== null ? strtotime( $row[ 'vacation_start' ] ) : null;
			$end = $row[ 'vacation_end' ] !== null ? strtotime( $row[ 'vacation_end' ] ) : null;
			if ( $start !== null && $start > $now ) {
				$nextCheck = $start;
			} elseif ( $end !== null && $end > $now ) {
				$nextCheck = $end;
			}
		}
		if ( $nextCheck !== null ) {
			$stmt2 = $db->prepare( 'UPDATE vacation_sieve_queue SET next_check = ? WHERE username = ?;' );
			$stmt2->execute( [ date( 'Y-m-d H:i:s', $nextCheck ), $row[ 'username' ] ] );
		} else {
			$stmt2 = $db->prepare( 'DELETE FROM vacation_sieve_queue WHERE username = ?;' );
			$stmt2->execute( [ $row[ 'username' ] ] );
		}
		$processed++;
	}
	return $processed;
}

function alt_links(): void
{
	global $language;
	foreach(LANGUAGES as $lang => $data) {
		if($lang === $language){
			continue;
		}
		echo '<link rel="alternate" href="?lang='.$lang.'" hreflang="'.$lang.'" />';
		echo '<meta property="og:locale:alternate" content="'.$data['locale'].'">';
	}
}

function bytes_to_human_readable(int $bytes) : string {
	$suffix = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
	$size_class=(int) log($bytes, 1024);
	if($size_class!==0){
		return sprintf('%1.1f', $bytes / pow(1024, $size_class)) . $suffix[$size_class];
	}else{
		return $bytes . $suffix[0];
	}
}
