<?php
/**
 * Thunderbird autoconfig generator.
 *
 * Serves /mail/config-v1.1.xml?emailaddress=user@example.com
 * Generates the XML dynamically based on the email domain.
 */
require_once __DIR__ . '/../common_config.php';
$email = $_GET[ 'emailaddress' ] ?? '';

if ( !empty( $email ) && filter_var( $email, FILTER_VALIDATE_EMAIL ) ) {
	$parts = explode( '@', $email );
  $domain = $parts[ 1 ];

  // IDN: convert to ASCII for hostnames
  if ( function_exists( 'idn_to_ascii' ) ) {
    $ascii_domain = idn_to_ascii( $domain, IDNA_NONTRANSITIONAL_TO_ASCII );
    if ( $ascii_domain !== false ) {
      $domain = $ascii_domain;
    }
  }
} else {
  $domain = CLEARNET_SERVER;
}

header( 'Content-Type: application/xml; charset=utf-8' );
header( 'Cache-Control: public, max-age=3600' );

echo '<?xml version="1.0" encoding="UTF-8"?>' . "\n";
?>
<clientConfig version="1.1">
  <emailProvider id="<?php echo htmlspecialchars( $domain, ENT_XML1 ); ?>">
    <domain><?php echo htmlspecialchars( $domain, ENT_XML1 ); ?></domain>
    <displayName><?php echo htmlspecialchars( $domain, ENT_XML1 ); ?></displayName>
    <displayShortName><?php echo htmlspecialchars( $domain, ENT_XML1 ); ?></displayShortName>
    <incomingServer type="imap">
      <hostname><?php echo htmlspecialchars( $domain, ENT_XML1 ); ?></hostname>
      <port>993</port>
      <socketType>SSL</socketType>
      <authentication>password-encrypted</authentication>
      <username>%EMAILADDRESS%</username>
    </incomingServer>
    <incomingServer type="imap">
      <hostname><?php echo htmlspecialchars( $domain, ENT_XML1 ); ?></hostname>
      <port>143</port>
      <socketType>STARTTLS</socketType>
      <authentication>password-encrypted</authentication>
      <username>%EMAILADDRESS%</username>
    </incomingServer>
    <incomingServer type="pop3">
      <hostname><?php echo htmlspecialchars( $domain, ENT_XML1 ); ?></hostname>
      <port>995</port>
      <socketType>SSL</socketType>
      <authentication>password-cleartext</authentication>
      <username>%EMAILADDRESS%</username>
    </incomingServer>
    <incomingServer type="pop3">
      <hostname><?php echo htmlspecialchars( $domain, ENT_XML1 ); ?></hostname>
      <port>110</port>
      <socketType>STARTTLS</socketType>
      <authentication>password-cleartext</authentication>
      <username>%EMAILADDRESS%</username>
    </incomingServer>
    <outgoingServer type="smtp">
      <hostname><?php echo htmlspecialchars( $domain, ENT_XML1 ); ?></hostname>
      <port>465</port>
      <socketType>SSL</socketType>
      <authentication>password-encrypted</authentication>
      <username>%EMAILADDRESS%</username>
    </outgoingServer>
    <outgoingServer type="smtp">
      <hostname><?php echo htmlspecialchars( $domain, ENT_XML1 ); ?></hostname>
      <port>587</port>
      <socketType>STARTTLS</socketType>
      <authentication>password-encrypted</authentication>
      <username>%EMAILADDRESS%</username>
    </outgoingServer>
  </emailProvider>
</clientConfig>
