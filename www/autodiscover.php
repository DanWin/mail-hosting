<?php

/**
 * Microsoft Exchange Autodiscover endpoint.
 *
 * Responds to Outlook/Exchange autodiscover requests at:
 *   POST/GET /autodiscover/autodiscover.xml
 *
 * Accepts the email address either via:
 *   - POST body (XML Autodiscover request)
 *   - GET parameter ?email= or ?EmailAddress=
 *
 * If no email address is provided, the domain is derived from the
 * Host header (stripping the "autodiscover." prefix).
 */

require_once __DIR__ . '/../common_config.php';
$email = '';

// Try POST body first (standard Autodiscover request)
if ( $_SERVER[ 'REQUEST_METHOD' ] === 'POST' ) {
	$body = file_get_contents( 'php://input' );
	if ( $body !== false && $body !== '' ) {
		// Extract email address from XML using regex (simple, avoids XXE)
		if ( preg_match( '/<EMailAddress>([^<]+)<\/EMailAddress>/i', $body, $matches ) ) {
			$email = trim( $matches[ 1 ] );
		}
	}
}

// Fall back to GET parameters
if ( $email === '' ) {
	$email = $_GET[ 'email' ] ?? $_GET[ 'EmailAddress' ] ?? $_GET[ 'emailaddress' ] ?? '';
}

if ( !empty( $email ) && filter_var( $email, FILTER_VALIDATE_EMAIL ) ) {
	$parts = explode( '@', $email );
	$domain = $parts[ 1 ];
	$local_part = $parts[ 0 ];
} else {
	$domain = CLEARNET_SERVER;
	$local_part = '';
}

// IDN: convert to ASCII for hostnames
if ( function_exists( 'idn_to_ascii' ) ) {
	$ascii_domain = idn_to_ascii( $domain, IDNA_NONTRANSITIONAL_TO_ASCII );
	if ( $ascii_domain !== false ) {
		$domain = $ascii_domain;
	}
}

header( 'Content-Type: application/xml; charset=utf-8' );
header( 'Cache-Control: no-store, no-cache, must-revalidate' );

echo '<?xml version="1.0" encoding="utf-8"?>' . "\n";
?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006">
  <Response>
    <User>
      <DisplayName><?php echo htmlspecialchars( $local_part, ENT_XML1 ); ?></DisplayName>
    </User>
    <Account>
      <AccountType>email</AccountType>
      <Action>settings</Action>
      <Protocol>
        <Type>IMAP</Type>
        <Server><?php echo htmlspecialchars( $domain, ENT_XML1 ); ?></Server>
        <Port>993</Port>
        <Domain><?php echo htmlspecialchars( $domain, ENT_XML1 ); ?></Domain>
        <SSL>on</SSL>
        <Encryption>SSL</Encryption>
        <Authentication>PlainText</Authentication>
        <AuthRequired>on</AuthRequired>
        <SPA>off</SPA>
      </Protocol>
      <Protocol>
        <Type>IMAP</Type>
        <Server><?php echo htmlspecialchars( $domain, ENT_XML1 ); ?></Server>
        <Port>143</Port>
        <Domain><?php echo htmlspecialchars( $domain, ENT_XML1 ); ?></Domain>
        <SSL>off</SSL>
        <Encryption>TLS</Encryption>
        <Authentication>PlainText</Authentication>
        <AuthRequired>on</AuthRequired>
        <SPA>off</SPA>
      </Protocol>
      <Protocol>
        <Type>POP3</Type>
        <Server><?php echo htmlspecialchars( $domain, ENT_XML1 ); ?></Server>
        <Port>995</Port>
        <Domain><?php echo htmlspecialchars( $domain, ENT_XML1 ); ?></Domain>
        <SSL>on</SSL>
        <Encryption>SSL</Encryption>
        <Authentication>PlainText</Authentication>
        <AuthRequired>on</AuthRequired>
        <SPA>off</SPA>
      </Protocol>
      <Protocol>
        <Type>POP3</Type>
        <Server><?php echo htmlspecialchars( $domain, ENT_XML1 ); ?></Server>
        <Port>110</Port>
        <Domain><?php echo htmlspecialchars( $domain, ENT_XML1 ); ?></Domain>
        <SSL>off</SSL>
        <Encryption>TLS</Encryption>
        <Authentication>PlainText</Authentication>
        <AuthRequired>on</AuthRequired>
        <SPA>off</SPA>
      </Protocol>
      <Protocol>
        <Type>SMTP</Type>
        <Server><?php echo htmlspecialchars( $domain, ENT_XML1 ); ?></Server>
        <Port>587</Port>
        <Domain><?php echo htmlspecialchars( $domain, ENT_XML1 ); ?></Domain>
        <SSL>off</SSL>
        <Encryption>TLS</Encryption>
        <Authentication>PlainText</Authentication>
        <AuthRequired>on</AuthRequired>
        <SPA>off</SPA>
        <UsePOPAuth>on</UsePOPAuth>
      </Protocol>
      <Protocol>
        <Type>SMTP</Type>
        <Server><?php echo htmlspecialchars( $domain, ENT_XML1 ); ?></Server>
        <Port>465</Port>
        <Domain><?php echo htmlspecialchars( $domain, ENT_XML1 ); ?></Domain>
        <SSL>on</SSL>
        <Encryption>SSL</Encryption>
        <Authentication>PlainText</Authentication>
        <AuthRequired>on</AuthRequired>
        <SPA>off</SPA>
        <UsePOPAuth>on</UsePOPAuth>
      </Protocol>
    </Account>
  </Response>
</Autodiscover>
