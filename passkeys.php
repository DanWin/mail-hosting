<?php

use Cose\Algorithm\Manager;
use Cose\Algorithm\Signature\ECDSA\ES256;
use Cose\Algorithm\Signature\EdDSA\Ed25519;
use Cose\Algorithm\Signature\RSA\RS256;
use Cose\Algorithms;
use Webauthn\AttestationStatement\AttestationStatementSupportManager;
use Webauthn\AttestationStatement\NoneAttestationStatementSupport;
use Webauthn\AuthenticatorAssertionResponseValidator;
use Webauthn\AuthenticatorAttestationResponseValidator;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\CredentialRecord;
use Webauthn\Denormalizer\WebauthnSerializerFactory;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\PublicKeyCredentialParameters;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;

/**
 * Helper functions for passkey (WebAuthn) authentication using web-auth/webauthn-lib.
 */

function passkey_b64url_encode( string $data ): string
{
	return rtrim( strtr( base64_encode( $data ), '+/', '-_' ), '=' );
}

function passkey_b64url_decode( string $data ): string|false
{
	$remainder = strlen( $data ) % 4;
	if ( $remainder === 1 ) {
		return false;
	}
	if ( $remainder > 0 ) {
		$data .= str_repeat( '=', 4 - $remainder );
	}
	return base64_decode( strtr( $data, '-_', '+/' ), true );
}

function passkeys_rp_id(): string
{
	if ( WEBAUTHN_RP_ID !== '' ) {
		return WEBAUTHN_RP_ID;
	}
	$host = $_SERVER[ 'HTTP_HOST' ] ?? '';
	$host = preg_replace( '/:\d+$/', '', $host );
	return strtolower( $host );
}

function passkeys_origin(): string
{
	if ( WEBAUTHN_ORIGIN !== '' ) {
		return WEBAUTHN_ORIGIN;
	}
	$scheme = ( $_SERVER[ 'HTTPS' ] ?? '' ) === 'on' ? 'https' : 'http';
	$host = $_SERVER[ 'HTTP_HOST' ] ?? '';
	return "$scheme://$host";
}

function passkeys_attestation_support_manager(): AttestationStatementSupportManager
{
	return new AttestationStatementSupportManager( [ new NoneAttestationStatementSupport() ] );
}

function passkeys_ceremony_factory(): CeremonyStepManagerFactory
{
	$factory = new CeremonyStepManagerFactory();
	$algorithmManager = Manager::create()
		->add( ES256::create() )
		->add( RS256::create() )
		->add( Ed25519::create() );
	$factory->setAlgorithmManager( $algorithmManager );
	$factory->setAllowedOrigins( [ passkeys_origin() ] );
	return $factory;
}

function passkeys_serializer()
{
	return ( new WebauthnSerializerFactory( passkeys_attestation_support_manager() ) )->create();
}

/**
 * Build creation options for passkey registration and store them in the session.
 * Returns the JSON to pass to the frontend.
 */
function passkeys_register_options( string $type, string $username ): string
{
	$rp = PublicKeyCredentialRpEntity::create( 'Mail Hosting', passkeys_rp_id() );
	$user = PublicKeyCredentialUserEntity::create( $username, $username, $username );
	$challenge = random_bytes( 32 );
	$params = [
		PublicKeyCredentialParameters::createPk( Algorithms::COSE_ALGORITHM_ES256 ),
		PublicKeyCredentialParameters::createPk( Algorithms::COSE_ALGORITHM_RS256 ),
		PublicKeyCredentialParameters::createPk( Algorithms::COSE_ALGORITHM_EDDSA ),
	];
	$selection = AuthenticatorSelectionCriteria::create(
		userVerification: AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_PREFERRED,
		residentKey: AuthenticatorSelectionCriteria::RESIDENT_KEY_REQUIREMENT_PREFERRED,
	);
	$options = PublicKeyCredentialCreationOptions::create(
		rp: $rp,
		user: $user,
		challenge: $challenge,
		pubKeyCredParams: $params,
		authenticatorSelection: $selection,
		attestation: 'none',
		timeout: 60000,
	);
	$_SESSION[ 'passkey_creation_options' ] = passkeys_serializer()->serialize( $options, 'json' );
	$_SESSION[ 'passkey_type' ] = $type;
	$_SESSION[ 'passkey_username' ] = $username;
	return passkeys_serializer()->serialize( $options, 'json' );
}

/**
 * Verify the attestation response from the frontend.
 * Returns the CredentialRecord to store, or throws on failure.
 */
function passkeys_verify_registration( string $credentialJson ): CredentialRecord
{
	$optionsJson = $_SESSION[ 'passkey_creation_options' ] ?? null;
	if ( $optionsJson === null ) {
		throw new RuntimeException( 'No pending passkey registration' );
	}
	$serializer = passkeys_serializer();
	$options = $serializer->deserialize( $optionsJson, PublicKeyCredentialCreationOptions::class, 'json' );
	$credential = $serializer->deserialize( $credentialJson, PublicKeyCredential::class, 'json' );
	if ( ! $credential->response instanceof Webauthn\AuthenticatorAttestationResponse ) {
		throw new RuntimeException( 'Invalid attestation response' );
	}
	$validator = new AuthenticatorAttestationResponseValidator( passkeys_ceremony_factory()->creationCeremony() );
	$record = $validator->check( $credential->response, $options, passkeys_rp_id() );
	unset( $_SESSION[ 'passkey_creation_options' ] );
	return $record;
}

/**
 * Build request options for passkey authentication and store them in the session.
 * If $credentialIds is provided, restricts to those credentials; otherwise allows discoverable login.
 * Returns the JSON to pass to the frontend.
 */
function passkeys_auth_options( array $credentialIds = [] ): string
{
	$challenge = random_bytes( 32 );
	$allowCredentials = array_map(
		fn( string $id ) => PublicKeyCredentialDescriptor::create( 'public-key', passkey_b64url_decode( $id ) ),
		$credentialIds
	);
	$options = PublicKeyCredentialRequestOptions::create(
		challenge: $challenge,
		rpId: passkeys_rp_id(),
		allowCredentials: $allowCredentials,
		userVerification: 'preferred',
		timeout: 60000,
	);
	$_SESSION[ 'passkey_request_options' ] = passkeys_serializer()->serialize( $options, 'json' );
	return passkeys_serializer()->serialize( $options, 'json' );
}

/**
 * Verify the assertion response from the frontend against a stored credential record.
 * Returns the updated CredentialRecord (with new counter), or throws on failure.
 */
function passkeys_verify_assertion( string $credentialJson, string $storedRecordJson ): CredentialRecord
{
	$optionsJson = $_SESSION[ 'passkey_request_options' ] ?? null;
	if ( $optionsJson === null ) {
		throw new RuntimeException( 'No pending passkey authentication' );
	}
	$serializer = passkeys_serializer();
	$options = $serializer->deserialize( $optionsJson, PublicKeyCredentialRequestOptions::class, 'json' );
	$storedRecord = $serializer->deserialize( $storedRecordJson, CredentialRecord::class, 'json' );
	$credential = $serializer->deserialize( $credentialJson, PublicKeyCredential::class, 'json' );
	if ( ! $credential->response instanceof Webauthn\AuthenticatorAssertionResponse ) {
		throw new RuntimeException( 'Invalid assertion response' );
	}
	$validator = new AuthenticatorAssertionResponseValidator( passkeys_ceremony_factory()->requestCeremony() );
	$record = $validator->check(
		$storedRecord,
		$credential->response,
		$options,
		passkeys_rp_id(),
		$storedRecord->userHandle
	);
	unset( $_SESSION[ 'passkey_request_options' ] );
	return $record;
}

/**
 * Store a new passkey credential in the database.
 */
function passkeys_store_credential( PDO $db, string $type, string $username, CredentialRecord $record, string $name = '' ): void
{
	$serializer = passkeys_serializer();
	$stmt = $db->prepare( 'INSERT INTO passkeys (type, username, credential_id, credential_record, name, created_at) VALUES (?, ?, ?, ?, ?, NOW());' );
	$stmt->execute( [
		$type,
		$username,
		passkey_b64url_encode( $record->publicKeyCredentialId ),
		$serializer->serialize( $record, 'json' ),
		$name,
	] );
}

/**
 * Update the stored credential record after a successful authentication (new counter).
 */
function passkeys_update_credential( PDO $db, CredentialRecord $record ): void
{
	$serializer = passkeys_serializer();
	$stmt = $db->prepare( 'UPDATE passkeys SET credential_record = ? WHERE credential_id = ?;' );
	$stmt->execute( [ $serializer->serialize( $record, 'json' ), $record->publicKeyCredentialId ] );
}

/**
 * Get all passkey credential IDs for a given account type and username.
 */
function passkeys_get_credential_ids( PDO $db, string $type, string $username ): array
{
	$stmt = $db->prepare( 'SELECT credential_id FROM passkeys WHERE type = ? AND username = ?;' );
	$stmt->execute( [ $type, $username ] );
	return $stmt->fetchAll( PDO::FETCH_COLUMN );
}

/**
 * Get a stored credential record by credential ID and account type.
 * Returns the JSON string or null if not found.
 */
function passkeys_get_credential_record( PDO $db, string $type, string $credentialId ): ?string
{
	$stmt = $db->prepare( 'SELECT credential_record FROM passkeys WHERE type = ? AND credential_id = ?;' );
	$stmt->execute( [ $type, $credentialId ] );
	$result = $stmt->fetchColumn();
	return is_string( $result ) ? $result : null;
}

/**
 * Get all passkeys for a given account type and username.
 */
function passkeys_get_all( PDO $db, string $type, string $username ): array
{
	$stmt = $db->prepare( 'SELECT id, credential_id, name, created_at FROM passkeys WHERE type = ? AND username = ? ORDER BY created_at DESC;' );
	$stmt->execute( [ $type, $username ] );
	return $stmt->fetchAll( PDO::FETCH_ASSOC );
}

/**
 * Delete a passkey by ID, ensuring it belongs to the given account.
 */
function passkeys_delete( PDO $db, string $type, string $username, int $id ): bool
{
	$stmt = $db->prepare( 'DELETE FROM passkeys WHERE id = ? AND type = ? AND username = ?;' );
	$stmt->execute( [ $id, $type, $username ] );
	return $stmt->rowCount() > 0;
}

/**
 * Delete all passkeys for a given account (type + username).
 */
function passkeys_delete_all_for_account( PDO $db, string $type, string $username ): void
{
	$stmt = $db->prepare( 'DELETE FROM passkeys WHERE type = ? AND username = ?;' );
	$stmt->execute( [ $type, $username ] );
}

/**
 * Delete all passkeys for all mailboxes in a given domain.
 */
function passkeys_delete_all_for_domain( PDO $db, string $domain ): void
{
	$stmt = $db->prepare( 'DELETE FROM passkeys WHERE type = \'user\' AND username IN (SELECT username FROM mailbox WHERE domain = ?);' );
	$stmt->execute( [ $domain ] );
}
