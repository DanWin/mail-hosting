// Passkey (WebAuthn) helper functions and auto-initialization for the browser.
// Provides base64url <-> ArrayBuffer conversion, credential (de)serialization,
// and event listener setup for passkey login/registration buttons.
// Configure via data attributes on the forms:
//   <form id="passkey-login-form" data-passkey-url="manage_account.php">
//   <form id="passkey-register-form" data-passkey-url="manage_account.php">

function passkeyBufToB64url(buf) {
	const bytes = new Uint8Array(buf);
	let binary = '';
	for (let i = 0; i < bytes.byteLength; i++) {
		binary += String.fromCharCode(bytes[i]);
	}
	return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

function passkeyB64urlToBuf(b64url) {
	let b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
	while (b64.length % 4 !== 0) {
		b64 += '=';
	}
	const binary = atob(b64);
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) {
		bytes[i] = binary.charCodeAt(i);
	}
	return bytes.buffer;
}

// Convert creation options JSON to the format expected by navigator.credentials.create()
function passkeyCreationOptionsToPublicKey(options) {
	return {
		...options,
		challenge: passkeyB64urlToBuf(options.challenge),
		user: {
			...options.user,
			id: passkeyB64urlToBuf(options.user.id),
		},
		excludeCredentials: (options.excludeCredentials || []).map(c => ({
			...c,
			id: passkeyB64urlToBuf(c.id),
		})),
	};
}

// Convert request options JSON to the format expected by navigator.credentials.get()
function passkeyRequestOptionsToPublicKey(options) {
	return {
		...options,
		challenge: passkeyB64urlToBuf(options.challenge),
		allowCredentials: (options.allowCredentials || []).map(c => ({
			...c,
			id: passkeyB64urlToBuf(c.id),
		})),
	};
}

// Serialize a credential created by navigator.credentials.create() to JSON
function passkeyCredentialToJson(credential) {
	const json = {
		id: credential.id,
		rawId: passkeyBufToB64url(credential.rawId),
		type: credential.type,
		response: {
			clientDataJSON: passkeyBufToB64url(credential.response.clientDataJSON),
			attestationObject: passkeyBufToB64url(credential.response.attestationObject),
		},
	};
	if (credential.response.getTransports) {
		json.response.transports = credential.response.getTransports();
	}
	return json;
}

// Serialize a credential received by navigator.credentials.get() to JSON
function passkeyAssertionToJson(credential) {
	return {
		id: credential.id,
		rawId: passkeyBufToB64url(credential.rawId),
		type: credential.type,
		response: {
			clientDataJSON: passkeyBufToB64url(credential.response.clientDataJSON),
			authenticatorData: passkeyBufToB64url(credential.response.authenticatorData),
			signature: passkeyBufToB64url(credential.response.signature),
			userHandle: credential.response.userHandle ? passkeyBufToB64url(credential.response.userHandle) : null,
		},
	};
}

// ---------------------------------------------------------------------------
// Auto-initialization
// ---------------------------------------------------------------------------

function passkeyInitLogin() {
	const btn = document.getElementById('passkey-login-btn');
	if (!btn) return;
	const form = document.getElementById('passkey-login-form');
	const url = form ? form.dataset.passkeyUrl : window.location.pathname.split('/').pop();
	btn.addEventListener('click', async function() {
		btn.disabled = true;
		try {
			const userField = document.getElementById('user');
			const username = userField ? userField.value : '';
			const csrf = document.querySelector('input[name="csrf_token"]').value;
			const optionsRes = await fetch(url, {
				method: 'POST',
				headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
				body: 'csrf_token=' + encodeURIComponent(csrf) + '&action=passkey_auth_options&user=' + encodeURIComponent(username),
			});
			const options = await optionsRes.json();
			if (options.error) throw new Error(options.error);
			const credential = await navigator.credentials.get({
				publicKey: passkeyRequestOptionsToPublicKey(options),
			});
			const json = passkeyAssertionToJson(credential);
			await fetch(url, {
				method: 'POST',
				headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
				body: 'csrf_token=' + encodeURIComponent(csrf) + '&action=passkey_login&credential=' + encodeURIComponent(JSON.stringify(json)),
			});
			window.location.reload();
		} catch (err) {
			alert(err.message || err);
			btn.disabled = false;
		}
	});
}

function passkeyInitRegister() {
	const btn = document.getElementById('passkey-register-btn');
	if (!btn) return;
	const form = document.getElementById('passkey-register-form');
	const url = form ? form.dataset.passkeyUrl : window.location.pathname.split('/').pop();
	btn.addEventListener('click', async function() {
		btn.disabled = true;
		try {
			const csrf = document.querySelector('#passkey-register-form input[name="csrf_token"]').value;
			const name = document.getElementById('passkey_name').value;
			const optionsRes = await fetch(url, {
				method: 'POST',
				headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
				body: 'csrf_token=' + encodeURIComponent(csrf) + '&action=passkey_register_options',
			});
			const options = await optionsRes.json();
			if (options.error) throw new Error(options.error);
			const credential = await navigator.credentials.create({
				publicKey: passkeyCreationOptionsToPublicKey(options),
			});
			const json = passkeyCredentialToJson(credential);
			await fetch(url, {
				method: 'POST',
				headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
				body: 'csrf_token=' + encodeURIComponent(csrf) + '&action=passkey_register&passkey_name=' + encodeURIComponent(name) + '&credential=' + encodeURIComponent(JSON.stringify(json)),
			});
			window.location.reload();
		} catch (err) {
			alert(err.message || err);
			btn.disabled = false;
		}
	});
}

document.addEventListener('DOMContentLoaded', function() {
	passkeyInitLogin();
	passkeyInitRegister();
	// Prevent form submission (buttons are type="button", but Enter key could submit)
	for (const id of ['passkey-login-form', 'passkey-register-form']) {
		const form = document.getElementById(id);
		if (form) {
			form.addEventListener('submit', function(e) {
				e.preventDefault();
			});
		}
	}
});
