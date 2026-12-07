// Passkey registration and login, for the handlers in main.go.
// Copy this whole file into your app, change the URLs below to suit, and import register, login and signalUser
// from it as a module.

// The URLs of the handlers on your server, change these to match your routes
const registerStartURL = "/register/start";
const registerCheckURL = "/register/check";
const loginStartURL = "/login/start";
const loginCheckURL = "/login/check";

// register makes a new passkey. A new user gives a name; a user logged in adds another passkey.
export async function register(name) {
  const options = await post(registerStartURL, { name });
  const credential = await navigator.credentials.create({
    publicKey: creationOptions(options.publicKey),
  });
  return post(registerCheckURL, credentialJSON(credential));
}

// login asks the device for a passkey for this site, and the user chooses which.
export async function login() {
  const options = await post(loginStartURL);
  const credential = await navigator.credentials.get({
    publicKey: requestOptions(options.publicKey),
  });
  try {
    return await post(loginCheckURL, credentialJSON(credential));
  } catch (err) {
    // The server no longer knows this passkey, so ask the device to forget it
    if (err.reply && err.reply.unknownPasskey && PublicKeyCredential.signalUnknownCredential) {
      await PublicKeyCredential.signalUnknownCredential({
        rpId: options.publicKey.rpId,
        credentialId: credential.id,
      }).catch(() => {});
    }
    throw err;
  }
}

// signalUser tells the device the user's current name and which of their passkeys the server still accepts,
// so that it can relabel them and hide any deleted here. Call it after each login, and when the user changes
// their name or deletes a passkey. Browsers without these signals skip it.
export async function signalUser(user) {
  if (PublicKeyCredential.signalCurrentUserDetails) {
    await PublicKeyCredential.signalCurrentUserDetails({
      rpId: user.rpId,
      userId: user.userId,
      name: user.name,
      displayName: user.displayName,
    }).catch(() => {});
  }
  if (PublicKeyCredential.signalAllAcceptedCredentials) {
    await PublicKeyCredential.signalAllAcceptedCredentials({
      rpId: user.rpId,
      userId: user.userId,
      allAcceptedCredentialIds: user.passkeyIds,
    }).catch(() => {});
  }
}

// post sends json and returns the json reply, throwing the error the server sent, with its reply attached.
async function post(url, body) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const reply = await response.json();
  if (!response.ok) {
    throw Object.assign(new Error(reply.error || response.statusText), { reply });
  }
  return reply;
}

// creationOptions turns the options for a new passkey from json into what navigator.credentials.create
// accepts, decoding the challenge, user id and the ids of passkeys the user already has.
function creationOptions(options) {
  if (PublicKeyCredential.parseCreationOptionsFromJSON) {
    return PublicKeyCredential.parseCreationOptionsFromJSON(options);
  }
  return {
    ...options,
    challenge: fromBase64url(options.challenge),
    user: { ...options.user, id: fromBase64url(options.user.id) },
    excludeCredentials: (options.excludeCredentials || []).map((c) => ({ ...c, id: fromBase64url(c.id) })),
  };
}

// requestOptions turns the options for a login from json into what navigator.credentials.get accepts,
// decoding the challenge.
function requestOptions(options) {
  if (PublicKeyCredential.parseRequestOptionsFromJSON) {
    return PublicKeyCredential.parseRequestOptionsFromJSON(options);
  }
  return { ...options, challenge: fromBase64url(options.challenge) };
}

// credentialJSON turns the answer from the device into json for the server, encoding its binary values.
// It handles both a new passkey (with an attestation) and a login (with a signature).
function credentialJSON(credential) {
  if (credential.toJSON) {
    return credential.toJSON();
  }
  const r = credential.response;
  const response = { clientDataJSON: toBase64url(r.clientDataJSON) };
  if (r.attestationObject) {
    response.attestationObject = toBase64url(r.attestationObject);
    response.transports = r.getTransports ? r.getTransports() : [];
  } else {
    response.authenticatorData = toBase64url(r.authenticatorData);
    response.signature = toBase64url(r.signature);
    response.userHandle = r.userHandle ? toBase64url(r.userHandle) : null;
  }
  return { id: credential.id, rawId: toBase64url(credential.rawId), type: credential.type, response };
}


// The server sends binary values as base64url text. Newer browsers convert them with their own helpers;
// the fallbacks below do the same for older ones.

// fromBase64url decodes base64url text, with or without padding, into an ArrayBuffer.
function fromBase64url(text) {
  const base64 = text.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(base64), (c) => c.charCodeAt(0)).buffer;
}

// toBase64url encodes an ArrayBuffer as base64url text without padding, as the server expects.
function toBase64url(buffer) {
  const text = String.fromCharCode(...new Uint8Array(buffer));
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
