/**
 * Generic OAuth 2.0 authorization-code client (with PKCE).
 *
 * Adapted from Arctic by pilcrowOnPaper (MIT). PKCE S256 uses Web Crypto
 * (`crypto.subtle`), so `createAuthorizationURLWithPKCE` is async.
 */

import { isRecord } from "../guards.js";
import {
	type Fetch,
	type FetchOptions,
	createOAuth2Request,
	encodeBasicCredentials,
	OAuth2RequestError,
	sendJSONRequest,
	sendTokenRevocationRequest,
} from "./request.js";
import type { DPoP } from "./dpop.js";
import { JWT } from "@sdxc/jwt";
import { type JWSAlgorithm, isJWSAlgorithm } from "./jws.js";
import { OAuth2Tokens, createS256CodeChallenge } from "./tokens.js";

export enum CodeChallengeMethod {
	S256 = 0,
	Plain = 1,
}

/**
 * How the client authenticates at the token, refresh and revocation
 * endpoints when it has a client secret.
 *
 * - `client_secret_basic`: send `client_id` and `client_secret` in an HTTP
 *   Basic `Authorization` header.
 * - `client_secret_post`: send `client_id` and `client_secret` in the
 *   request body.
 * - `client_secret_jwt`: send a JWT signed with the client secret (HS256)
 *   as `client_assertion` (RFC 7523).
 * - `private_key_jwt`: send a JWT signed with the client's private key as
 *   `client_assertion` (RFC 7523). No client secret is needed.
 * - `tls_client_auth` and `self_signed_tls_client_auth`: the client
 *   authenticates with a TLS client certificate (RFC 8705). Only `client_id`
 *   is sent; the certificate must be set up in the `fetch` you pass.
 *
 * @see https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1
 */
export type TokenEndpointAuthMethod =
	| "client_secret_basic"
	| "client_secret_post"
	| "client_secret_jwt"
	| "private_key_jwt"
	| "tls_client_auth"
	| "self_signed_tls_client_auth";

/**
 * A private key used to sign JWTs, with the JWS algorithm to use and the key
 * ID the provider knows it by.
 */
export interface SigningKey {
	/** A private CryptoKey, or a private JWK to import. */
	key: CryptoKey | JsonWebKey;
	/** The JWS algorithm, e.g. `RS256`, `PS256`, `ES256` or `EdDSA`. */
	alg: string;
	/** The `kid` of the public key registered with the provider. */
	kid?: string;
}

const CLIENT_ASSERTION_TYPE =
	"urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/**
 * Options for the OAuth2Client.
 */
export interface OAuth2ClientOptions extends FetchOptions {
	/**
	 * The `aud` of the JWTs used by `client_secret_jwt`. Defaults to the URL
	 * of the endpoint the request is sent to.
	 */
	clientAssertionAudience?: string;
	/** The private key used by `private_key_jwt`. */
	clientAssertionKey?: SigningKey;
	/** Send DPoP proofs to the token and PAR endpoints. */
	dpop?: DPoP;
}

/**
 * Tells the server which kind of token is being revoked or introspected, so
 * it can look it up faster (RFC 7009 section 2.1).
 */
export type TokenTypeHint = "access_token" | "refresh_token";

/**
 * The response of a token introspection request (RFC 7662 section 2.2).
 * Check `active` first: only an active token carries the other fields.
 */
export type TokenIntrospection =
	ActiveTokenIntrospection | InactiveTokenIntrospection;

/**
 * An inactive token: expired, revoked, never issued, or not one this client
 * may introspect. The provider returns nothing else about it.
 */
export interface InactiveTokenIntrospection {
	active: false;
}

/**
 * An active token and what the provider says about it. Every field but
 * `active` is optional, and providers may add their own.
 */
export interface ActiveTokenIntrospection {
	active: true;
	scope?: string;
	client_id?: string;
	username?: string;
	token_type?: string;
	exp?: number;
	iat?: number;
	nbf?: number;
	sub?: string;
	aud?: string | string[];
	iss?: string;
	jti?: string;
	[field: string]: unknown;
}

/**
 * The response of a pushed authorization request (RFC 9126 section 2.2).
 */
export interface PushedAuthorizationResponse {
	request_uri: string;
	expires_in: number;
}

/**
 * The response of a device authorization request (RFC 8628 section 3.2).
 */
export interface DeviceAuthorization {
	/** The code the client polls the token endpoint with. */
	device_code: string;
	/** The code the user types at `verification_uri`. */
	user_code: string;
	/** Where the user goes to approve the device. */
	verification_uri: string;
	/** `verification_uri` with the user code in it, e.g. for a QR code. */
	verification_uri_complete?: string;
	/** Seconds until the codes expire. */
	expires_in: number;
	/** Seconds to wait between polls, 5 if missing. */
	interval?: number;
}

export class OAuth2Client {
	clientId: string;
	private clientPassword: string | null;
	private redirectURI: string | null;
	private tokenEndpointAuthMethod: TokenEndpointAuthMethod;
	private options: OAuth2ClientOptions;

	constructor(
		clientId: string,
		clientPassword: string | null,
		redirectURI: string | null,
		tokenEndpointAuthMethod: TokenEndpointAuthMethod = "client_secret_basic",
		options: OAuth2ClientOptions = {},
	) {
		this.clientId = clientId;
		this.clientPassword = clientPassword;
		this.redirectURI = redirectURI;
		this.tokenEndpointAuthMethod = tokenEndpointAuthMethod;
		this.options = options;
	}

	private get fetch(): Fetch {
		let fetch = this.options.fetch ?? globalThis.fetch;
		let dpop = this.options.dpop;
		if (!dpop) return fetch;
		// Remember the DPoP nonces servers send back.
		return async (input, init) => {
			let response = await fetch(input, init);
			let url = input instanceof Request ? input.url : input;
			dpop.observe(url, response);
			return response;
		};
	}

	createAuthorizationURL(
		authorizationEndpoint: string,
		state: string,
		scopes: string[],
	): URL {
		let url = new URL(authorizationEndpoint);
		url.searchParams.set("response_type", "code");
		url.searchParams.set("client_id", this.clientId);
		if (this.redirectURI !== null) {
			url.searchParams.set("redirect_uri", this.redirectURI);
		}
		url.searchParams.set("state", state);
		if (scopes.length > 0) {
			url.searchParams.set("scope", scopes.join(" "));
		}
		return url;
	}

	async createAuthorizationURLWithPKCE(
		authorizationEndpoint: string,
		state: string,
		codeChallengeMethod: CodeChallengeMethod,
		codeVerifier: string,
		scopes: string[],
	): Promise<URL> {
		let url = new URL(authorizationEndpoint);
		url.searchParams.set("response_type", "code");
		url.searchParams.set("client_id", this.clientId);
		if (this.redirectURI !== null) {
			url.searchParams.set("redirect_uri", this.redirectURI);
		}
		url.searchParams.set("state", state);
		if (codeChallengeMethod === CodeChallengeMethod.S256) {
			let codeChallenge = await createS256CodeChallenge(codeVerifier);
			url.searchParams.set("code_challenge_method", "S256");
			url.searchParams.set("code_challenge", codeChallenge);
		} else if (codeChallengeMethod === CodeChallengeMethod.Plain) {
			url.searchParams.set("code_challenge_method", "plain");
			url.searchParams.set("code_challenge", codeVerifier);
		}
		if (scopes.length > 0) {
			url.searchParams.set("scope", scopes.join(" "));
		}
		return url;
	}

	async validateAuthorizationCode(
		tokenEndpoint: string,
		code: string,
		codeVerifier: string | null,
		extraParams?: URLSearchParams,
	): Promise<OAuth2Tokens> {
		let body = new URLSearchParams(extraParams);
		body.set("grant_type", "authorization_code");
		body.set("code", code);
		if (this.redirectURI !== null) {
			body.set("redirect_uri", this.redirectURI);
		}
		if (codeVerifier !== null) {
			body.set("code_verifier", codeVerifier);
		}
		return new OAuth2Tokens(
			await this.sendTokenEndpointRequest(tokenEndpoint, body, "access_token"),
		);
	}

	async refreshAccessToken(
		tokenEndpoint: string,
		refreshToken: string,
		scopes: string[],
		extraParams?: URLSearchParams,
	): Promise<OAuth2Tokens> {
		let body = new URLSearchParams(extraParams);
		body.set("grant_type", "refresh_token");
		body.set("refresh_token", refreshToken);
		if (scopes.length > 0) {
			body.set("scope", scopes.join(" "));
		}
		return new OAuth2Tokens(
			await this.sendTokenEndpointRequest(tokenEndpoint, body, "access_token"),
		);
	}

	/**
	 * Get a token for the client itself (RFC 6749 section 4.4).
	 */
	async clientCredentialsGrant(
		tokenEndpoint: string,
		scopes: string[],
		extraParams?: URLSearchParams,
	): Promise<OAuth2Tokens> {
		let body = new URLSearchParams(extraParams);
		body.set("grant_type", "client_credentials");
		if (scopes.length > 0) body.set("scope", scopes.join(" "));
		return new OAuth2Tokens(
			await this.sendTokenEndpointRequest(tokenEndpoint, body, "access_token"),
		);
	}

	/**
	 * Send a token request with any grant type and parameters, authenticated
	 * as the client. Used by the token exchange and device grants.
	 */
	async grant(
		tokenEndpoint: string,
		grantType: string,
		params: URLSearchParams,
	): Promise<OAuth2Tokens> {
		let body = new URLSearchParams(params);
		body.set("grant_type", grantType);
		return new OAuth2Tokens(
			await this.sendTokenEndpointRequest(tokenEndpoint, body, "access_token"),
		);
	}

	/**
	 * Start a device authorization (RFC 8628 section 3.1).
	 */
	async deviceAuthorization(
		deviceAuthorizationEndpoint: string,
		params: URLSearchParams,
	): Promise<DeviceAuthorization> {
		let body = new URLSearchParams(params);
		let request = await this.createAuthenticatedRequest(
			deviceAuthorizationEndpoint,
			body,
		);
		let data = await sendJSONRequest(request, this.fetch, "device_code");
		return parseDeviceAuthorization(data);
	}

	async revokeToken(
		tokenRevocationEndpoint: string,
		token: string,
		tokenTypeHint?: TokenTypeHint,
	): Promise<void> {
		let body = new URLSearchParams();
		body.set("token", token);
		if (tokenTypeHint) body.set("token_type_hint", tokenTypeHint);
		let request = await this.createAuthenticatedRequest(
			tokenRevocationEndpoint,
			body,
		);
		await sendTokenRevocationRequest(request, this.fetch);
	}

	/**
	 * Send the authorization request parameters to the server and get a
	 * `request_uri` to use instead (RFC 9126 Pushed Authorization Requests).
	 */
	async pushAuthorizationRequest(
		parEndpoint: string,
		params: URLSearchParams,
	): Promise<PushedAuthorizationResponse> {
		let body = new URLSearchParams(params);
		let data = await this.sendTokenEndpointRequest(
			parEndpoint,
			body,
			"request_uri",
		);
		if (!("request_uri" in data) || typeof data.request_uri !== "string") {
			throw new Error("Missing or invalid 'request_uri' field");
		}
		if (!("expires_in" in data) || typeof data.expires_in !== "number") {
			throw new Error("Missing or invalid 'expires_in' field");
		}
		return { request_uri: data.request_uri, expires_in: data.expires_in };
	}

	/**
	 * Ask the authorization server about a token (RFC 7662).
	 */
	async introspectToken(
		introspectionEndpoint: string,
		token: string,
		tokenTypeHint?: TokenTypeHint,
	): Promise<TokenIntrospection> {
		let body = new URLSearchParams();
		body.set("token", token);
		if (tokenTypeHint) body.set("token_type_hint", tokenTypeHint);
		let request = await this.createAuthenticatedRequest(
			introspectionEndpoint,
			body,
		);
		let data = await sendJSONRequest(request, this.fetch, "active");
		return parseTokenIntrospection(data);
	}

	/**
	 * Send a request that accepts a DPoP proof (token and PAR endpoints).
	 * When DPoP is on and the server asks for a nonce, the request is sent
	 * once more with it.
	 */
	protected async sendTokenEndpointRequest(
		endpoint: string,
		body: URLSearchParams,
		successField: string,
	): Promise<object> {
		let dpop = this.options.dpop;
		let send = async () => {
			let request = await this.createAuthenticatedRequest(
				endpoint,
				new URLSearchParams(body),
			);
			if (dpop) request.headers.set("DPoP", await dpop.proof("POST", endpoint));
			return await sendJSONRequest(request, this.fetch, successField);
		};

		try {
			return await send();
		} catch (error) {
			if (
				dpop &&
				error instanceof OAuth2RequestError &&
				error.code === "use_dpop_nonce"
			) {
				return await send();
			}
			throw error;
		}
	}

	/**
	 * Create a POST request to an endpoint of the authorization server,
	 * authenticated with the configured token endpoint auth method.
	 */
	protected async createAuthenticatedRequest(
		endpoint: string,
		body: URLSearchParams,
	): Promise<Request> {
		let method = this.tokenEndpointAuthMethod;

		if (method === "private_key_jwt") {
			let signingKey = this.options.clientAssertionKey;
			if (!signingKey) {
				throw new Error("private_key_jwt requires a clientAssertionKey.");
			}
			let { key, alg, kid } = signingKey;
			if (!isJWSAlgorithm(alg)) {
				throw new Error(`Unsupported JWS algorithm: ${alg}`);
			}
			body.set("client_id", this.clientId);
			body.set("client_assertion_type", CLIENT_ASSERTION_TYPE);
			body.set(
				"client_assertion",
				await this.createClientAssertion(endpoint, key, alg, kid),
			);
		} else if (
			method === "tls_client_auth" ||
			method === "self_signed_tls_client_auth"
		) {
			// The TLS client certificate authenticates the client.
			body.set("client_id", this.clientId);
		} else if (this.clientPassword === null) {
			// Public client: identify, don't authenticate.
			body.set("client_id", this.clientId);
		} else if (method === "client_secret_post") {
			body.set("client_id", this.clientId);
			body.set("client_secret", this.clientPassword);
		} else if (method === "client_secret_jwt") {
			body.set("client_id", this.clientId);
			body.set("client_assertion_type", CLIENT_ASSERTION_TYPE);
			body.set(
				"client_assertion",
				await this.createClientAssertion(
					endpoint,
					this.clientPassword,
					"HS256",
				),
			);
		}

		let request = createOAuth2Request(endpoint, body, this.options);

		if (this.clientPassword !== null && method === "client_secret_basic") {
			let encodedCredentials = encodeBasicCredentials(
				this.clientId,
				this.clientPassword,
			);
			request.headers.set("Authorization", `Basic ${encodedCredentials}`);
		}

		return request;
	}

	/**
	 * Create a JWT that authenticates the client (RFC 7523 section 2.2),
	 * signed with the client secret (`client_secret_jwt`) or a private key
	 * (`private_key_jwt`). Without a `kid`, a private JWK's own `kid` is used.
	 */
	protected createClientAssertion(
		endpoint: string,
		key: string | CryptoKey | JsonWebKey,
		alg: JWSAlgorithm,
		kid?: string,
	): Promise<string> {
		let now = Math.floor(Date.now() / 1000);
		let assertion = new JWT({
			iss: this.clientId,
			sub: this.clientId,
			aud: this.options.clientAssertionAudience ?? endpoint,
			jti: crypto.randomUUID(),
			iat: now,
			exp: now + 60,
		});
		return assertion.signWith(key, {
			alg,
			header: kid === undefined ? {} : { kid },
		});
	}
}

/**
 * Check an introspection response (RFC 7662 section 2.2) field by field
 * instead of trusting its shape: `active` must be a boolean, and each field
 * the spec defines must have the type it defines. Other fields are kept as
 * they come.
 */
function parseTokenIntrospection(data: object): TokenIntrospection {
	if (!("active" in data) || typeof data.active !== "boolean") {
		throw new Error("Missing or invalid 'active' field");
	}

	// An inactive token gets no other information.
	if (!data.active) return { active: false };

	let result: ActiveTokenIntrospection = { active: true };
	for (let [key, value] of Object.entries(data)) {
		switch (key) {
			case "active":
				break;
			case "scope":
			case "client_id":
			case "username":
			case "token_type":
			case "sub":
			case "iss":
			case "jti":
				if (typeof value !== "string") throw invalidField(key);
				result[key] = value;
				break;
			case "exp":
			case "iat":
			case "nbf":
				if (typeof value !== "number") throw invalidField(key);
				result[key] = value;
				break;
			case "aud":
				if (typeof value !== "string" && !isStringArray(value)) {
					throw invalidField(key);
				}
				result.aud = value;
				break;
			default:
				result[key] = value;
		}
	}
	return result;
}

function isStringArray(value: unknown): value is string[] {
	return (
		Array.isArray(value) && value.every((item) => typeof item === "string")
	);
}

function invalidField(key: string): Error {
	return new Error(`Invalid '${key}' field in the introspection response`);
}

/**
 * Check a device authorization response (RFC 8628 section 3.2) field by
 * field: the codes, `verification_uri` and `expires_in` are required, and
 * the optional fields must have their types when present.
 */
function parseDeviceAuthorization(data: object): DeviceAuthorization {
	if (!isRecord(data)) throw missingField("device_code");
	let {
		device_code: deviceCode,
		user_code: userCode,
		verification_uri: verificationURI,
		verification_uri_complete: verificationURIComplete,
		expires_in: expiresIn,
		interval,
	} = data;

	if (typeof deviceCode !== "string") throw missingField("device_code");
	if (typeof userCode !== "string") throw missingField("user_code");
	if (typeof verificationURI !== "string") {
		throw missingField("verification_uri");
	}
	if (typeof expiresIn !== "number") throw missingField("expires_in");

	let result: DeviceAuthorization = {
		device_code: deviceCode,
		user_code: userCode,
		verification_uri: verificationURI,
		expires_in: expiresIn,
	};
	if (verificationURIComplete !== undefined) {
		if (typeof verificationURIComplete !== "string") {
			throw missingField("verification_uri_complete");
		}
		result.verification_uri_complete = verificationURIComplete;
	}
	if (interval !== undefined) {
		if (typeof interval !== "number") throw missingField("interval");
		result.interval = interval;
	}
	return result;
}

function missingField(name: string): Error {
	return new Error(`Missing or invalid '${name}' field`);
}
