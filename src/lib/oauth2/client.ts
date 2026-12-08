/**
 * Generic OAuth 2.0 authorization-code client (with PKCE).
 *
 * Adapted from Arctic by pilcrowOnPaper (MIT). PKCE S256 uses Web Crypto
 * (`crypto.subtle`), so `createAuthorizationURLWithPKCE` is async.
 */

import {
	type FetchOptions,
	createOAuth2Request,
	encodeBasicCredentials,
	sendJSONRequest,
	sendTokenRequest,
	sendTokenRevocationRequest,
} from "./request.js";
import { createS256CodeChallenge, type OAuth2Tokens } from "./tokens.js";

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
 *
 * @see https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1
 */
export type TokenEndpointAuthMethod =
	"client_secret_basic" | "client_secret_post";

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

export class OAuth2Client {
	clientId: string;
	private clientPassword: string | null;
	private redirectURI: string | null;
	private tokenEndpointAuthMethod: TokenEndpointAuthMethod;
	private fetchOptions: FetchOptions;

	constructor(
		clientId: string,
		clientPassword: string | null,
		redirectURI: string | null,
		tokenEndpointAuthMethod: TokenEndpointAuthMethod = "client_secret_basic",
		fetchOptions: FetchOptions = {},
	) {
		this.clientId = clientId;
		this.clientPassword = clientPassword;
		this.redirectURI = redirectURI;
		this.tokenEndpointAuthMethod = tokenEndpointAuthMethod;
		this.fetchOptions = fetchOptions;
	}

	private get fetch(): typeof fetch {
		return this.fetchOptions.fetch ?? fetch;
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
		this.setClientCredentialsInBody(body);
		let request = createOAuth2Request(tokenEndpoint, body, this.fetchOptions);
		this.setClientCredentialsInHeader(request);
		return await sendTokenRequest(request, this.fetch);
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
		this.setClientCredentialsInBody(body);
		if (scopes.length > 0) {
			body.set("scope", scopes.join(" "));
		}
		let request = createOAuth2Request(tokenEndpoint, body, this.fetchOptions);
		this.setClientCredentialsInHeader(request);
		return await sendTokenRequest(request, this.fetch);
	}

	async revokeToken(
		tokenRevocationEndpoint: string,
		token: string,
		tokenTypeHint?: TokenTypeHint,
	): Promise<void> {
		let body = new URLSearchParams();
		body.set("token", token);
		if (tokenTypeHint) body.set("token_type_hint", tokenTypeHint);
		this.setClientCredentialsInBody(body);
		let request = createOAuth2Request(
			tokenRevocationEndpoint,
			body,
			this.fetchOptions,
		);
		this.setClientCredentialsInHeader(request);
		await sendTokenRevocationRequest(request, this.fetch);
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
		this.setClientCredentialsInBody(body);
		let request = createOAuth2Request(
			introspectionEndpoint,
			body,
			this.fetchOptions,
		);
		this.setClientCredentialsInHeader(request);
		let data = await sendJSONRequest(request, this.fetch, "active");
		return parseTokenIntrospection(data);
	}

	private setClientCredentialsInBody(body: URLSearchParams): void {
		if (this.clientPassword === null) {
			body.set("client_id", this.clientId);
		} else if (this.tokenEndpointAuthMethod === "client_secret_post") {
			body.set("client_id", this.clientId);
			body.set("client_secret", this.clientPassword);
		}
	}

	private setClientCredentialsInHeader(request: Request): void {
		if (this.clientPassword === null) return;
		if (this.tokenEndpointAuthMethod !== "client_secret_basic") return;
		let encodedCredentials = encodeBasicCredentials(
			this.clientId,
			this.clientPassword,
		);
		request.headers.set("Authorization", `Basic ${encodedCredentials}`);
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
