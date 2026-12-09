/**
 * OpenID Connect ID token validation (OIDC Core 1.0 section 3.1.3.7).
 */

import { iife } from "@sdxc/iife";
import { isStringArray } from "../guards.js";
import { decodeJWT } from "./jwt.js";

/**
 * Thrown when the ID token returned by the provider fails validation.
 */
export class IDTokenValidationError extends Error {
	override name = "IDTokenValidationError";
}

/**
 * The standard claims of an ID token. Providers can add more.
 */
export interface IDTokenClaims {
	iss: string;
	sub: string;
	aud: string | string[];
	exp: number;
	iat: number;
	nonce?: string;
	azp?: string;
	auth_time?: number;
	acr?: string;
	amr?: string[];
	[claim: string]: unknown;
}

export interface IDTokenValidationOptions {
	/** The client ID, which must be one of the audiences. */
	clientId: string;
	/** The expected issuer. When undefined the `iss` claim is not checked. */
	issuer?: string;
	/** The nonce sent in the authorization request, if any. */
	nonce?: string;
	/** Seconds of clock skew to allow when checking `exp` and `iat`. */
	clockTolerance?: number;
	/** The current time in seconds, for tests. */
	now?: number;
}

/**
 * Decode the ID token and check its claims. This doesn't verify the
 * signature: OIDC allows skipping that for an ID token received directly
 * from the token endpoint over TLS.
 */
export function validateIDTokenClaims(
	idToken: string,
	options: IDTokenValidationOptions,
): IDTokenClaims {
	let payload = iife(() => {
		try {
			return decodeJWT(idToken).payload;
		} catch (error) {
			throw new IDTokenValidationError("The ID token can't be decoded.", {
				cause: error,
			});
		}
	});

	let claims = parseIDTokenClaims(payload);

	let now = options.now ?? Math.floor(Date.now() / 1000);
	let tolerance = options.clockTolerance ?? 0;

	if (options.issuer !== undefined && claims.iss !== options.issuer) {
		fail("The ID token iss claim doesn't match the issuer.");
	}

	let audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
	if (!audiences.includes(options.clientId)) {
		fail("The ID token aud claim doesn't include the client ID.");
	}
	if (claims.azp !== undefined && claims.azp !== options.clientId) {
		fail("The ID token azp claim doesn't match the client ID.");
	}
	if (audiences.length > 1 && claims.azp === undefined) {
		fail("The ID token has several audiences but no azp claim.");
	}

	if (now - tolerance >= claims.exp) fail("The ID token has expired.");
	if (claims.iat > now + tolerance) fail("The ID token iat is in the future.");

	if (options.nonce !== undefined && claims.nonce !== options.nonce) {
		fail("The ID token nonce doesn't match the nonce sent.");
	}

	return claims;
}

/**
 * Check that a decoded ID token payload has the claims OIDC Core 1.0 section 2
 * requires, each with the type it defines. Other claims are kept as they come.
 * This checks shapes only; `validateIDTokenClaims` checks their values.
 */
export function parseIDTokenClaims(
	payload: Record<string, unknown>,
): IDTokenClaims {
	let { iss, sub, aud, exp, iat } = payload;
	if (typeof iss !== "string") fail("The ID token has no iss claim.");
	if (typeof sub !== "string") fail("The ID token has no sub claim.");
	if (typeof aud !== "string" && !isStringArray(aud)) {
		fail("The ID token has no aud claim.");
	}
	if (typeof exp !== "number") fail("The ID token has no exp claim.");
	if (typeof iat !== "number") fail("The ID token has no iat claim.");

	let claims: IDTokenClaims = { iss, sub, aud, exp, iat };
	for (let [key, value] of Object.entries(payload)) {
		switch (key) {
			case "iss":
			case "sub":
			case "aud":
			case "exp":
			case "iat":
				break;
			case "nonce":
			case "azp":
			case "acr":
				if (typeof value !== "string")
					fail(`The ID token ${key} claim is invalid.`);
				claims[key] = value;
				break;
			case "auth_time":
				if (typeof value !== "number")
					fail(`The ID token ${key} claim is invalid.`);
				claims[key] = value;
				break;
			case "amr":
				if (!isStringArray(value))
					fail(`The ID token ${key} claim is invalid.`);
				claims[key] = value;
				break;
			default:
				claims[key] = value;
		}
	}
	return claims;
}

function fail(message: string): never {
	throw new IDTokenValidationError(message);
}
