/**
 * The public keys of a provider (a JSON Web Key Set), fetched with the
 * strategy's own `fetch` and timeout.
 */

import { JWK } from "@sdxc/jwt";
import { customFetch, errors } from "jose";
import type { FetchOptions } from "./request.js";

/**
 * Thrown when the JWK Set can't be fetched or has no usable key for a JWT.
 */
export class JWKSError extends Error {
	override name = "JWKSError";
}

/** The key set `JWT.verify` picks a key from, per token. */
export type RemoteJWKSet = Awaited<ReturnType<typeof JWK.importRemote>>;

/**
 * Create a key set over a provider's `jwks_uri`. Keys are fetched on first
 * use, cached, and fetched again when a token names a key the set doesn't
 * have, so verification carries on through a key rotation.
 */
export function createRemoteJWKSet(
	uri: string | URL,
	options: FetchOptions = {},
): Promise<RemoteJWKSet> {
	let { fetch, timeout } = options;
	return JWK.importRemote(new URL(uri), {
		...(timeout === undefined ? {} : { timeoutDuration: timeout }),
		...(fetch === undefined ? {} : { [customFetch]: fetch }),
	});
}

/**
 * Turn an error from looking up a key in the JWK Set into a JWKSError, or
 * return undefined when the error is about something else.
 */
export function toJWKSError(error: unknown): JWKSError | undefined {
	if (
		error instanceof errors.JWKSNoMatchingKey ||
		error instanceof errors.JWKSMultipleMatchingKeys ||
		error instanceof errors.JWKSInvalid ||
		error instanceof errors.JWKSTimeout
	) {
		return new JWKSError(error.message, { cause: error });
	}
	return undefined;
}

/** Check whether verifying a JWT failed because its signature doesn't match. */
export function isSignatureError(error: unknown): boolean {
	return error instanceof errors.JWSSignatureVerificationFailed;
}
