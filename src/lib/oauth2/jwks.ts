/**
 * Fetch and cache the public keys of a provider (a JSON Web Key Set).
 */

import { isRecord } from "../guards.js";
import { importJWK, jwsAlgorithm } from "./jwt.js";
import { type FetchOptions, createTimeoutSignal } from "./request.js";

/**
 * Thrown when no usable key for a JWT can be found in the JWK Set.
 */
export class JWKSError extends Error {
	override name = "JWKSError";
}

interface JWK extends JsonWebKey {
	kid?: string;
	use?: string;
}

/** Don't refetch the JWK Set more often than this, in milliseconds. */
const REFETCH_INTERVAL = 60_000;

export class RemoteJWKSet {
	private keys: JWK[] | undefined;
	private fetchedAt = 0;
	private pending: Promise<JWK[]> | undefined;

	constructor(
		private uri: string,
		private options: FetchOptions = {},
	) {}

	/**
	 * Find the key that signed a JWT with this header. When no key matches,
	 * the set is fetched again (at most once a minute) in case the provider
	 * rotated its keys.
	 */
	async getKey(header: Record<string, unknown>): Promise<CryptoKey> {
		let alg = header.alg;
		if (typeof alg !== "string") {
			throw new JWKSError("The JWT header has no alg.");
		}
		let kid = typeof header.kid === "string" ? header.kid : undefined;

		let jwk = this.find(await this.load(), alg, kid);
		if (!jwk && Date.now() - this.fetchedAt >= REFETCH_INTERVAL) {
			jwk = this.find(await this.load(true), alg, kid);
		}

		if (!jwk) {
			throw new JWKSError(
				kid
					? `No key with kid "${kid}" for ${alg} in the JWK Set.`
					: `No single key for ${alg} in the JWK Set.`,
			);
		}

		return await importJWK(jwk, alg);
	}

	private find(keys: JWK[], alg: string, kid?: string) {
		let { kty } = jwsAlgorithm(alg);
		let candidates = keys.filter((key) => {
			if (key.kty !== kty) return false;
			if (key.use !== undefined && key.use !== "sig") return false;
			if (key.alg !== undefined && key.alg !== alg) return false;
			if (kid !== undefined && key.kid !== kid) return false;
			return true;
		});
		// Without a kid, only use a key when there's no doubt which one it is.
		if (kid === undefined && candidates.length !== 1) return undefined;
		return candidates[0];
	}

	private async load(force = false): Promise<JWK[]> {
		if (this.keys && !force) return this.keys;
		this.pending ??= this.fetch().finally(() => {
			this.pending = undefined;
		});
		return await this.pending;
	}

	private async fetch(): Promise<JWK[]> {
		let fetch = this.options.fetch ?? globalThis.fetch;
		let response = await fetch(this.uri, {
			headers: { Accept: "application/json" },
			signal: createTimeoutSignal(this.options.timeout),
		});
		if (!response.ok) {
			throw new JWKSError(`Failed to fetch the JWK Set from ${this.uri}`);
		}
		let body: unknown = await response.json();
		if (!isRecord(body) || !Array.isArray(body.keys)) {
			throw new JWKSError("The JWK Set has no keys array.");
		}
		// RFC 7517 section 5: skip keys that can't be read instead of failing
		// the whole set.
		this.keys = body.keys.filter(isJWK);
		this.fetchedAt = Date.now();
		return this.keys;
	}
}

/**
 * A JWK this module can match on: an object with a `kty`, and `kid`, `use`
 * and `alg` as strings when present. `importJWK` checks the rest.
 */
function isJWK(value: unknown): value is JWK {
	if (!isRecord(value) || typeof value.kty !== "string") return false;
	for (let member of ["kid", "use", "alg"]) {
		let field = value[member];
		if (field !== undefined && typeof field !== "string") return false;
	}
	return true;
}
