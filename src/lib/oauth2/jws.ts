/**
 * The JWS algorithms remix-auth signs and verifies with, as `@sdxc/jwt`
 * names them, plus the `EdDSA` name providers still use for Ed25519.
 */

import * as Algorithm from "@sdxc/jwt/algorithm";

export type JWSAlgorithm = (typeof Algorithm)[keyof typeof Algorithm] | "EdDSA";

const JWS_ALGORITHMS: readonly string[] = [
	...Object.values(Algorithm),
	"EdDSA",
];

/** Check that `alg` is a JWS algorithm remix-auth supports. `none` never is. */
export function isJWSAlgorithm(alg: unknown): alg is JWSAlgorithm {
	return typeof alg === "string" && JWS_ALGORITHMS.includes(alg);
}

/** Check that `alg` is keyed by a shared secret (HMAC) rather than a key pair. */
export function isHMACAlgorithm(alg: JWSAlgorithm): boolean {
	return alg.startsWith("HS");
}
