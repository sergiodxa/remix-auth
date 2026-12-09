import { JWS_ALGORITHMS } from "../lib/oauth2/jwt.js";

/** Test helper: build a compact JWT with an arbitrary (unchecked) signature. */
export function fakeJWT(
	payload: Record<string, unknown>,
	header: Record<string, unknown> = { alg: "RS256", typ: "JWT" },
) {
	return [header, payload]
		.map((part) => base64url(JSON.stringify(part)))
		.concat("c2lnbmF0dXJl")
		.join(".");
}

function base64url(value: string) {
	return btoa(value)
		.replaceAll("+", "-")
		.replaceAll("/", "_")
		.replaceAll("=", "");
}

/** Test helper: generate a key pair for a JWS algorithm and its public JWK. */
export async function generateSigningKey(alg: string, kid = alg) {
	let params = JWS_ALGORITHMS[alg]!.importParams as Record<string, unknown>;
	if (params.name === "RSASSA-PKCS1-v1_5" || params.name === "RSA-PSS") {
		params = {
			...params,
			modulusLength: 2048,
			publicExponent: new Uint8Array([1, 0, 1]),
		};
	}
	let pair = (await crypto.subtle.generateKey(
		params as unknown as AlgorithmIdentifier,
		true,
		["sign", "verify"],
	)) as CryptoKeyPair;
	let jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
	return { ...pair, jwk: { ...jwk, kid, alg, use: "sig" } };
}
