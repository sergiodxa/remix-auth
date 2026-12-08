import { JWT } from "@sdxc/jwt";
import { isJWSAlgorithm } from "../lib/oauth2/jws.js";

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

const RSA = { modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) };

/** Web Crypto parameters to generate a key pair for each JWS algorithm. */
const KEY_PARAMS: Record<
	string,
	AlgorithmIdentifier | RsaHashedKeyGenParams | EcKeyGenParams
> = {
	RS256: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256", ...RSA },
	RS384: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-384", ...RSA },
	RS512: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-512", ...RSA },
	PS256: { name: "RSA-PSS", hash: "SHA-256", ...RSA },
	PS384: { name: "RSA-PSS", hash: "SHA-384", ...RSA },
	PS512: { name: "RSA-PSS", hash: "SHA-512", ...RSA },
	ES256: { name: "ECDSA", namedCurve: "P-256" },
	ES384: { name: "ECDSA", namedCurve: "P-384" },
	ES512: { name: "ECDSA", namedCurve: "P-521" },
	EdDSA: { name: "Ed25519" },
	Ed25519: { name: "Ed25519" },
};

/** Test helper: generate a key pair for a JWS algorithm and its public JWK. */
export async function generateSigningKey(alg: string, kid = alg) {
	let params = KEY_PARAMS[alg];
	if (!params) throw new Error(`No test key parameters for ${alg}`);
	let pair = (await crypto.subtle.generateKey(params, true, [
		"sign",
		"verify",
	])) as CryptoKeyPair;
	let jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
	return { ...pair, jwk: { ...jwk, kid, alg, use: "sig" } };
}

/** Test helper: sign a JWT with a key or secret. */
export function signJWT(
	payload: Record<string, unknown>,
	key: CryptoKey | string,
	alg: string,
	header: Record<string, unknown> = {},
) {
	if (!isJWSAlgorithm(alg))
		throw new Error(`Unsupported JWS algorithm: ${alg}`);
	return new JWT(payload).signWith(key, { alg, header });
}

/** Test helper: read the header and claims of a JWT without verifying it. */
export function decodeJWT(token: string) {
	let jwt = JWT.decode(token);
	return { header: jwt.protectedHeader ?? {}, payload: jwt.payload };
}

/**
 * Test helper: check a JWT's signature with a public key (a CryptoKey or a
 * JWK) or an HMAC secret.
 */
export async function verifyJWT(
	token: string,
	key: CryptoKey | JsonWebKey | string,
): Promise<boolean> {
	let { alg, kid } = decodeJWT(token).header;
	if (!isJWSAlgorithm(alg)) return false;
	let keys =
		typeof key === "string"
			? key
			: [
					{
						jwk: {
							...(key instanceof CryptoKey
								? await crypto.subtle.exportKey("jwk", key)
								: key),
							alg,
							...(kid === undefined ? {} : { kid }),
						},
					},
				];
	try {
		await JWT.verify(token, keys, { algorithms: [alg] });
		return true;
	} catch {
		return false;
	}
}
