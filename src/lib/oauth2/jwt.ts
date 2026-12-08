/**
 * Minimal JSON Web Token helpers built on Web Crypto.
 */

import { iife } from "@sdxc/iife";
import { isRecord } from "../guards.js";
import { encodeBase64urlNoPadding } from "./encoding.js";

/**
 * Thrown when a JWT can't be decoded.
 */
export class JWTDecodeError extends Error {
	override name = "JWTDecodeError";
}

export interface DecodedJWT {
	header: Record<string, unknown>;
	payload: Record<string, unknown>;
	/** The bytes that were signed, `<header>.<payload>`. */
	signingInput: Uint8Array<ArrayBuffer>;
	signature: Uint8Array<ArrayBuffer>;
}

/**
 * Decode a compact JWS without checking its signature.
 */
export function decodeJWT(token: string): DecodedJWT {
	let [header, payload, signature, ...rest] = token.split(".");
	if (
		header === undefined ||
		payload === undefined ||
		signature === undefined ||
		rest.length > 0
	) {
		throw new JWTDecodeError("Invalid JWT format.");
	}

	return {
		header: decodeJSONPart(header, "header"),
		payload: decodeJSONPart(payload, "payload"),
		signingInput: new TextEncoder().encode(`${header}.${payload}`),
		signature: decodeBase64url(signature),
	};
}

function decodeJSONPart(part: string, name: string) {
	let value: unknown = iife(() => {
		try {
			return JSON.parse(new TextDecoder().decode(decodeBase64url(part)));
		} catch {
			throw new JWTDecodeError(`Invalid JWT ${name}.`);
		}
	});
	if (!isRecord(value)) throw new JWTDecodeError(`Invalid JWT ${name}.`);
	return value;
}

export function decodeBase64url(value: string): Uint8Array<ArrayBuffer> {
	if (!/^[A-Za-z0-9_-]*$/.test(value)) {
		throw new JWTDecodeError("Invalid base64url value.");
	}
	let base64 = value.replaceAll("-", "+").replaceAll("_", "/");
	base64 += "=".repeat((4 - (base64.length % 4)) % 4);
	let binary = atob(base64);
	let bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
	return bytes;
}

type JWSAlgorithm = {
	/** Parameters for crypto.subtle.importKey. */
	importParams:
		| RsaHashedImportParams
		| EcKeyImportParams
		| HmacImportParams
		| AlgorithmIdentifier;
	/** Parameters for crypto.subtle.verify and crypto.subtle.sign. */
	signParams: AlgorithmIdentifier | RsaPssParams | EcdsaParams;
	/** The JWK key type for this algorithm. */
	kty: "RSA" | "EC" | "OKP" | "oct";
};

/**
 * The JWS algorithms supported, and how to use them with Web Crypto.
 */
export const JWS_ALGORITHMS: Record<string, JWSAlgorithm> = {
	RS256: rsa("RSASSA-PKCS1-v1_5", "SHA-256"),
	RS384: rsa("RSASSA-PKCS1-v1_5", "SHA-384"),
	RS512: rsa("RSASSA-PKCS1-v1_5", "SHA-512"),
	PS256: {
		...rsa("RSA-PSS", "SHA-256"),
		signParams: { name: "RSA-PSS", saltLength: 32 },
	},
	PS384: {
		...rsa("RSA-PSS", "SHA-384"),
		signParams: { name: "RSA-PSS", saltLength: 48 },
	},
	PS512: {
		...rsa("RSA-PSS", "SHA-512"),
		signParams: { name: "RSA-PSS", saltLength: 64 },
	},
	ES256: ec("P-256", "SHA-256"),
	ES384: ec("P-384", "SHA-384"),
	ES512: ec("P-521", "SHA-512"),
	EdDSA: {
		importParams: { name: "Ed25519" },
		signParams: { name: "Ed25519" },
		kty: "OKP",
	},
	Ed25519: {
		importParams: { name: "Ed25519" },
		signParams: { name: "Ed25519" },
		kty: "OKP",
	},
	HS256: hmac("SHA-256"),
	HS384: hmac("SHA-384"),
	HS512: hmac("SHA-512"),
};

function rsa(name: string, hash: string): JWSAlgorithm {
	return { importParams: { name, hash }, signParams: { name }, kty: "RSA" };
}

function ec(namedCurve: string, hash: string): JWSAlgorithm {
	return {
		importParams: { name: "ECDSA", namedCurve },
		signParams: { name: "ECDSA", hash },
		kty: "EC",
	};
}

function hmac(hash: string): JWSAlgorithm {
	return {
		importParams: { name: "HMAC", hash },
		signParams: { name: "HMAC" },
		kty: "oct",
	};
}

/**
 * Get the Web Crypto parameters for a JWS algorithm, or throw if it's not
 * supported. `none` is never supported.
 */
export function jwsAlgorithm(alg: unknown): JWSAlgorithm {
	let algorithm =
		typeof alg === "string" && Object.hasOwn(JWS_ALGORITHMS, alg)
			? JWS_ALGORITHMS[alg]
			: undefined;
	if (algorithm === undefined) {
		throw new JWTDecodeError(`Unsupported JWS algorithm: ${String(alg)}`);
	}
	return algorithm;
}

/**
 * Import a public JWK to verify signatures made with `alg`.
 */
export function importJWK(jwk: JsonWebKey, alg: string): Promise<CryptoKey> {
	return crypto.subtle.importKey(
		"jwk",
		jwk,
		jwsAlgorithm(alg).importParams,
		false,
		["verify"],
	);
}

/**
 * Import a shared secret to verify HMAC signatures made with `alg`.
 */
export function importHMACSecret(
	secret: string,
	alg: string,
	usage: "sign" | "verify" = "verify",
): Promise<CryptoKey> {
	return crypto.subtle.importKey(
		"raw",
		new TextEncoder().encode(secret),
		jwsAlgorithm(alg).importParams,
		false,
		[usage],
	);
}

/**
 * Check the signature of a decoded JWT with `key`.
 */
export function verifyJWTSignature(
	jwt: DecodedJWT,
	key: CryptoKey,
): Promise<boolean> {
	let { signParams } = jwsAlgorithm(jwt.header.alg);
	return crypto.subtle.verify(signParams, key, jwt.signature, jwt.signingInput);
}

/**
 * Create a compact JWS signed with `key` using `alg`.
 */
export async function signJWT(
	payload: Record<string, unknown>,
	key: CryptoKey,
	alg: string,
	header: Record<string, unknown> = {},
): Promise<string> {
	let { signParams } = jwsAlgorithm(alg);
	let encoder = new TextEncoder();
	let encodedHeader = encodeBase64urlNoPadding(
		encoder.encode(JSON.stringify({ typ: "JWT", ...header, alg })),
	);
	let encodedPayload = encodeBase64urlNoPadding(
		encoder.encode(JSON.stringify(payload)),
	);
	let signingInput = `${encodedHeader}.${encodedPayload}`;
	let signature = await crypto.subtle.sign(
		signParams,
		key,
		encoder.encode(signingInput),
	);
	return `${signingInput}.${encodeBase64urlNoPadding(new Uint8Array(signature))}`;
}

const importedKeys = new WeakMap<JsonWebKey, Promise<CryptoKey>>();

/**
 * Get a CryptoKey to sign with `alg`, importing it if it's a private JWK.
 */
export function importSigningKey(signingKey: {
	key: CryptoKey | JsonWebKey;
	alg: string;
}): Promise<CryptoKey> {
	let { key, alg } = signingKey;
	if (key instanceof CryptoKey) return Promise.resolve(key);
	let imported = importedKeys.get(key);
	if (!imported) {
		imported = crypto.subtle.importKey(
			"jwk",
			key,
			jwsAlgorithm(alg).importParams,
			false,
			["sign"],
		);
		importedKeys.set(key, imported);
	}
	return imported;
}
