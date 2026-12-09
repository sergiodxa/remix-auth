/**
 * Minimal JSON Web Token helpers built on Web Crypto.
 */

import { iife } from "@sdxc/iife";
import { isRecord } from "../guards.js";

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
	signingInput: Uint8Array;
	signature: Uint8Array;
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

export function decodeBase64url(value: string): Uint8Array {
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
