/**
 * OAuth 2.0 Demonstrating Proof of Possession (DPoP, RFC 9449).
 */

import { encodeBase64urlNoPadding } from "./encoding.js";
import { jwsAlgorithm, signJWT } from "./jwt.js";

/**
 * The key pair the client proves possession of, and the JWS algorithm to
 * sign proofs with. The public key must be extractable.
 */
export interface DPoPOptions {
	keyPair: CryptoKeyPair;
	alg: string;
}

/** The members of each key type used in the RFC 7638 thumbprint. */
const THUMBPRINT_MEMBERS: Record<string, string[]> = {
	EC: ["crv", "kty", "x", "y"],
	RSA: ["e", "kty", "n"],
	OKP: ["crv", "kty", "x"],
};

export class DPoP {
	private publicJWK: Promise<JsonWebKey> | undefined;
	private nonces = new Map<string, string>();

	constructor(private options: DPoPOptions) {
		if (jwsAlgorithm(options.alg).kty === "oct") {
			throw new Error("DPoP requires an asymmetric algorithm.");
		}
	}

	/**
	 * Create a DPoP proof for a request.
	 *
	 * @param htm The HTTP method of the request
	 * @param htu The URL of the request; its query and fragment are ignored
	 * @param accessToken The access token sent with the request, if any
	 */
	async proof(htm: string, htu: string | URL, accessToken?: string) {
		let url = new URL(htu);
		url.search = "";
		url.hash = "";

		let payload: Record<string, unknown> = {
			jti: crypto.randomUUID(),
			htm: htm.toUpperCase(),
			htu: url.toString(),
			iat: Math.floor(Date.now() / 1000),
		};

		let nonce = this.nonces.get(url.origin);
		if (nonce) payload.nonce = nonce;

		if (accessToken) {
			let digest = await crypto.subtle.digest(
				"SHA-256",
				new TextEncoder().encode(accessToken),
			);
			payload.ath = encodeBase64urlNoPadding(new Uint8Array(digest));
		}

		return await signJWT(
			payload,
			this.options.keyPair.privateKey,
			this.options.alg,
			{
				typ: "dpop+jwt",
				jwk: await this.jwk(),
			},
		);
	}

	/**
	 * Remember the nonce a server sent in the DPoP-Nonce header, to include
	 * it in the next proofs for that origin.
	 *
	 * @returns true if the nonce changed
	 */
	observe(url: string | URL, response: Response): boolean {
		let nonce = response.headers.get("DPoP-Nonce");
		if (!nonce) return false;
		let origin = new URL(url).origin;
		if (this.nonces.get(origin) === nonce) return false;
		this.nonces.set(origin, nonce);
		return true;
	}

	/**
	 * The RFC 7638 SHA-256 thumbprint of the public key, used as `dpop_jkt`
	 * to bind the authorization code to this key.
	 */
	async thumbprint(): Promise<string> {
		let jwk = (await this.jwk()) as Record<string, unknown>;
		let members = THUMBPRINT_MEMBERS[jwk.kty as string] ?? [];
		let canonical = JSON.stringify(
			Object.fromEntries(members.map((name) => [name, jwk[name]])),
		);
		let digest = await crypto.subtle.digest(
			"SHA-256",
			new TextEncoder().encode(canonical),
		);
		return encodeBase64urlNoPadding(new Uint8Array(digest));
	}

	private jwk(): Promise<JsonWebKey> {
		this.publicJWK ??= crypto.subtle
			.exportKey("jwk", this.options.keyPair.publicKey)
			.then((jwk) => {
				let members = THUMBPRINT_MEMBERS[jwk.kty ?? ""] ?? [];
				return Object.fromEntries(
					members.map((name) => [name, jwk[name as keyof JsonWebKey]]),
				) as JsonWebKey;
			});
		return this.publicJWK;
	}
}
