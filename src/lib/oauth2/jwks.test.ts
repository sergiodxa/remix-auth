import { describe, expect, mock, test } from "bun:test";
import { generateSigningKey } from "../../test/jwt.js";
import { JWKSError, RemoteJWKSet } from "./jwks.js";
import { decodeJWT, signJWT, verifyJWTSignature } from "./jwt.js";

describe("JWS signatures", () => {
	test.each(["RS256", "PS256", "ES256", "ES384", "EdDSA"])(
		"verifies %s with a key from the JWK Set",
		async (alg) => {
			let key = await generateSigningKey(alg);
			let fetch = mock(async () => Response.json({ keys: [key.jwk] }));
			let jwks = new RemoteJWKSet("https://idp.example/jwks", {
				fetch: fetch as unknown as typeof globalThis.fetch,
			});

			let token = await signJWT({ sub: "user" }, key.privateKey, alg, {
				kid: alg,
			});
			let jwt = decodeJWT(token);

			let publicKey = await jwks.getKey(jwt.header);
			expect(await verifyJWTSignature(jwt, publicKey)).toBe(true);

			let tampered = decodeJWT(
				token.replace(token.split(".")[1]!, btoa('{"sub":"admin"}')),
			);
			expect(await verifyJWTSignature(tampered, publicKey)).toBe(false);
		},
	);

	test("skips malformed keys in the JWK Set", async () => {
		let key = await generateSigningKey("RS256", "good");
		let fetch = mock(async () =>
			Response.json({ keys: [null, "key", { kid: "no-kty" }, key.jwk] }),
		);
		let jwks = new RemoteJWKSet("https://idp.example/jwks", {
			fetch: fetch as unknown as typeof globalThis.fetch,
		});

		await expect(jwks.getKey({ alg: "RS256" })).resolves.toBeDefined();
	});

	test("rejects a JWT header without alg", async () => {
		let jwks = new RemoteJWKSet("https://idp.example/jwks", {
			fetch: (async () =>
				Response.json({ keys: [] })) as unknown as typeof globalThis.fetch,
		});

		await expect(jwks.getKey({ kid: "a" })).rejects.toThrow(
			"The JWT header has no alg.",
		);
	});

	test("refetches the JWK Set for an unknown kid once", async () => {
		let oldKey = await generateSigningKey("RS256", "old");
		let newKey = await generateSigningKey("RS256", "new");
		let keys = [oldKey.jwk];
		let fetch = mock(async () => Response.json({ keys }));
		let jwks = new RemoteJWKSet("https://idp.example/jwks", {
			fetch: fetch as unknown as typeof globalThis.fetch,
		});

		await jwks.getKey({ alg: "RS256", kid: "old" });
		expect(fetch).toHaveBeenCalledTimes(1);

		// Within a minute of the last fetch an unknown kid doesn't refetch.
		await expect(jwks.getKey({ alg: "RS256", kid: "new" })).rejects.toThrow(
			JWKSError,
		);
		expect(fetch).toHaveBeenCalledTimes(1);

		keys = [oldKey.jwk, newKey.jwk];
		let realNow = Date.now;
		Date.now = () => realNow() + 61_000;
		try {
			await jwks.getKey({ alg: "RS256", kid: "new" });
		} finally {
			Date.now = realNow;
		}
		expect(fetch).toHaveBeenCalledTimes(2);
	});

	test("without a kid, uses the only matching key", async () => {
		let key = await generateSigningKey("ES256");
		let other = await generateSigningKey("RS256");
		let fetch = async () => Response.json({ keys: [key.jwk, other.jwk] });
		let jwks = new RemoteJWKSet("https://idp.example/jwks", {
			fetch: fetch as unknown as typeof globalThis.fetch,
		});

		await expect(jwks.getKey({ alg: "ES256" })).resolves.toBeDefined();
	});

	test("ignores encryption keys", async () => {
		let key = await generateSigningKey("RS256", "k");
		let fetch = async () =>
			Response.json({ keys: [{ ...key.jwk, use: "enc" }] });
		let jwks = new RemoteJWKSet("https://idp.example/jwks", {
			fetch: fetch as unknown as typeof globalThis.fetch,
		});

		await expect(jwks.getKey({ alg: "RS256", kid: "k" })).rejects.toThrow(
			JWKSError,
		);
	});
});
