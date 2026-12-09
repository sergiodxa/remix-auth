import { describe, expect, mock, test } from "bun:test";
import { JWT } from "@sdxc/jwt";
import { generateSigningKey, signJWT } from "../../test/jwt.js";
import {
	JWKSError,
	createRemoteJWKSet,
	isSignatureError,
	toJWKSError,
} from "./jwks.js";
import { isJWSAlgorithm } from "./jws.js";

async function verify(token: string, keys: Parameters<typeof JWT.verify>[1]) {
	let { alg } = JWT.decode(token).protectedHeader ?? {};
	if (!isJWSAlgorithm(alg)) throw new Error("Unsupported algorithm");
	return await JWT.verify(token, keys, { algorithms: [alg] });
}

describe(createRemoteJWKSet.name, () => {
	test.each(["RS256", "PS256", "ES256", "ES384", "EdDSA"])(
		"verifies %s with a key from the JWK Set",
		async (alg) => {
			let key = await generateSigningKey(alg);
			let fetch = mock(async () => Response.json({ keys: [key.jwk] }));
			let keys = await createRemoteJWKSet("https://idp.example/jwks", {
				fetch,
			});

			let token = await signJWT({ sub: "user" }, key.privateKey, alg, {
				kid: alg,
			});
			await expect(verify(token, keys)).resolves.toBeDefined();
			expect(fetch).toHaveBeenCalledTimes(1);

			let [header, , signature] = token.split(".");
			let tampered = `${header}.${btoa('{"sub":"admin"}').replaceAll("=", "")}.${signature}`;
			let error = await verify(tampered, keys).catch((error) => error);
			expect(isSignatureError(error)).toBe(true);
		},
	);

	test("without a kid, uses the only matching key", async () => {
		let key = await generateSigningKey("ES256");
		let other = await generateSigningKey("RS256");
		let keys = await createRemoteJWKSet("https://idp.example/jwks", {
			fetch: async () => Response.json({ keys: [key.jwk, other.jwk] }),
		});

		let token = await signJWT({ sub: "user" }, key.privateKey, "ES256");
		await expect(verify(token, keys)).resolves.toBeDefined();
	});

	test("reports a missing key as a JWKSError", async () => {
		let key = await generateSigningKey("RS256", "k");
		let keys = await createRemoteJWKSet("https://idp.example/jwks", {
			fetch: async () => Response.json({ keys: [{ ...key.jwk, use: "enc" }] }),
		});

		let token = await signJWT({ sub: "user" }, key.privateKey, "RS256", {
			kid: "k",
		});
		let error = await verify(token, keys).catch((error) => error);
		expect(toJWKSError(error)).toBeInstanceOf(JWKSError);
	});

	test("gives up after the timeout", async () => {
		let key = await generateSigningKey("RS256", "k");
		let keys = await createRemoteJWKSet("https://idp.example/jwks", {
			timeout: 10,
			fetch: (_, init) =>
				new Promise((_, reject) => {
					init?.signal?.addEventListener("abort", () =>
						reject(init.signal?.reason),
					);
				}),
		});

		let token = await signJWT({ sub: "user" }, key.privateKey, "RS256", {
			kid: "k",
		});
		let error = await verify(token, keys).catch((error) => error);
		expect(toJWKSError(error)).toBeInstanceOf(JWKSError);
	});

	test("leaves other errors alone", () => {
		expect(toJWKSError(new Error("other"))).toBeUndefined();
		expect(isSignatureError(new Error("other"))).toBe(false);
	});
});
