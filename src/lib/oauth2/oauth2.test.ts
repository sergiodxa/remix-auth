import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { http, HttpResponse } from "msw";
import { FetchInterceptor } from "@mswjs/interceptors/fetch/web";
import { defineNetwork, InterceptorSource } from "msw/experimental";
import {
	CodeChallengeMethod,
	OAuth2Client,
	OAuth2RequestError,
	OAuth2Tokens,
	UnexpectedErrorResponseBodyError,
	type TokenEndpointAuthMethod,
	createS256CodeChallenge,
	generateCodeVerifier,
	generateState,
} from "./index.js";
import { encodeBasicCredentials } from "./request.js";
import { decodeJWT, importHMACSecret, verifyJWTSignature } from "./jwt.js";

describe("oauth2 helpers", () => {
	test("generateState and generateCodeVerifier return base64url without padding", () => {
		let state = generateState();
		let verifier = generateCodeVerifier();

		expect(state).toMatch(/^[A-Za-z0-9_-]+$/);
		expect(verifier).toMatch(/^[A-Za-z0-9_-]+$/);
		expect(state).not.toInclude("=");
		expect(verifier).not.toInclude("=");
		expect(state.length).toBeGreaterThanOrEqual(40);
		expect(verifier.length).toBeGreaterThanOrEqual(40);
	});

	test("createS256CodeChallenge is deterministic for a verifier", async () => {
		let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
		let a = await createS256CodeChallenge(verifier);
		let b = await createS256CodeChallenge(verifier);

		expect(a).toBe(b);
		// RFC 7636 appendix B (base64url, no padding)
		expect(a).toBe("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
	});

	test("OAuth2Client builds a PKCE authorization URL", async () => {
		let client = new OAuth2Client(
			"client-id",
			"client-secret",
			"https://app.example/callback",
		);

		let url = await client.createAuthorizationURLWithPKCE(
			"https://idp.example/authorize",
			"state-value",
			CodeChallengeMethod.S256,
			"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
			["openid", "email"],
		);

		expect(url.origin + url.pathname).toBe("https://idp.example/authorize");
		expect(url.searchParams.get("response_type")).toBe("code");
		expect(url.searchParams.get("client_id")).toBe("client-id");
		expect(url.searchParams.get("redirect_uri")).toBe(
			"https://app.example/callback",
		);
		expect(url.searchParams.get("state")).toBe("state-value");
		expect(url.searchParams.get("scope")).toBe("openid email");
		expect(url.searchParams.get("code_challenge_method")).toBe("S256");
		expect(url.searchParams.get("code_challenge")).toBe(
			"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		);
	});

	test("OAuth2Tokens reads token response fields", () => {
		let tokens = new OAuth2Tokens({
			token_type: "Bearer",
			access_token: "access",
			expires_in: 3600,
			refresh_token: "refresh",
			scope: "a b",
			id_token: "id",
		});

		expect(tokens.tokenType()).toBe("Bearer");
		expect(tokens.accessToken()).toBe("access");
		expect(tokens.accessTokenExpiresInSeconds()).toBe(3600);
		expect(tokens.hasRefreshToken()).toBe(true);
		expect(tokens.refreshToken()).toBe("refresh");
		expect(tokens.hasScopes()).toBe(true);
		expect(tokens.scopes()).toEqual(["a", "b"]);
		expect(tokens.idToken()).toBe("id");
	});

	test("encodeBasicCredentials form-encodes reserved characters (RFC 6749 §2.3.1)", () => {
		// Without form-encoding, `client:id` / `s+ecret` would be decoded as
		// username `client` and password `id:s ecret` by a conforming server.
		let encoded = encodeBasicCredentials("client:id", "s+ecret");
		let decoded = atob(encoded);
		expect(decoded).toBe("client%3Aid:s%2Becret");

		let [user, ...rest] = decoded.split(":");
		let pass = rest.join(":");
		expect(decodeURIComponent(user!)).toBe("client:id");
		expect(decodeURIComponent(pass)).toBe("s+ecret");
	});
});

describe("OAuth2Client token endpoint authentication", () => {
	const TOKEN_ENDPOINT = "https://idp.example/token";
	const REVOCATION_ENDPOINT = "https://idp.example/revoke";

	let captured: { headers: Headers; body: URLSearchParams }[] = [];

	async function capture(request: Request) {
		captured.push({
			headers: request.headers,
			body: new URLSearchParams(await request.text()),
		});
	}

	const server = defineNetwork({
		sources: [
			new InterceptorSource({ interceptors: [new FetchInterceptor()] }),
		],
		handlers: [
			http.post(TOKEN_ENDPOINT, async ({ request }) => {
				await capture(request);
				return HttpResponse.json({
					access_token: "access",
					token_type: "Bearer",
					expires_in: 3600,
				});
			}),
			http.post(REVOCATION_ENDPOINT, async ({ request }) => {
				await capture(request);
				return new HttpResponse(null, { status: 200 });
			}),
		],
	});

	beforeAll(async () => {
		await server.enable();
	});

	afterAll(async () => {
		await server.disable();
	});

	const operations = [
		{
			name: "validateAuthorizationCode",
			run: (client: OAuth2Client) =>
				client.validateAuthorizationCode(TOKEN_ENDPOINT, "code", "verifier"),
		},
		{
			name: "refreshAccessToken",
			run: (client: OAuth2Client) =>
				client.refreshAccessToken(TOKEN_ENDPOINT, "refresh", []),
		},
		{
			name: "revokeToken",
			run: (client: OAuth2Client) =>
				client.revokeToken(REVOCATION_ENDPOINT, "token"),
		},
	] as const;

	async function send(
		operation: (typeof operations)[number],
		clientSecret: string | null,
		method?: TokenEndpointAuthMethod,
	) {
		captured = [];
		let client = new OAuth2Client(
			"client-id",
			clientSecret,
			"https://app.example/callback",
			method,
		);
		await operation.run(client);
		expect(captured).toHaveLength(1);
		return captured[0]!;
	}

	for (let operation of operations) {
		describe(operation.name, () => {
			test("uses HTTP Basic by default", async () => {
				let { headers, body } = await send(operation, "client-secret");

				expect(headers.get("Authorization")).toBe(
					`Basic ${encodeBasicCredentials("client-id", "client-secret")}`,
				);
				expect(body.has("client_id")).toBe(false);
				expect(body.has("client_secret")).toBe(false);
			});

			test("uses HTTP Basic with client_secret_basic", async () => {
				let { headers, body } = await send(
					operation,
					"client-secret",
					"client_secret_basic",
				);

				expect(headers.get("Authorization")).toBe(
					`Basic ${encodeBasicCredentials("client-id", "client-secret")}`,
				);
				expect(body.has("client_secret")).toBe(false);
			});

			test("sends the credentials in the body with client_secret_post", async () => {
				let { headers, body } = await send(
					operation,
					"client-secret",
					"client_secret_post",
				);

				expect(headers.has("Authorization")).toBe(false);
				expect(body.get("client_id")).toBe("client-id");
				expect(body.get("client_secret")).toBe("client-secret");
			});

			test("sends a signed client assertion with client_secret_jwt", async () => {
				let { headers, body } = await send(
					operation,
					"client-secret",
					"client_secret_jwt",
				);

				expect(headers.has("Authorization")).toBe(false);
				expect(body.has("client_secret")).toBe(false);
				expect(body.get("client_assertion_type")).toBe(
					"urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
				);

				let jwt = decodeJWT(body.get("client_assertion")!);
				let key = await importHMACSecret("client-secret", "HS256");
				expect(jwt.header.alg).toBe("HS256");
				expect(await verifyJWTSignature(jwt, key)).toBe(true);
				expect(jwt.payload).toMatchObject({
					iss: "client-id",
					sub: "client-id",
					aud:
						operation.name === "revokeToken"
							? REVOCATION_ENDPOINT
							: TOKEN_ENDPOINT,
				});
				let { iat, exp, jti } = jwt.payload as Record<string, number>;
				expect(exp - iat).toBe(60);
				expect(jti).toBeString();
			});

			test("sends a client assertion signed with the private key with private_key_jwt", async () => {
				let { privateKey, publicKey } = (await crypto.subtle.generateKey(
					{ name: "ECDSA", namedCurve: "P-256" },
					true,
					["sign", "verify"],
				)) as CryptoKeyPair;
				let jwk = await crypto.subtle.exportKey("jwk", privateKey);

				for (let key of [privateKey, jwk]) {
					captured = [];
					let client = new OAuth2Client(
						"client-id",
						null,
						"https://app.example/callback",
						"private_key_jwt",
						{ clientAssertionKey: { key, alg: "ES256", kid: "k1" } },
					);
					await operation.run(client);
					let { headers, body } = captured[0]!;

					expect(headers.has("Authorization")).toBe(false);
					expect(body.get("client_id")).toBe("client-id");
					expect(body.get("client_assertion_type")).toBe(
						"urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
					);
					let jwt = decodeJWT(body.get("client_assertion")!);
					expect(jwt.header).toMatchObject({ alg: "ES256", kid: "k1" });
					expect(await verifyJWTSignature(jwt, publicKey)).toBe(true);
					expect(jwt.payload).toMatchObject({
						iss: "client-id",
						sub: "client-id",
					});
				}
			});

			for (let method of [
				"tls_client_auth",
				"self_signed_tls_client_auth",
			] as const) {
				test(`sends only client_id with ${method}`, async () => {
					let { headers, body } = await send(operation, "secret", method);

					expect(headers.has("Authorization")).toBe(false);
					expect(body.get("client_id")).toBe("client-id");
					expect(body.has("client_secret")).toBe(false);
					expect(body.has("client_assertion")).toBe(false);
				});
			}

			test("private_key_jwt without a key throws", async () => {
				let client = new OAuth2Client(
					"client-id",
					null,
					null,
					"private_key_jwt",
				);
				await expect(operation.run(client)).rejects.toThrow(
					"private_key_jwt requires a clientAssertionKey.",
				);
			});

			for (let method of [
				"client_secret_basic",
				"client_secret_post",
				"client_secret_jwt",
			] as const) {
				test(`sends only client_id for a public client with ${method}`, async () => {
					let { headers, body } = await send(operation, null, method);

					expect(headers.has("Authorization")).toBe(false);
					expect(body.get("client_id")).toBe("client-id");
					expect(body.has("client_secret")).toBe(false);
				});
			}
		});
	}
});

describe("OAuth2Client revocation", () => {
	const REVOCATION_ENDPOINT = "https://idp.example/revoke";

	let body = new URLSearchParams();

	const server = defineNetwork({
		sources: [
			new InterceptorSource({ interceptors: [new FetchInterceptor()] }),
		],
		handlers: [
			http.post(REVOCATION_ENDPOINT, async ({ request }) => {
				body = new URLSearchParams(await request.text());
				return new HttpResponse(null, { status: 200 });
			}),
		],
	});

	beforeAll(async () => {
		await server.enable();
	});

	afterAll(async () => {
		await server.disable();
	});

	let client = new OAuth2Client("client-id", "secret", null);

	test("sends token_type_hint when given", async () => {
		await client.revokeToken(REVOCATION_ENDPOINT, "token", "refresh_token");
		expect(body.get("token_type_hint")).toBe("refresh_token");
	});

	test("omits token_type_hint by default", async () => {
		await client.revokeToken(REVOCATION_ENDPOINT, "token");
		expect(body.has("token_type_hint")).toBe(false);
	});
});

describe("OAuth2Client token responses", () => {
	const TOKEN_ENDPOINT = "https://idp.example/token";

	let body: unknown = {};

	const server = defineNetwork({
		sources: [
			new InterceptorSource({ interceptors: [new FetchInterceptor()] }),
		],
		handlers: [http.post(TOKEN_ENDPOINT, () => HttpResponse.json(body))],
	});

	beforeAll(async () => {
		await server.enable();
	});

	afterAll(async () => {
		await server.disable();
	});

	let client = new OAuth2Client("client-id", "secret", null);

	test("throws OAuth2RequestError for an error body sent with 200", async () => {
		body = {
			error: "bad_verification_code",
			error_description: "The code passed is incorrect or expired.",
		};

		let error = await client
			.validateAuthorizationCode(TOKEN_ENDPOINT, "code", null)
			.catch((error: unknown) => error);

		expect(error).toBeInstanceOf(OAuth2RequestError);
		expect((error as OAuth2RequestError).code).toBe("bad_verification_code");
		expect((error as OAuth2RequestError).description).toBe(
			"The code passed is incorrect or expired.",
		);
	});

	test("throws UnexpectedErrorResponseBodyError for a malformed error body", async () => {
		body = { error: 42 };

		await expect(
			client.validateAuthorizationCode(TOKEN_ENDPOINT, "code", null),
		).rejects.toBeInstanceOf(UnexpectedErrorResponseBodyError);
	});

	test("returns tokens when access_token is present", async () => {
		body = { access_token: "access", token_type: "Bearer" };

		let tokens = await client.validateAuthorizationCode(
			TOKEN_ENDPOINT,
			"code",
			null,
		);

		expect(tokens.accessToken()).toBe("access");
	});
});
