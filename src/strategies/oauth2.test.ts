import {
	afterAll,
	afterEach,
	beforeAll,
	describe,
	expect,
	mock,
	test,
} from "bun:test";
import { Cookie, SetCookie } from "@remix-run/headers";
import { http, HttpResponse } from "msw";
import { FetchInterceptor } from "@mswjs/interceptors/fetch/web";
import { defineNetwork, InterceptorSource } from "msw/experimental";
import {
	IDTokenValidationError,
	OAuth2FetchError,
	OAuth2RequestError,
	OAuth2Strategy,
} from "./oauth2.js";
import {
	decodeJWT,
	fakeJWT,
	generateSigningKey,
	signJWT,
	verifyJWT,
} from "../test/jwt.js";
import { CodeVerifier, State, StateStore } from "../lib/state-store.js";

const server = defineNetwork({
	sources: [
		new InterceptorSource({
			interceptors: [new FetchInterceptor()],
		}),
	],
	handlers: [
		http.post("https://example.app/token", async () => {
			return HttpResponse.json({
				access_token: "mocked",
				expires_in: 3600,
				refresh_token: "mocked",
				scope: ["user:email", "user:profile"].join(" "),
				token_type: "Bearer",
			});
		}),
	],
});

describe(OAuth2Strategy.name, () => {
	let verify = mock();

	let options = Object.freeze({
		authorizationEndpoint: "https://example.app/authorize",
		tokenEndpoint: "https://example.app/token",
		clientId: "MY_CLIENT_ID",
		clientSecret: "MY_CLIENT_SECRET",
		redirectURI: "https://example.com/callback",
		scopes: ["user:email", "user:profile"],
	} satisfies OAuth2Strategy.ConstructorOptions);

	interface User {
		id: string;
	}

	beforeAll(async () => {
		await server.enable();
	});

	afterEach(() => {
		server.resetHandlers();
	});

	afterAll(async () => {
		await server.disable();
	});

	test("redirects to authorization url if there's no state", async () => {
		let strategy = new OAuth2Strategy<User>(options, verify);

		let request = new Request("https://remix.auth/login");

		let response = await catchResponse(strategy.authenticate(request));

		let redirect = new URL(response.headers.get("location")!);

		let setCookie = new SetCookie(response.headers.get("set-cookie") ?? "");
		let params = new URLSearchParams(setCookie.value);

		expect(redirect.pathname).toBe("/authorize");
		expect(redirect.searchParams.get("response_type")).toBe("code");
		expect(redirect.searchParams.get("client_id")).toBe(options.clientId);
		expect(redirect.searchParams.get("redirect_uri")).toBe(options.redirectURI);
		expect(redirect.searchParams.has("state")).toBeTruthy();
		expect(redirect.searchParams.get("scope")).toBe(options.scopes.join(" "));
		expect(params.get("state")).toBe(redirect.searchParams.get("state"));
		expect(redirect.searchParams.get("code_challenge_method")).toBe("S256");
	});

	test("redirects with the audience if configured", async () => {
		let strategy = new OAuth2Strategy<User>(
			{ ...options, audience: "api.example.com" },
			verify,
		);

		let request = new Request("https://remix.auth/login");

		let response = await catchResponse(strategy.authenticate(request));

		let redirect = new URL(response.headers.get("location")!);

		expect(redirect.searchParams.get("audience")).toBe("api.example.com");
	});

	test("redirects with multiple audience if configured as array", async () => {
		let strategy = new OAuth2Strategy<User>(
			{ ...options, audience: ["api.example.com", "internal.example.com"] },
			verify,
		);

		let request = new Request("https://remix.auth/login");

		let response = await catchResponse(strategy.authenticate(request));

		let redirect = new URL(response.headers.get("location")!);

		expect(redirect.searchParams.getAll("audience")).toEqual([
			"api.example.com",
			"internal.example.com",
		]);
	});

	test("throws if there's no state in the session", async () => {
		let strategy = new OAuth2Strategy<User>(options, verify);

		let request = new Request(
			"https://example.com/callback?state=random-state&code=random-code",
		);

		expect(strategy.authenticate(request)).rejects.toThrowError(
			new ReferenceError("Missing state on cookie."),
		);
	});

	test("starts the flow on the callback path without a state by default", async () => {
		let strategy = new OAuth2Strategy<User>(options, verify);

		let response = await catchResponse(
			strategy.authenticate(new Request("https://example.com/callback")),
		);

		expect(new URL(response.headers.get("location")!).pathname).toBe(
			"/authorize",
		);
	});

	test("treats a state parameter on any path as a callback by default", async () => {
		let strategy = new OAuth2Strategy<User>(options, verify);

		expect(
			strategy.authenticate(new Request("https://remix.auth/login?state=abc")),
		).rejects.toThrowError(new ReferenceError("Missing state on cookie."));
	});

	describe("matchRedirectURIPath", () => {
		let pathOptions = { ...options, matchRedirectURIPath: true };

		test("throws on the callback path without a state instead of starting", async () => {
			let strategy = new OAuth2Strategy<User>(pathOptions, verify);

			let request = new Request(
				"https://example.com/callback?code=random-code",
			);

			expect(strategy.authenticate(request)).rejects.toThrowError(
				new ReferenceError("Missing state on URL."),
			);
		});

		test("starts the flow on another path even with a state parameter", async () => {
			let strategy = new OAuth2Strategy<User>(pathOptions, verify);

			let request = new Request("https://remix.auth/login?state=abc");

			let response = await catchResponse(strategy.authenticate(request));
			let redirect = new URL(response.headers.get("location")!);

			expect(redirect.pathname).toBe("/authorize");
			expect(redirect.searchParams.get("state")).not.toBe("abc");
			expect(response.headers.get("set-cookie")).toContain("oauth2:");
		});

		test("matches the callback path with a trailing slash", async () => {
			let strategy = new OAuth2Strategy<User>(pathOptions, verify);

			let request = new Request(
				"https://example.com/callback/?state=random-state&code=random-code",
			);

			expect(strategy.authenticate(request)).rejects.toThrowError(
				new ReferenceError("Missing state on cookie."),
			);
		});

		test("resolves a relative redirectURI against the request", async () => {
			let strategy = new OAuth2Strategy<User>(
				{ ...pathOptions, redirectURI: "/callback" },
				verify,
			);

			expect(
				strategy.authenticate(new Request("https://example.com/callback")),
			).rejects.toThrowError(new ReferenceError("Missing state on URL."));

			let response = await catchResponse(
				strategy.authenticate(new Request("https://example.com/login?state=x")),
			);
			expect(new URL(response.headers.get("location")!).pathname).toBe(
				"/authorize",
			);
		});

		test("uses the state parameter when there's no redirectURI", async () => {
			let strategy = new OAuth2Strategy<User>(
				{ ...pathOptions, redirectURI: null },
				verify,
			);

			expect(
				strategy.authenticate(
					new Request("https://remix.auth/login?state=random-state&code=c"),
				),
			).rejects.toThrowError(new ReferenceError("Missing state on cookie."));

			let response = await catchResponse(
				strategy.authenticate(new Request("https://remix.auth/login")),
			);
			expect(new URL(response.headers.get("location")!).pathname).toBe(
				"/authorize",
			);
		});
	});

	test("throws if the state in the url doesn't match the state in the session", async () => {
		let strategy = new OAuth2Strategy<User>(options, verify);

		let store = new StateStore();
		store.set(
			"random-state" as State,
			"random-code-verifier-0123456789abcdefghijklmnop" as CodeVerifier,
		);

		let header = store.toSetCookie();
		let cookie = new Cookie();
		cookie.set(header.name as string, header.value as string);

		let request = new Request(
			"https://example.com/callback?state=another-state&code=random-code",
			{ headers: { Cookie: cookie.toString() } },
		);

		expect(strategy.authenticate(request)).rejects.toThrowError(
			new RangeError("State in URL doesn't match state in cookie."),
		);
	});

	test("rejects an empty state in the url, even with an error", async () => {
		let strategy = new OAuth2Strategy<User>(options, verify);

		let store = new StateStore();
		store.set(
			"random-state" as State,
			"random-code-verifier-0123456789abcdefghijklmnop" as CodeVerifier,
		);

		let header = store.toSetCookie();
		let cookie = new Cookie();
		cookie.set(header.name as string, header.value as string);

		let request = new Request(
			"https://example.com/callback?state=&error=access_denied&error_description=planted",
			{ headers: { Cookie: cookie.toString() } },
		);

		await expect(strategy.authenticate(request)).rejects.toThrowError(
			new RangeError("State in URL doesn't match state in cookie."),
		);
	});

	test("throws OAuth2FetchError when the token endpoint can't be reached", async () => {
		server.use(
			http.post("https://example.app/token", () => HttpResponse.error()),
		);

		let strategy = new OAuth2Strategy<User>(options, verify);

		let store = new StateStore();
		store.set(
			"random-state" as State,
			"random-code-verifier-0123456789abcdefghijklmnop" as CodeVerifier,
		);

		let cookie = new Cookie();
		cookie.set(store.toSetCookie().name as string, store.toString());

		let request = new Request(
			"https://example.com/callback?state=random-state&code=random-code",
			{ headers: { cookie: cookie.toString() } },
		);

		await expect(strategy.authenticate(request)).rejects.toBeInstanceOf(
			OAuth2FetchError,
		);
	});

	test("uses the custom fetch for the token request", async () => {
		let customFetch = mock(async (input: RequestInfo | URL) => {
			let request = input as Request;
			expect(request.url).toBe(options.tokenEndpoint);
			return Response.json({ access_token: "custom", token_type: "Bearer" });
		});

		let strategy = new OAuth2Strategy(
			{ ...options, fetch: customFetch as unknown as typeof fetch },
			async ({ tokens }) => tokens.accessToken(),
		);

		await expect(strategy.authenticate(callbackRequest())).resolves.toBe(
			"custom",
		);
		expect(customFetch).toHaveBeenCalledTimes(1);
	});

	test("aborts the token request after the timeout", async () => {
		let slowFetch = (async (input: RequestInfo | URL) => {
			let signal = (input as Request).signal;
			return await new Promise<Response>((_, reject) => {
				signal.addEventListener("abort", () => reject(signal.reason));
			});
		}) as typeof fetch;

		let strategy = new OAuth2Strategy<User>(
			{ ...options, fetch: slowFetch, timeout: 10 },
			verify,
		);

		await expect(
			strategy.authenticate(callbackRequest()),
		).rejects.toBeInstanceOf(OAuth2FetchError);
	});

	test("discover uses the custom fetch", async () => {
		let customFetch = mock(async (input: RequestInfo | URL) => {
			expect(String(input)).toBe(
				"https://idp.example/.well-known/openid-configuration",
			);
			return Response.json({
				issuer: "https://idp.example",
				authorization_endpoint: "https://idp.example/authorize",
				token_endpoint: "https://idp.example/token",
			});
		});

		await OAuth2Strategy.discover(
			"https://idp.example",
			{
				clientId: options.clientId,
				clientSecret: options.clientSecret,
				redirectURI: options.redirectURI,
				scopes: options.scopes,
				fetch: customFetch as unknown as typeof fetch,
			},
			verify,
		);

		expect(customFetch).toHaveBeenCalledTimes(1);
	});

	test("passes headers that delete the state cookie to the callback", async () => {
		let strategy = new OAuth2Strategy(options, async ({ headers }) => headers);

		let request = callbackRequest();
		let cookieName = new Cookie(request.headers.get("cookie")!).names[0]!;

		let headers = await strategy.authenticate(request);
		let setCookie = new SetCookie(headers.get("Set-Cookie")!);

		expect(setCookie.name).toBe(cookieName);
		expect(setCookie.value).toBe("");
		expect(setCookie.maxAge).toBe(0);
		expect(setCookie.secure).toBe(true);
		expect(setCookie.path).toBe("/");
	});

	describe("deleteStateCookie", () => {
		test("deletes the state cookie after a failed callback", async () => {
			let strategy = new OAuth2Strategy<User>(options, verify);

			let request = callbackRequest(
				"https://example.com/callback?state=random-state&error=access_denied",
			);
			let cookieName = new Cookie(request.headers.get("cookie")!).names[0]!;

			await expect(strategy.authenticate(request)).rejects.toBeInstanceOf(
				OAuth2RequestError,
			);

			let headers = await strategy.deleteStateCookie(request);
			let setCookie = new SetCookie(headers.get("Set-Cookie")!);

			expect(setCookie.name).toBe(cookieName);
			expect(setCookie.value).toBe("");
			expect(setCookie.maxAge).toBe(0);
			expect(setCookie.path).toBe("/");
		});

		test("keeps the state cookies of other flows", async () => {
			let strategy = new OAuth2Strategy<User>(options, verify);

			let request = callbackRequest(
				"https://example.com/callback?state=other-state&code=c",
			);

			let headers = await strategy.deleteStateCookie(request);

			expect(headers.has("Set-Cookie")).toBe(false);
		});

		test("returns empty headers without a state", async () => {
			let strategy = new OAuth2Strategy<User>(options, verify);

			let headers = await strategy.deleteStateCookie(
				callbackRequest("https://example.com/callback?code=c"),
			);

			expect(headers.has("Set-Cookie")).toBe(false);
		});

		test("appends to the headers it's given", async () => {
			let strategy = new OAuth2Strategy<User>(options, verify);

			let headers = new Headers({ "Set-Cookie": "session=; Max-Age=0" });
			let result = await strategy.deleteStateCookie(callbackRequest(), headers);

			expect(result).toBe(headers);
			expect(headers.getSetCookie()).toHaveLength(2);
			expect(headers.getSetCookie()[0]).toBe("session=; Max-Age=0");
		});

		test("returns the given headers unchanged without a state", async () => {
			let strategy = new OAuth2Strategy<User>(options, verify);

			let headers = new Headers({ "Cache-Control": "no-store" });
			let result = await strategy.deleteStateCookie(
				callbackRequest("https://example.com/callback?code=c"),
				headers,
			);

			expect(result).toBe(headers);
			expect([...headers.keys()]).toEqual(["cache-control"]);
		});

		test("reads the state from a form_post body", async () => {
			let strategy = new OAuth2Strategy<User>(
				{ ...options, responseMode: "form_post" },
				verify,
			);

			let cookie = callbackRequest().headers.get("cookie")!;
			let request = new Request("https://example.com/callback", {
				method: "POST",
				headers: {
					cookie,
					"Content-Type": "application/x-www-form-urlencoded",
				},
				body: new URLSearchParams({ state: "random-state", error: "x" }),
			});

			let headers = await strategy.deleteStateCookie(request);

			expect(new SetCookie(headers.get("Set-Cookie")!).maxAge).toBe(0);
		});
	});

	test("sends the resource on the code exchange and refresh", async () => {
		let bodies: URLSearchParams[] = [];
		server.use(
			http.post(options.tokenEndpoint, async ({ request }) => {
				bodies.push(new URLSearchParams(await request.text()));
				return HttpResponse.json({ access_token: "a", token_type: "Bearer" });
			}),
		);

		let strategy = new OAuth2Strategy(
			{ ...options, resource: "https://api.example.com" },
			async () => null,
		);

		await strategy.authenticate(callbackRequest());
		await strategy.refreshToken("refresh");
		await strategy.refreshToken("refresh", undefined, {
			resource: ["https://a.example", "https://b.example"],
		});

		expect(bodies.map((body) => body.getAll("resource"))).toEqual([
			["https://api.example.com"],
			["https://api.example.com"],
			["https://a.example", "https://b.example"],
		]);
	});

	test("uses the constructor resource in the authorization url", async () => {
		let strategy = new OAuth2Strategy(
			{ ...options, resource: "https://api.example.com" },
			async () => null,
		);

		let response = await catchResponse(
			strategy.authenticate(new Request("https://remix.auth/login")),
		);
		let redirect = new URL(response.headers.get("location")!);

		expect(redirect.searchParams.getAll("resource")).toEqual([
			"https://api.example.com",
		]);
	});

	describe("form_post response mode", () => {
		let formPostOptions = {
			...options,
			responseMode: "form_post",
		} satisfies OAuth2Strategy.ConstructorOptions;

		test("requests form_post and uses a SameSite=None state cookie", async () => {
			let strategy = new OAuth2Strategy(formPostOptions, async () => null);

			let response = await catchResponse(
				strategy.authenticate(new Request("https://remix.auth/login")),
			);

			let redirect = new URL(response.headers.get("location")!);
			let setCookie = new SetCookie(response.headers.get("set-cookie")!);

			expect(redirect.searchParams.get("response_mode")).toBe("form_post");
			expect(setCookie.sameSite).toBe("None");
			expect(setCookie.secure).toBe(true);
		});

		test("reads the authorization response from a POST body", async () => {
			let strategy = new OAuth2Strategy(formPostOptions, async ({ tokens }) =>
				tokens.accessToken(),
			);

			let cookie = callbackRequest().headers.get("cookie")!;
			let request = new Request("https://example.com/callback", {
				method: "POST",
				headers: {
					cookie,
					"Content-Type": "application/x-www-form-urlencoded",
				},
				body: new URLSearchParams({ state: "random-state", code: "code" }),
			});

			await expect(strategy.authenticate(request)).resolves.toBe("mocked");
			// The body is still readable by the app.
			expect(request.bodyUsed).toBe(false);
		});

		test("checks the state from the POST body", async () => {
			let strategy = new OAuth2Strategy(formPostOptions, async () => null);

			let cookie = callbackRequest().headers.get("cookie")!;
			let request = new Request("https://example.com/callback", {
				method: "POST",
				headers: {
					cookie,
					"Content-Type": "application/x-www-form-urlencoded",
				},
				body: new URLSearchParams({ state: "other", code: "code" }),
			});

			await expect(strategy.authenticate(request)).rejects.toThrowError(
				new RangeError("State in URL doesn't match state in cookie."),
			);
		});

		test("a POST without state starts the flow", async () => {
			let strategy = new OAuth2Strategy(formPostOptions, async () => null);

			let request = new Request("https://remix.auth/login", {
				method: "POST",
				headers: { "Content-Type": "application/x-www-form-urlencoded" },
				body: new URLSearchParams({ provider: "idp" }),
			});

			let response = await catchResponse(strategy.authenticate(request));
			expect(response.status).toBe(302);
		});
	});

	describe("iss parameter (RFC 9207)", () => {
		let issuerOptions = { ...options, issuer: "https://example.app" };

		test("accepts a matching iss", async () => {
			let strategy = new OAuth2Strategy(issuerOptions, async () => "ok");
			let request = callbackRequest(
				"https://example.com/callback?state=random-state&code=c&iss=https%3A%2F%2Fexample.app",
			);
			await expect(strategy.authenticate(request)).resolves.toBe("ok");
		});

		test("rejects a different iss, even with an error", async () => {
			let strategy = new OAuth2Strategy(issuerOptions, async () => "ok");
			let request = callbackRequest(
				"https://example.com/callback?state=random-state&error=access_denied&iss=https%3A%2F%2Fevil.example",
			);
			await expect(strategy.authenticate(request)).rejects.toThrowError(
				new RangeError(
					"Issuer in the authorization response doesn't match the expected issuer.",
				),
			);
		});

		test("rejects a missing iss when it's required", async () => {
			let strategy = new OAuth2Strategy(
				{ ...issuerOptions, requireIssuerParameter: true },
				async () => "ok",
			);
			await expect(strategy.authenticate(callbackRequest())).rejects.toThrow(
				"Missing issuer in the authorization response.",
			);
		});

		test("allows a missing iss by default", async () => {
			let strategy = new OAuth2Strategy(issuerOptions, async () => "ok");
			await expect(strategy.authenticate(callbackRequest())).resolves.toBe(
				"ok",
			);
		});
	});

	describe("OpenID Connect ID token", () => {
		let oidcOptions = {
			...options,
			issuer: "https://example.app",
			scopes: ["openid", "email"],
			validateIDToken: true,
		};

		async function login(strategy: OAuth2Strategy<unknown>) {
			let response = await catchResponse(
				strategy.authenticate(new Request("https://remix.auth/login")),
			);
			let redirect = new URL(response.headers.get("location")!);
			let setCookie = new SetCookie(response.headers.get("set-cookie")!);
			let cookie = new Cookie();
			cookie.set(setCookie.name!, setCookie.value!);
			return {
				nonce: redirect.searchParams.get("nonce"),
				state: redirect.searchParams.get("state")!,
				cookie: cookie.toString(),
			};
		}

		function respondWithIdToken(claims: Record<string, unknown>) {
			server.use(
				http.post(options.tokenEndpoint, () =>
					HttpResponse.json({
						access_token: "a",
						token_type: "Bearer",
						id_token: fakeJWT(claims),
					}),
				),
			);
		}

		function idTokenClaims(nonce: string | null) {
			let now = Math.floor(Date.now() / 1000);
			return {
				iss: "https://example.app",
				sub: "user",
				aud: options.clientId,
				exp: now + 60,
				iat: now,
				nonce,
			};
		}

		test("skips the ID token checks by default", async () => {
			let strategy = new OAuth2Strategy(
				{ ...oidcOptions, validateIDToken: undefined },
				async ({ tokens }) => tokens.idTokenClaims(),
			);
			let { nonce, state, cookie } = await login(strategy);
			expect(nonce).toBeNull();

			respondWithIdToken({
				...idTokenClaims("other"),
				iss: "https://evil.example",
			});

			let claims = await strategy.authenticate(
				new Request(`https://example.com/callback?state=${state}&code=c`, {
					headers: { cookie },
				}),
			);
			expect(claims).toMatchObject({ iss: "https://evil.example" });
		});

		describe("signature", () => {
			async function callback(
				strategy: OAuth2Strategy<unknown>,
				sign: (claims: Record<string, unknown>) => Promise<string>,
			) {
				let { nonce, state, cookie } = await login(strategy);
				let idToken = await sign(idTokenClaims(nonce));
				server.use(
					http.post(options.tokenEndpoint, () =>
						HttpResponse.json({
							access_token: "a",
							token_type: "Bearer",
							id_token: idToken,
						}),
					),
				);
				return strategy.authenticate(
					new Request(`https://example.com/callback?state=${state}&code=c`, {
						headers: { cookie },
					}),
				);
			}

			test("verifies the ID token with the JWK Set", async () => {
				let key = await generateSigningKey("RS256", "k1");
				let other = await generateSigningKey("RS256", "k1");
				server.use(
					http.get("https://example.app/jwks", () =>
						HttpResponse.json({ keys: [key.jwk] }),
					),
				);

				let strategy = new OAuth2Strategy(
					{ ...oidcOptions, jwksURI: "https://example.app/jwks" },
					async () => "ok",
				);

				await expect(
					callback(strategy, (claims) =>
						signJWT(claims, key.privateKey, "RS256", { kid: "k1" }),
					),
				).resolves.toBe("ok");

				await expect(
					callback(strategy, (claims) =>
						signJWT(claims, other.privateKey, "RS256", { kid: "k1" }),
					),
				).rejects.toThrow("The ID token signature is invalid.");
			});

			test("verifies HS256 ID tokens with the client secret", async () => {
				let strategy = new OAuth2Strategy(oidcOptions, async () => "ok");
				let secret = await crypto.subtle.importKey(
					"raw",
					new TextEncoder().encode(options.clientSecret),
					{ name: "HMAC", hash: "SHA-256" },
					false,
					["sign"],
				);
				let wrong = await crypto.subtle.importKey(
					"raw",
					new TextEncoder().encode("wrong"),
					{ name: "HMAC", hash: "SHA-256" },
					false,
					["sign"],
				);

				await expect(
					callback(strategy, (claims) => signJWT(claims, secret, "HS256")),
				).resolves.toBe("ok");
				await expect(
					callback(strategy, (claims) => signJWT(claims, wrong, "HS256")),
				).rejects.toThrow("The ID token signature is invalid.");
			});

			test("rejects unsigned ID tokens", async () => {
				let strategy = new OAuth2Strategy(oidcOptions, async () => "ok");
				await expect(
					callback(strategy, async (claims) =>
						fakeJWT(claims, { alg: "none" }),
					),
				).rejects.toThrow("The ID token is not signed.");
			});

			test("rejects algorithms outside idTokenSigningAlgorithms", async () => {
				let strategy = new OAuth2Strategy(
					{ ...oidcOptions, idTokenSigningAlgorithms: ["ES256"] },
					async () => "ok",
				);
				await expect(
					callback(strategy, async (claims) => fakeJWT(claims)),
				).rejects.toThrow(
					"The ID token is signed with RS256, which is not allowed.",
				);
			});
		});

		test("sends a nonce only with the openid scope", async () => {
			let oidc = await login(new OAuth2Strategy(oidcOptions, verify));
			let plain = await login(new OAuth2Strategy(options, verify));

			expect(oidc.nonce).toMatch(/^[A-Za-z0-9_-]{40,}$/);
			expect(plain.nonce).toBeNull();
		});

		test("validates the ID token and its nonce", async () => {
			let strategy = new OAuth2Strategy(oidcOptions, async ({ tokens }) =>
				tokens.idTokenClaims(),
			);
			let { nonce, state, cookie } = await login(strategy);

			respondWithIdToken(idTokenClaims(nonce));

			let request = new Request(
				`https://example.com/callback?state=${state}&code=c`,
				{ headers: { cookie } },
			);

			let claims = await strategy.authenticate(request);
			expect(claims).toMatchObject({ sub: "user", nonce });
		});

		test("rejects an ID token with another nonce", async () => {
			let strategy = new OAuth2Strategy(oidcOptions, async () => "ok");
			let { state, cookie } = await login(strategy);

			respondWithIdToken(idTokenClaims("replayed"));

			let request = new Request(
				`https://example.com/callback?state=${state}&code=c`,
				{ headers: { cookie } },
			);

			await expect(strategy.authenticate(request)).rejects.toBeInstanceOf(
				IDTokenValidationError,
			);
		});

		test("rejects an ID token from another issuer", async () => {
			let strategy = new OAuth2Strategy(oidcOptions, async () => "ok");
			let { nonce, state, cookie } = await login(strategy);

			respondWithIdToken({
				...idTokenClaims(nonce),
				iss: "https://evil.example",
			});

			let request = new Request(
				`https://example.com/callback?state=${state}&code=c`,
				{ headers: { cookie } },
			);

			await expect(strategy.authenticate(request)).rejects.toThrow(
				"The ID token iss claim doesn't match the issuer.",
			);
		});
	});

	describe("userInfo", () => {
		let userInfoOptions = {
			...options,
			userInfoEndpoint: "https://example.app/userinfo",
		};

		test("fetches the claims with the access token", async () => {
			server.use(
				http.get("https://example.app/userinfo", ({ request }) => {
					expect(request.headers.get("Authorization")).toBe("Bearer token");
					return HttpResponse.json({ sub: "user", email: "u@example.com" });
				}),
			);

			let strategy = new OAuth2Strategy(userInfoOptions, verify);
			await expect(strategy.userInfo("token")).resolves.toEqual({
				sub: "user",
				email: "u@example.com",
			});
		});

		test("rejects a response about another user", async () => {
			server.use(
				http.get("https://example.app/userinfo", () =>
					HttpResponse.json({ sub: "someone-else" }),
				),
			);

			let strategy = new OAuth2Strategy(userInfoOptions, verify);
			await expect(
				strategy.userInfo("token", { expectedSubject: "user" }),
			).rejects.toThrow("The UserInfo sub doesn't match the expected subject.");
		});

		test("rejects a response without sub", async () => {
			server.use(
				http.get("https://example.app/userinfo", () =>
					HttpResponse.json({ email: "u@example.com" }),
				),
			);

			let strategy = new OAuth2Strategy(userInfoOptions, verify);
			await expect(strategy.userInfo("token")).rejects.toThrow(
				"The UserInfo response has no sub claim.",
			);
		});

		test("rejects a claim with the wrong type", async () => {
			server.use(
				http.get("https://example.app/userinfo", () =>
					HttpResponse.json({ sub: "user", email_verified: "yes" }),
				),
			);

			let strategy = new OAuth2Strategy(userInfoOptions, verify);
			await expect(strategy.userInfo("token")).rejects.toThrow(
				"The UserInfo email_verified claim is invalid.",
			);
		});

		test("throws when the endpoint is not set", async () => {
			let strategy = new OAuth2Strategy(options, verify);
			await expect(strategy.userInfo("token")).rejects.toThrow(
				"UserInfo endpoint is not set.",
			);
		});
	});

	test("builds the RP-initiated logout URL", () => {
		let strategy = new OAuth2Strategy(
			{ ...options, endSessionEndpoint: "https://example.app/logout" },
			verify,
		);

		let url = strategy.logoutURL({
			idTokenHint: "id-token",
			postLogoutRedirectURI: "https://example.com/bye",
			state: "s",
			uiLocales: ["en", "es"],
		});

		expect(url.origin + url.pathname).toBe("https://example.app/logout");
		expect(Object.fromEntries(url.searchParams)).toEqual({
			client_id: options.clientId,
			id_token_hint: "id-token",
			post_logout_redirect_uri: "https://example.com/bye",
			state: "s",
			ui_locales: "en es",
		});
	});

	test("logoutURL throws without an end session endpoint", () => {
		let strategy = new OAuth2Strategy(options, verify);
		expect(() => strategy.logoutURL()).toThrow(
			"End session endpoint is not set.",
		);
	});

	test("introspects a token with client authentication", async () => {
		server.use(
			http.post("https://example.app/introspect", async ({ request }) => {
				let body = new URLSearchParams(await request.text());
				expect(body.get("token")).toBe("token");
				expect(body.get("token_type_hint")).toBe("access_token");
				expect(request.headers.get("Authorization")).toStartWith("Basic ");
				return HttpResponse.json({ active: true, scope: "read", sub: "user" });
			}),
		);

		let strategy = new OAuth2Strategy(
			{ ...options, introspectionEndpoint: "https://example.app/introspect" },
			verify,
		);

		await expect(
			strategy.introspectToken("token", "access_token"),
		).resolves.toEqual({ active: true, scope: "read", sub: "user" });
	});

	test("introspection of an inactive token returns only active: false", async () => {
		server.use(
			http.post("https://example.app/introspect", () =>
				HttpResponse.json({ active: false, scope: "read", sub: "user" }),
			),
		);

		let strategy = new OAuth2Strategy(
			{ ...options, introspectionEndpoint: "https://example.app/introspect" },
			verify,
		);

		let result = await strategy.introspectToken("token");
		expect(result).toEqual({ active: false });
		if (result.active) expect.unreachable();
	});

	test("introspection keeps provider fields and accepts an audience list", async () => {
		server.use(
			http.post("https://example.app/introspect", () =>
				HttpResponse.json({
					active: true,
					aud: ["api", "web"],
					exp: 1700000000,
					tenant: "acme",
				}),
			),
		);

		let strategy = new OAuth2Strategy(
			{ ...options, introspectionEndpoint: "https://example.app/introspect" },
			verify,
		);

		await expect(strategy.introspectToken("token")).resolves.toEqual({
			active: true,
			aud: ["api", "web"],
			exp: 1700000000,
			tenant: "acme",
		});
	});

	test("introspection rejects a field with the wrong type", async () => {
		server.use(
			http.post("https://example.app/introspect", () =>
				HttpResponse.json({ active: true, exp: "tomorrow" }),
			),
		);

		let strategy = new OAuth2Strategy(
			{ ...options, introspectionEndpoint: "https://example.app/introspect" },
			verify,
		);

		await expect(strategy.introspectToken("token")).rejects.toThrow(
			"Invalid 'exp' field in the introspection response",
		);
	});

	test("introspectToken throws without an introspection endpoint", () => {
		let strategy = new OAuth2Strategy(options, verify);
		expect(() => strategy.introspectToken("token")).toThrow(
			"Introspection endpoint is not set.",
		);
	});

	test("pushes the authorization request when PAR is on", async () => {
		let pushed: URLSearchParams | undefined;
		let authorization: string | null = null;
		server.use(
			http.post("https://example.app/par", async ({ request }) => {
				authorization = request.headers.get("Authorization");
				pushed = new URLSearchParams(await request.text());
				return HttpResponse.json(
					{ request_uri: "urn:example:request", expires_in: 60 },
					{ status: 201 },
				);
			}),
		);

		let strategy = new OAuth2Strategy(
			{
				...options,
				pushedAuthorizationRequestEndpoint: "https://example.app/par",
				pushedAuthorizationRequests: true,
			},
			verify,
		);

		let response = await catchResponse(
			strategy.authenticate(new Request("https://remix.auth/login")),
		);
		let redirect = new URL(response.headers.get("location")!);
		let setCookie = new SetCookie(response.headers.get("set-cookie")!);
		let state = new URLSearchParams(setCookie.value).get("state");

		expect(redirect.origin + redirect.pathname).toBe(
			options.authorizationEndpoint,
		);
		expect(Object.fromEntries(redirect.searchParams)).toEqual({
			client_id: options.clientId,
			request_uri: "urn:example:request",
		});
		expect(authorization).toStartWith("Basic ");
		expect(pushed?.get("response_type")).toBe("code");
		expect(pushed?.get("state")).toBe(state);
		expect(pushed?.get("code_challenge_method")).toBe("S256");
		expect(pushed?.get("redirect_uri")).toBe(options.redirectURI);
	});

	test("PAR rejects a response without expires_in", async () => {
		server.use(
			http.post("https://example.app/par", () =>
				HttpResponse.json(
					{ request_uri: "urn:example:request" },
					{ status: 201 },
				),
			),
		);

		let strategy = new OAuth2Strategy(
			{
				...options,
				pushedAuthorizationRequestEndpoint: "https://example.app/par",
				pushedAuthorizationRequests: true,
			},
			verify,
		);

		await expect(
			strategy.authenticate(new Request("https://remix.auth/login")),
		).rejects.toThrow("Missing or invalid 'expires_in' field");
	});

	test("PAR without an endpoint throws", async () => {
		let strategy = new OAuth2Strategy(
			{ ...options, pushedAuthorizationRequests: true },
			verify,
		);
		await expect(
			strategy.authenticate(new Request("https://remix.auth/login")),
		).rejects.toThrow("Pushed authorization request endpoint is not set.");
	});

	describe("signed request objects (JAR)", () => {
		test("moves the parameters into a signed request object", async () => {
			let key = await generateSigningKey("ES256", "k1");
			let strategy = new OAuth2Strategy(
				{
					...options,
					issuer: "https://example.app",
					requestObjectSigningKey: {
						key: key.privateKey,
						alg: "ES256",
						kid: "k1",
					},
				},
				verify,
			);

			let response = await catchResponse(
				strategy.authenticate(new Request("https://remix.auth/login"), {
					maxAge: 60,
				}),
			);
			let redirect = new URL(response.headers.get("location")!);

			expect([...redirect.searchParams.keys()].sort()).toEqual([
				"client_id",
				"request",
				"response_type",
				"scope",
			]);

			let requestObject = redirect.searchParams.get("request")!;
			let jwt = decodeJWT(requestObject);
			expect(jwt.header).toMatchObject({
				alg: "ES256",
				kid: "k1",
				typ: "oauth-authz-req+jwt",
			});
			expect(await verifyJWT(requestObject, key.publicKey)).toBe(true);
			expect(jwt.payload).toMatchObject({
				iss: options.clientId,
				aud: "https://example.app",
				client_id: options.clientId,
				response_type: "code",
				redirect_uri: options.redirectURI,
				code_challenge_method: "S256",
				max_age: 60,
			});
			expect(jwt.payload.state).toBeString();
		});

		test("pushes the request object with PAR", async () => {
			let pushed: URLSearchParams | undefined;
			server.use(
				http.post("https://example.app/par", async ({ request }) => {
					pushed = new URLSearchParams(await request.text());
					return HttpResponse.json(
						{ request_uri: "urn:example:request", expires_in: 60 },
						{ status: 201 },
					);
				}),
			);

			let key = await generateSigningKey("RS256");
			let strategy = new OAuth2Strategy(
				{
					...options,
					pushedAuthorizationRequestEndpoint: "https://example.app/par",
					pushedAuthorizationRequests: true,
					requestObjectSigningKey: { key: key.privateKey, alg: "RS256" },
				},
				verify,
			);

			let response = await catchResponse(
				strategy.authenticate(new Request("https://remix.auth/login")),
			);
			let redirect = new URL(response.headers.get("location")!);

			expect(redirect.searchParams.get("request_uri")).toBe(
				"urn:example:request",
			);
			expect(pushed?.get("request")).toBeString();
			expect(pushed?.has("state")).toBe(false);
		});
	});

	describe("DPoP", () => {
		async function dpopOptions() {
			let keyPair = (await crypto.subtle.generateKey(
				{ name: "ECDSA", namedCurve: "P-256" },
				false,
				["sign", "verify"],
			)) as CryptoKeyPair;
			return { ...options, dpop: { keyPair, alg: "ES256" } };
		}

		async function thumbprint(jwk: Record<string, unknown>) {
			let canonical = JSON.stringify({
				crv: jwk.crv,
				kty: jwk.kty,
				x: jwk.x,
				y: jwk.y,
			});
			let digest = new Uint8Array(
				await crypto.subtle.digest(
					"SHA-256",
					new TextEncoder().encode(canonical),
				),
			);
			return btoa(String.fromCharCode(...digest))
				.replaceAll("+", "-")
				.replaceAll("/", "_")
				.replaceAll("=", "");
		}

		async function verifyProof(proof: string) {
			let jwt = decodeJWT(proof);
			expect(await verifyJWT(proof, jwt.header.jwk as JsonWebKey)).toBe(true);
			return jwt;
		}

		test("binds the code and sends a proof to the token endpoint", async () => {
			let proofs: string[] = [];
			server.use(
				http.post(options.tokenEndpoint, ({ request }) => {
					proofs.push(request.headers.get("DPoP")!);
					return HttpResponse.json({ access_token: "a", token_type: "DPoP" });
				}),
			);

			let strategy = new OAuth2Strategy(await dpopOptions(), async () => "ok");

			let response = await catchResponse(
				strategy.authenticate(new Request("https://remix.auth/login")),
			);
			let redirect = new URL(response.headers.get("location")!);

			await strategy.authenticate(callbackRequest());

			let jwt = await verifyProof(proofs[0]!);
			expect(jwt.header.typ).toBe("dpop+jwt");
			expect(jwt.header.jwk).not.toHaveProperty("d");
			expect(jwt.payload).toMatchObject({
				htm: "POST",
				htu: options.tokenEndpoint,
			});
			expect(redirect.searchParams.get("dpop_jkt")).toBe(
				await thumbprint(jwt.header.jwk as Record<string, unknown>),
			);
		});

		test("retries with the server nonce", async () => {
			let proofs: string[] = [];
			server.use(
				http.post(options.tokenEndpoint, ({ request }) => {
					proofs.push(request.headers.get("DPoP")!);
					if (proofs.length === 1) {
						return HttpResponse.json(
							{ error: "use_dpop_nonce" },
							{ status: 400, headers: { "DPoP-Nonce": "server-nonce" } },
						);
					}
					return HttpResponse.json({ access_token: "a", token_type: "DPoP" });
				}),
			);

			let strategy = new OAuth2Strategy(await dpopOptions(), async () => "ok");
			await strategy.refreshToken("refresh");

			expect(proofs).toHaveLength(2);
			expect(decodeJWT(proofs[0]!).payload.nonce).toBeUndefined();
			expect(decodeJWT(proofs[1]!).payload.nonce).toBe("server-nonce");
		});

		test("calls UserInfo with a DPoP-bound token", async () => {
			let requests: Request[] = [];
			server.use(
				http.get("https://example.app/userinfo", ({ request }) => {
					requests.push(request);
					if (requests.length === 1) {
						return new HttpResponse(null, {
							status: 401,
							headers: {
								"WWW-Authenticate": 'DPoP error="use_dpop_nonce"',
								"DPoP-Nonce": "rs-nonce",
							},
						});
					}
					return HttpResponse.json({ sub: "user" });
				}),
			);

			let strategy = new OAuth2Strategy(
				{
					...(await dpopOptions()),
					userInfoEndpoint: "https://example.app/userinfo",
				},
				verify,
			);

			await expect(strategy.userInfo("token")).resolves.toEqual({
				sub: "user",
			});

			let last = requests.at(-1)!;
			expect(last.headers.get("Authorization")).toBe("DPoP token");
			let jwt = await verifyProof(last.headers.get("DPoP")!);
			expect(jwt.payload).toMatchObject({
				htm: "GET",
				htu: "https://example.app/userinfo",
				nonce: "rs-nonce",
				ath: "PEaenWxYddN6Q_NT1PiOYfz4EsZu7jRXRlpAsNpBU-A",
			});
		});

		test("dpopProof creates proofs for other requests", async () => {
			let strategy = new OAuth2Strategy(await dpopOptions(), verify);
			let jwt = await verifyProof(
				await strategy.dpopProof("get", "https://api.example/me?x=1", "token"),
			);
			expect(jwt.payload).toMatchObject({
				htm: "GET",
				htu: "https://api.example/me",
			});

			let plain = new OAuth2Strategy(options, verify);
			await expect(
				plain.dpopProof("GET", "https://api.example/me"),
			).rejects.toThrow("DPoP is not enabled.");
		});
	});

	test("gets a token with the client credentials grant", async () => {
		let body: URLSearchParams | undefined;
		let authorization: string | null = null;
		server.use(
			http.post(options.tokenEndpoint, async ({ request }) => {
				authorization = request.headers.get("Authorization");
				body = new URLSearchParams(await request.text());
				return HttpResponse.json({ access_token: "m2m", token_type: "Bearer" });
			}),
		);

		let strategy = new OAuth2Strategy(options, verify);
		let tokens = await strategy.clientCredentials({
			scopes: ["read:reports"],
			audience: "https://api.example.com",
			resource: "https://api.example.com",
		});

		expect(tokens.accessToken()).toBe("m2m");
		expect(authorization).toStartWith("Basic ");
		expect(Object.fromEntries(body!)).toEqual({
			grant_type: "client_credentials",
			scope: "read:reports",
			audience: "https://api.example.com",
			resource: "https://api.example.com",
		});
	});

	test("exchanges a token (RFC 8693)", async () => {
		let body: URLSearchParams | undefined;
		server.use(
			http.post(options.tokenEndpoint, async ({ request }) => {
				body = new URLSearchParams(await request.text());
				return HttpResponse.json({
					access_token: "exchanged",
					issued_token_type: OAuth2Strategy.TokenType.AccessToken,
					token_type: "Bearer",
				});
			}),
		);

		let strategy = new OAuth2Strategy(options, verify);
		let tokens = await strategy.exchangeToken({
			subjectToken: "user-token",
			subjectTokenType: OAuth2Strategy.TokenType.AccessToken,
			actorToken: "service-token",
			audience: "https://downstream.example",
			scopes: ["read"],
		});

		expect(tokens.accessToken()).toBe("exchanged");
		expect(Object.fromEntries(body!)).toEqual({
			grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
			subject_token: "user-token",
			subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
			actor_token: "service-token",
			actor_token_type: "urn:ietf:params:oauth:token-type:access_token",
			audience: "https://downstream.example",
			scope: "read",
		});
	});

	describe("device authorization grant", () => {
		let deviceOptions = {
			...options,
			deviceAuthorizationEndpoint: "https://example.app/device",
		};

		test("requests a device authorization", async () => {
			let body: URLSearchParams | undefined;
			server.use(
				http.post("https://example.app/device", async ({ request }) => {
					body = new URLSearchParams(await request.text());
					return HttpResponse.json({
						device_code: "device",
						user_code: "ABCD-EFGH",
						verification_uri: "https://example.app/activate",
						expires_in: 600,
						interval: 5,
					});
				}),
			);

			let strategy = new OAuth2Strategy(deviceOptions, verify);
			let authorization = await strategy.requestDeviceAuthorization();

			expect(authorization.user_code).toBe("ABCD-EFGH");
			expect(body?.get("scope")).toBe(options.scopes.join(" "));
		});

		test("rejects a device authorization without expires_in", async () => {
			server.use(
				http.post("https://example.app/device", () =>
					HttpResponse.json({
						device_code: "device",
						user_code: "ABCD-EFGH",
						verification_uri: "https://example.app/activate",
					}),
				),
			);

			let strategy = new OAuth2Strategy(deviceOptions, verify);
			await expect(strategy.requestDeviceAuthorization()).rejects.toThrow(
				"Missing or invalid 'expires_in' field",
			);
		});

		test("waits until the user approves, slowing down when asked", async () => {
			let answers = ["authorization_pending", "slow_down", null];
			let bodies: URLSearchParams[] = [];
			server.use(
				http.post(options.tokenEndpoint, async ({ request }) => {
					bodies.push(new URLSearchParams(await request.text()));
					let error = answers.shift();
					if (error) return HttpResponse.json({ error }, { status: 400 });
					return HttpResponse.json({ access_token: "a", token_type: "Bearer" });
				}),
			);

			let delays: number[] = [];
			let realSetTimeout = globalThis.setTimeout;
			globalThis.setTimeout = ((fn: () => void, ms: number) => {
				delays.push(ms);
				return realSetTimeout(fn, 0);
			}) as typeof setTimeout;

			try {
				let strategy = new OAuth2Strategy(deviceOptions, verify);
				let tokens = await strategy.waitForDeviceAuthorization({
					device_code: "device",
					user_code: "ABCD-EFGH",
					verification_uri: "https://example.app/activate",
					expires_in: 600,
					interval: 2,
				});
				expect(tokens.accessToken()).toBe("a");
			} finally {
				globalThis.setTimeout = realSetTimeout;
			}

			expect(delays).toEqual([2000, 2000, 7000]);
			expect(bodies[0]?.get("grant_type")).toBe(
				"urn:ietf:params:oauth:grant-type:device_code",
			);
			expect(bodies[0]?.get("device_code")).toBe("device");
		});

		test("stops when the user denies", async () => {
			server.use(
				http.post(options.tokenEndpoint, () =>
					HttpResponse.json({ error: "access_denied" }, { status: 400 }),
				),
			);

			let strategy = new OAuth2Strategy(deviceOptions, verify);
			let error = await strategy
				.waitForDeviceAuthorization({
					device_code: "device",
					user_code: "ABCD-EFGH",
					verification_uri: "https://example.app/activate",
					expires_in: 600,
					interval: 0,
				})
				.catch((error: unknown) => error);

			expect(error).toBeInstanceOf(OAuth2RequestError);
			expect((error as OAuth2RequestError).code).toBe("access_denied");
		});

		test("can be aborted", async () => {
			let strategy = new OAuth2Strategy(deviceOptions, verify);
			let controller = new AbortController();
			controller.abort(new Error("cancelled"));
			await expect(
				strategy.waitForDeviceAuthorization(
					{
						device_code: "device",
						user_code: "ABCD-EFGH",
						verification_uri: "https://example.app/activate",
						expires_in: 600,
					},
					{ signal: controller.signal },
				),
			).rejects.toThrow("cancelled");
		});
	});

	test("calls verify with the tokens and request", async () => {
		let strategy = new OAuth2Strategy<User>(options, verify);

		let store = new StateStore();
		store.set(
			"random-state" as State,
			"random-code-verifier-0123456789abcdefghijklmnop" as CodeVerifier,
		);

		let cookie = new Cookie();
		cookie.set(store.toSetCookie()?.name as string, store.toString());

		let request = new Request(
			"https://example.com/callback?state=random-state&code=random-code",
			{ headers: { cookie: cookie.toString() } },
		);

		await strategy.authenticate(request);

		expect(verify).toHaveBeenCalled();
	});

	test("returns the result of verify", () => {
		let user = { id: "123" };
		verify.mockResolvedValueOnce(user);

		let strategy = new OAuth2Strategy<User>(options, verify);

		let store = new StateStore();
		store.set(
			"random-state" as State,
			"random-code-verifier-0123456789abcdefghijklmnop" as CodeVerifier,
		);

		let cookie = new Cookie();
		cookie.set(store.toSetCookie()?.name as string, store.toString());

		let request = new Request(
			"https://example.com/callback?state=random-state&code=random-code",
			{ headers: { cookie: cookie.toString() } },
		);

		expect(strategy.authenticate(request)).resolves.toEqual(user);
	});

	test("sends the client secret in the body with client_secret_post", async () => {
		let handler = mock(async ({ request }: { request: Request }) => {
			let body = new URLSearchParams(await request.text());
			expect(request.headers.has("Authorization")).toBe(false);
			expect(body.get("client_id")).toBe(options.clientId);
			expect(body.get("client_secret")).toBe(options.clientSecret);
			expect(body.get("code")).toBe("random-code");
			return HttpResponse.json({
				access_token: "mocked",
				expires_in: 3600,
				token_type: "Bearer",
			});
		});

		server.use(http.post("https://example.app/token", handler));

		let strategy = new OAuth2Strategy<User>(
			{ ...options, tokenEndpointAuthMethod: "client_secret_post" },
			verify,
		);

		let store = new StateStore();
		store.set(
			"random-state" as State,
			"random-code-verifier-0123456789abcdefghijklmnop" as CodeVerifier,
		);

		let cookie = new Cookie();
		cookie.set(store.toSetCookie()?.name as string, store.toString());

		let request = new Request(
			"https://example.com/callback?state=random-state&code=random-code",
			{ headers: { cookie: cookie.toString() } },
		);

		await strategy.authenticate(request);

		expect(handler).toHaveBeenCalledTimes(1);
		expect(verify).toHaveBeenCalled();
	});

	test("discovers provider configuration", async () => {
		let handler = mock().mockImplementationOnce(() =>
			HttpResponse.json({
				issuer: "https://accounts.google.com",
				authorization_endpoint: "https://accounts.google.com/o/oauth2/v2/auth",
				token_endpoint: "https://oauth2.googleapis.com/token",
				revocation_endpoint: "https://oauth2.googleapis.com/revoke",
				code_challenge_methods_supported: ["plain", "S256"],
			}),
		);

		server.use(
			http.get(
				"https://accounts.google.com/.well-known/openid-configuration",
				handler,
			),
		);

		await OAuth2Strategy.discover(
			"https://accounts.google.com",
			{
				clientId: options.clientId,
				clientSecret: options.clientSecret,
				redirectURI: options.redirectURI,
				scopes: options.scopes,
			},
			verify,
		);

		expect(handler).toHaveBeenCalledTimes(1);
	});

	test("discover uses S256 even if the provider only lists plain", async () => {
		let fetch = async () =>
			Response.json({
				issuer: "https://idp.example",
				authorization_endpoint: "https://idp.example/authorize",
				token_endpoint: "https://idp.example/token",
				code_challenge_methods_supported: ["plain"],
			});

		let strategy = await OAuth2Strategy.discover(
			"https://idp.example",
			{
				clientId: options.clientId,
				clientSecret: options.clientSecret,
				redirectURI: options.redirectURI,
				scopes: options.scopes,
				fetch: fetch as unknown as typeof globalThis.fetch,
			},
			verify,
		);

		let response = await catchResponse(
			strategy.authenticate(new Request("https://remix.auth/login")),
		);
		let redirect = new URL(response.headers.get("location")!);
		expect(redirect.searchParams.get("code_challenge_method")).toBe("S256");
	});

	test.each([
		[undefined, "client_secret_basic"],
		[["client_secret_post", "client_secret_basic"], "client_secret_basic"],
		[["private_key_jwt", "client_secret_post"], "client_secret_post"],
	] as const)(
		"discover picks the token endpoint auth method from %p",
		async (supported, expected) => {
			let body: URLSearchParams | undefined;
			let headers: Headers | undefined;
			let fetch = async (input: RequestInfo | URL) => {
				if (input instanceof Request) {
					headers = input.headers;
					body = new URLSearchParams(await input.text());
					return Response.json({ access_token: "a", token_type: "Bearer" });
				}
				return Response.json({
					issuer: "https://idp.example",
					authorization_endpoint: "https://idp.example/authorize",
					token_endpoint: "https://idp.example/token",
					token_endpoint_auth_methods_supported: supported,
				});
			};

			let strategy = await OAuth2Strategy.discover(
				"https://idp.example",
				{
					clientId: options.clientId,
					clientSecret: options.clientSecret,
					redirectURI: options.redirectURI,
					scopes: options.scopes,
					fetch: fetch as unknown as typeof globalThis.fetch,
				},
				verify,
			);

			await strategy.refreshToken("refresh");

			if (expected === "client_secret_basic") {
				expect(headers?.get("Authorization")).toStartWith("Basic ");
			} else {
				expect(body?.get("client_secret")).toBe(options.clientSecret);
			}
		},
	);

	test("discover uses the mTLS endpoint aliases with tls_client_auth", async () => {
		let requested: string[] = [];
		let fetch = async (input: RequestInfo | URL) => {
			if (input instanceof Request) {
				requested.push(input.url);
				return Response.json({ access_token: "a", token_type: "Bearer" });
			}
			return Response.json({
				issuer: "https://idp.example",
				authorization_endpoint: "https://idp.example/authorize",
				token_endpoint: "https://idp.example/token",
				mtls_endpoint_aliases: {
					token_endpoint: "https://mtls.idp.example/token",
				},
			});
		};

		for (let tokenEndpointAuthMethod of [
			"tls_client_auth",
			"client_secret_basic",
		] as const) {
			let strategy = await OAuth2Strategy.discover(
				"https://idp.example",
				{
					clientId: options.clientId,
					clientSecret: null,
					redirectURI: options.redirectURI,
					scopes: options.scopes,
					tokenEndpointAuthMethod,
					fetch: fetch as unknown as typeof globalThis.fetch,
				},
				verify,
			);
			await strategy.refreshToken("refresh");
		}

		expect(requested).toEqual([
			"https://mtls.idp.example/token",
			"https://idp.example/token",
		]);
	});

	test("discover in a subclass returns the subclass", async () => {
		class SubStrategy<U> extends OAuth2Strategy<U> {}

		let handler = mock().mockImplementationOnce(() =>
			HttpResponse.json({
				issuer: "https://accounts.google.com",
				authorization_endpoint: "https://accounts.google.com/o/oauth2/v2/auth",
				token_endpoint: "https://oauth2.googleapis.com/token",
				revocation_endpoint: "https://oauth2.googleapis.com/revoke",
				code_challenge_methods_supported: ["plain", "S256"],
			}),
		);

		server.use(
			http.get(
				"https://accounts.google.com/.well-known/openid-configuration",
				handler,
			),
		);

		let strategy = await SubStrategy.discover<User, SubStrategy<User>>(
			"https://accounts.google.com",
			{
				clientId: options.clientId,
				clientSecret: options.clientSecret,
				redirectURI: options.redirectURI,
				scopes: options.scopes,
			},
			verify,
		);

		expect(strategy).toBeInstanceOf(SubStrategy);
		expect(handler).toHaveBeenCalledTimes(1);
	});

	test("handles race condition of state and code verifier", async () => {
		let verify = mock().mockImplementation(() => ({ id: "123" }));
		let strategy = new OAuth2Strategy<User>(options, verify);

		let responses = await Promise.all(
			Array.from({ length: random() }, () =>
				catchResponse(
					strategy.authenticate(new Request("https://remix.auth/login")),
				),
			),
		);

		let setCookies: SetCookie[] = responses
			.flatMap((res) => res.headers.getSetCookie())
			.map((header) => new SetCookie(header));

		let cookie = new Cookie();

		for (let setCookie of setCookies) {
			cookie.set(setCookie.name as string, setCookie.value as string);
		}

		let urls = setCookies.map((setCookie) => {
			let params = new URLSearchParams(setCookie.value);
			let url = new URL("https://remix.auth/callback");
			url.searchParams.set("state", params.get("state") as string);
			url.searchParams.set("code", crypto.randomUUID());
			return url;
		});

		await Promise.all(
			urls.map((url) =>
				strategy.authenticate(
					new Request(url, { headers: { cookie: cookie.toString() } }),
				),
			),
		);

		expect(verify).toHaveBeenCalledTimes(responses.length);
	});

	test("override audience per authentication", async () => {
		let strategy = new OAuth2Strategy<User>(options, verify);

		let request = new Request("https://remix.auth/login");

		let response = await catchResponse(
			strategy.authenticate(request, {
				audience: "custom-audience.example.com",
			}),
		);

		let redirect = new URL(response.headers.get("location")!);

		expect(redirect.searchParams.get("audience")).toBe(
			"custom-audience.example.com",
		);
	});

	test("override scopes per authentication", async () => {
		let strategy = new OAuth2Strategy<User>(options, verify);

		let request = new Request("https://remix.auth/login");

		let response = await catchResponse(
			strategy.authenticate(request, {
				scopes: ["custom:scope1", "custom:scope2"],
			}),
		);

		let redirect = new URL(response.headers.get("location")!);

		expect(redirect.searchParams.get("scope")).toBe(
			"custom:scope1 custom:scope2",
		);
	});

	test("adds prompt parameter as string", async () => {
		let strategy = new OAuth2Strategy<User>(options, verify);

		let request = new Request("https://remix.auth/login");

		let response = await catchResponse(
			strategy.authenticate(request, {
				prompt: "login",
			}),
		);

		let redirect = new URL(response.headers.get("location")!);

		expect(redirect.searchParams.get("prompt")).toBe("login");
	});

	test("adds prompt parameter as array", async () => {
		let strategy = new OAuth2Strategy<User>(options, verify);

		let request = new Request("https://remix.auth/login");

		let response = await catchResponse(
			strategy.authenticate(request, {
				prompt: ["login", "consent"],
			}),
		);

		let redirect = new URL(response.headers.get("location")!);

		expect(redirect.searchParams.get("prompt")).toBe("login consent");
	});

	test("adds max_age parameter", async () => {
		let strategy = new OAuth2Strategy<User>(options, verify);

		let request = new Request("https://remix.auth/login");

		let response = await catchResponse(
			strategy.authenticate(request, {
				maxAge: 3600,
			}),
		);

		let redirect = new URL(response.headers.get("location")!);

		expect(redirect.searchParams.get("max_age")).toBe("3600");
	});

	test("adds login_hint parameter", async () => {
		let strategy = new OAuth2Strategy<User>(options, verify);

		let request = new Request("https://remix.auth/login");

		let response = await catchResponse(
			strategy.authenticate(request, {
				loginHint: "user@example.com",
			}),
		);

		let redirect = new URL(response.headers.get("location")!);

		expect(redirect.searchParams.get("login_hint")).toBe("user@example.com");
	});

	test("adds ui_locales parameter as string", async () => {
		let strategy = new OAuth2Strategy<User>(options, verify);

		let request = new Request("https://remix.auth/login");

		let response = await catchResponse(
			strategy.authenticate(request, {
				uiLocales: "en-US es-ES",
			}),
		);

		let redirect = new URL(response.headers.get("location")!);

		expect(redirect.searchParams.get("ui_locales")).toBe("en-US es-ES");
	});

	test("adds ui_locales parameter as array", async () => {
		let strategy = new OAuth2Strategy<User>(options, verify);

		let request = new Request("https://remix.auth/login");

		let response = await catchResponse(
			strategy.authenticate(request, {
				uiLocales: ["en-US", "es-ES", "fr-FR"],
			}),
		);

		let redirect = new URL(response.headers.get("location")!);

		expect(redirect.searchParams.get("ui_locales")).toBe("en-US es-ES fr-FR");
	});

	test("adds acr_values parameter", async () => {
		let strategy = new OAuth2Strategy<User>(options, verify);

		let request = new Request("https://remix.auth/login");

		let response = await catchResponse(
			strategy.authenticate(request, {
				acrValues: "urn:mace:incommon:iap:silver",
			}),
		);

		let redirect = new URL(response.headers.get("location")!);

		expect(redirect.searchParams.get("acr_values")).toBe(
			"urn:mace:incommon:iap:silver",
		);
	});

	test("adds claims parameter", async () => {
		let strategy = new OAuth2Strategy<User>(options, verify);

		let request = new Request("https://remix.auth/login");

		let claimsObject = {
			userinfo: { email: { essential: true } },
			id_token: { name: null },
		};

		let response = await catchResponse(
			strategy.authenticate(request, {
				claims: claimsObject,
			}),
		);

		let redirect = new URL(response.headers.get("location")!);

		expect(redirect.searchParams.get("claims")).toBe(
			JSON.stringify(claimsObject),
		);
	});

	test("adds id_token_hint parameter", async () => {
		let strategy = new OAuth2Strategy<User>(options, verify);

		let request = new Request("https://remix.auth/login");

		let response = await catchResponse(
			strategy.authenticate(request, {
				idTokenHint: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
			}),
		);

		let redirect = new URL(response.headers.get("location")!);

		expect(redirect.searchParams.get("id_token_hint")).toBe(
			"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
		);
	});

	test("adds resource parameter as string", async () => {
		let strategy = new OAuth2Strategy<User>(options, verify);

		let request = new Request("https://remix.auth/login");

		let response = await catchResponse(
			strategy.authenticate(request, {
				resource: "https://api.example.com",
			}),
		);

		let redirect = new URL(response.headers.get("location")!);

		expect(redirect.searchParams.get("resource")).toBe(
			"https://api.example.com",
		);
	});

	test("adds resource parameter as array", async () => {
		let strategy = new OAuth2Strategy<User>(options, verify);

		let request = new Request("https://remix.auth/login");

		let response = await catchResponse(
			strategy.authenticate(request, {
				resource: ["https://api.example.com", "https://internal.example.com"],
			}),
		);

		let redirect = new URL(response.headers.get("location")!);

		expect(redirect.searchParams.getAll("resource")).toEqual([
			"https://api.example.com",
			"https://internal.example.com",
		]);
	});

	test("sets a host-only state cookie", async () => {
		let strategy = new OAuth2Strategy<User>(options, verify);

		let response = await catchResponse(
			strategy.authenticate(new Request("https://remix.auth/login")),
		);

		let setCookie = new SetCookie(response.headers.get("set-cookie") ?? "");

		expect(setCookie.name).toMatch(
			/^__Host-oauth2:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
		);
		expect(setCookie.secure).toBe(true);
		expect(setCookie.httpOnly).toBe(true);
		expect(setCookie.path).toBe("/");
		expect(setCookie.sameSite).toBe("Lax");
		expect(setCookie.domain).toBeUndefined();
		expect(setCookie.maxAge).toBe(300);
	});

	test("uses the configured name under the host prefix", async () => {
		let strategy = new OAuth2Strategy<User>(
			{ ...options, cookie: "custom" },
			verify,
		);

		let response = await catchResponse(
			strategy.authenticate(new Request("https://remix.auth/login")),
		);

		let setCookie = new SetCookie(response.headers.get("set-cookie") ?? "");

		expect(setCookie.name).toMatch(/^__Host-custom:[0-9a-f-]{36}$/);
		expect(setCookie.secure).toBe(true);
	});

	test("keeps compatible cookie attributes with the host prefix", async () => {
		let strategy = new OAuth2Strategy<User>(
			{
				...options,
				cookie: {
					name: "oauth2",
					maxAge: 120,
					sameSite: "lax",
					path: "/auth",
				},
			},
			verify,
		);

		let response = await catchResponse(
			strategy.authenticate(new Request("https://remix.auth/login")),
		);

		let setCookie = new SetCookie(response.headers.get("set-cookie") ?? "");

		expect(setCookie.name).toMatch(/^__Host-oauth2:/);
		expect(setCookie.maxAge).toBe(120);
		expect(setCookie.sameSite).toBe("Lax");
		expect(setCookie.path).toBe("/");
		expect(setCookie.secure).toBe(true);
		expect(setCookie.domain).toBeUndefined();
	});

	test("omits the host prefix when secure is disabled", async () => {
		let strategy = new OAuth2Strategy<User>(
			{ ...options, cookie: { name: "oauth2", secure: false } },
			verify,
		);

		let response = await catchResponse(
			strategy.authenticate(new Request("https://remix.auth/login")),
		);

		let setCookie = new SetCookie(response.headers.get("set-cookie") ?? "");

		expect(setCookie.name).toMatch(
			/^oauth2:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
		);
		expect(setCookie.secure).toBeUndefined();
		expect(setCookie.domain).toBeUndefined();
	});

	test("keeps an explicit host prefix when secure or domain is set", async () => {
		let strategy = new OAuth2Strategy<User>(
			{
				...options,
				cookie: {
					name: "__Host-oauth2",
					secure: false,
					domain: "example.com",
				},
			},
			verify,
		);

		let response = await catchResponse(
			strategy.authenticate(new Request("https://remix.auth/login")),
		);

		let setCookie = new SetCookie(response.headers.get("set-cookie") ?? "");

		expect(setCookie.name).toMatch(/^__Host-oauth2:[0-9a-f-]{36}$/);
		expect(setCookie.secure).toBe(true);
		expect(setCookie.path).toBe("/");
		expect(setCookie.domain).toBeUndefined();
	});

	test("omits the host prefix when a domain is set", async () => {
		let strategy = new OAuth2Strategy<User>(
			{ ...options, cookie: { name: "oauth2", domain: "example.com" } },
			verify,
		);

		let response = await catchResponse(
			strategy.authenticate(new Request("https://remix.auth/login")),
		);

		let setCookie = new SetCookie(response.headers.get("set-cookie") ?? "");

		expect(setCookie.name).toMatch(/^oauth2:[0-9a-f-]{36}$/);
		expect(setCookie.domain).toBe("example.com");
		expect(setCookie.secure).toBe(true);
		expect(setCookie.name?.startsWith("__Host-")).toBe(false);
	});

	test("does not accept a cookie that only shares the state cookie prefix", async () => {
		let verify = mock().mockResolvedValue({ id: "attacker" });
		let strategy = new OAuth2Strategy<User>(options, verify);

		let planted = new StateStore();
		planted.set(
			"planted-state" as State,
			"planted-verifier-0123456789abcdefghijklmnopqr" as CodeVerifier,
		);

		let cookie = new Cookie();
		cookie.set("oauth2", planted.toString());
		cookie.set(`oauth2:${crypto.randomUUID()}`, planted.toString());
		cookie.set("oauth2-planted", planted.toString());
		cookie.set(`__Host-oauth2-${crypto.randomUUID()}`, planted.toString());
		cookie.set(`__host-oauth2:${crypto.randomUUID()}`, planted.toString());

		let request = new Request(
			"https://example.com/callback?state=planted-state&code=random-code",
			{ headers: { cookie: cookie.toString() } },
		);

		await expect(strategy.authenticate(request)).rejects.toThrow(
			new ReferenceError("Missing state on cookie."),
		);
		expect(verify).not.toHaveBeenCalled();
	});

	test("ignores an extra prefixed cookie alongside the state cookie", async () => {
		let verify = mock().mockResolvedValue({ id: "user" });
		let strategy = new OAuth2Strategy<User>(options, verify);

		let response = await catchResponse(
			strategy.authenticate(new Request("https://remix.auth/login")),
		);
		let setCookie = new SetCookie(response.headers.get("set-cookie") ?? "");
		let state = new URLSearchParams(setCookie.value).get("state");

		let planted = new StateStore();
		planted.set(
			"planted-state" as State,
			"planted-verifier-0123456789abcdefghijklmnopqr" as CodeVerifier,
		);

		let cookie = new Cookie();
		cookie.set(setCookie.name as string, setCookie.value as string);
		cookie.set("oauth2", planted.toString());
		cookie.set(`oauth2:${crypto.randomUUID()}`, planted.toString());
		cookie.set("oauth2-planted", planted.toString());

		let headers = { cookie: cookie.toString() };

		await expect(
			strategy.authenticate(
				new Request(
					"https://example.com/callback?state=planted-state&code=random-code",
					{ headers },
				),
			),
		).rejects.toThrow(
			new RangeError("State in URL doesn't match state in cookie."),
		);

		await expect(
			strategy.authenticate(
				new Request(
					`https://example.com/callback?state=${state}&code=random-code`,
					{ headers },
				),
			),
		).resolves.toEqual({ id: "user" });
		expect(verify).toHaveBeenCalledTimes(1);
	});

	test("still requires the full cookie name when secure is disabled", async () => {
		let verify = mock().mockResolvedValue({ id: "user" });
		let strategy = new OAuth2Strategy<User>(
			{ ...options, cookie: { name: "oauth2", secure: false } },
			verify,
		);

		let store = new StateStore();
		store.set(
			"random-state" as State,
			"random-code-verifier-0123456789abcdefghijklmnop" as CodeVerifier,
		);

		let ignored = new Cookie();
		ignored.set("oauth2", store.toString());
		ignored.set("oauth2-planted", store.toString());
		ignored.set(`__Host-oauth2:${crypto.randomUUID()}`, store.toString());

		await expect(
			strategy.authenticate(
				new Request(
					"https://example.com/callback?state=random-state&code=random-code",
					{ headers: { cookie: ignored.toString() } },
				),
			),
		).rejects.toThrow(new ReferenceError("Missing state on cookie."));

		let accepted = new Cookie();
		accepted.set(`oauth2:${crypto.randomUUID()}`, store.toString());

		await expect(
			strategy.authenticate(
				new Request(
					"https://example.com/callback?state=random-state&code=random-code",
					{ headers: { cookie: accepted.toString() } },
				),
			),
		).resolves.toEqual({ id: "user" });
	});

	test("combines multiple OIDC parameters", async () => {
		let strategy = new OAuth2Strategy<User>(options, verify);

		let request = new Request("https://remix.auth/login");

		let response = await catchResponse(
			strategy.authenticate(request, {
				prompt: "login",
				maxAge: 1800,
				loginHint: "user@example.com",
				uiLocales: ["en-US", "fr-FR"],
			}),
		);

		let redirect = new URL(response.headers.get("location")!);

		expect(redirect.searchParams.get("prompt")).toBe("login");
		expect(redirect.searchParams.get("max_age")).toBe("1800");
		expect(redirect.searchParams.get("login_hint")).toBe("user@example.com");
		expect(redirect.searchParams.get("ui_locales")).toBe("en-US fr-FR");
	});
});

function callbackRequest(
	url = "https://example.com/callback?state=random-state&code=random-code",
	state = "random-state",
	verifier = "random-code-verifier-0123456789abcdefghijklmnop",
) {
	let store = new StateStore();
	store.set(state as State, verifier as CodeVerifier);
	let cookie = new Cookie();
	cookie.set(store.toSetCookie().name as string, store.toString());
	return new Request(url, { headers: { cookie: cookie.toString() } });
}

function isResponse(value: unknown): value is Response {
	return value instanceof Response;
}

async function catchResponse(promise: Promise<unknown>) {
	try {
		await promise;
		throw new Error("Should have failed.");
	} catch (error) {
		if (isResponse(error)) return error;
		throw error;
	}
}

function random(min = 1, max = 10) {
	return Math.floor(Math.random() * (max - min + 1)) + min;
}
