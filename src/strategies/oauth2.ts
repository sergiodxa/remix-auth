import { iife } from "@sdxc/iife";
import { JWT } from "@sdxc/jwt";
import type { Jsonify } from "type-fest";
import { Strategy } from "../strategy.js";
import { createRedirectResponse as redirect } from "@remix-run/response/redirect";
import {
	type State,
	StateStore,
	isCodeVerifier,
	isState,
} from "../lib/state-store.js";
import type { SetCookieInit } from "@remix-run/headers";
import { arrayify } from "../lib/arrayify.js";
import {
	CodeChallengeMethod,
	type Fetch,
	type FetchOptions,
	OAuth2Client,
	OAuth2FetchError,
	OAuth2RequestError,
	type OAuth2Tokens,
	type TokenEndpointAuthMethod,
	type ActiveTokenIntrospection,
	type InactiveTokenIntrospection,
	type DeviceAuthorization,
	type SigningKey,
	type TokenIntrospection,
	type TokenTypeHint,
	UnexpectedErrorResponseBodyError,
	UnexpectedResponseError,
	IDTokenValidationError,
	type IDTokenClaims,
	OAuth2DiscoveryError,
	fetchMetadata,
	JWKSError,
	type RemoteJWKSet,
	createRemoteJWKSet,
	isSignatureError,
	toJWKSError,
	isHMACAlgorithm,
	isJWSAlgorithm,
	DPoP,
	type DPoPOptions,
	validateIDTokenClaims,
	fetchUserInfo,
	type UserInfo,
	UserInfoError,
	generateCodeVerifier,
	generateState,
} from "../lib/oauth2/index.js";

type URLConstructor = ConstructorParameters<typeof URL>[0];

export {
	UserInfoError,
	IDTokenValidationError,
	JWKSError,
	OAuth2DiscoveryError,
	OAuth2FetchError,
	OAuth2RequestError,
	CodeChallengeMethod,
	UnexpectedResponseError,
	UnexpectedErrorResponseBodyError,
	StateStore,
};

export type {
	DeviceAuthorization,
	DPoPOptions,
	SigningKey,
	UserInfo,
	Fetch,
	FetchOptions,
	IDTokenClaims,
	OAuth2Tokens,
	TokenEndpointAuthMethod,
	ActiveTokenIntrospection,
	InactiveTokenIntrospection,
	TokenIntrospection,
	TokenTypeHint,
};

/**
 * Valid prompt values for OIDC authentication requests.
 * @see {@link OAuth2Strategy.Prompt} for detailed documentation.
 */
export type Prompt = OAuth2Strategy.Prompt;

/**
 * A strategy for authenticating users using the OAuth 2.0 authorization flow.
 *
 * @template SessionData - The type of data to be stored in the session upon successful authentication.
 * @extends Strategy
 */
export class OAuth2Strategy<SessionData> extends Strategy<
	SessionData,
	OAuth2Strategy.CallbackOptions
> {
	protected client: OAuth2Client;
	protected dpop: DPoP | undefined;

	constructor(
		protected options: OAuth2Strategy.ConstructorOptions,
		callback: Strategy.CallbackFunction<
			SessionData,
			OAuth2Strategy.CallbackOptions
		>,
	) {
		super(callback);

		this.dpop = options.dpop ? new DPoP(options.dpop) : undefined;

		this.client = new OAuth2Client(
			options.clientId,
			options.clientSecret,
			options.redirectURI?.toString() ?? null,
			options.tokenEndpointAuthMethod ?? "client_secret_basic",
			{
				fetch: options.fetch,
				timeout: options.timeout,
				clientAssertionAudience: options.clientAssertionAudience?.toString(),
				clientAssertionKey: options.clientAssertionKey,
				dpop: this.dpop,
			},
		);
	}

	private get cookieName() {
		if (typeof this.options.cookie === "string") {
			// Empty string is treated as unset and falls back to the default name.
			return this.options.cookie || "oauth2";
		}
		return this.options.cookie?.name || "oauth2";
	}

	private get cookieOptions(): Omit<SetCookieInit, "value"> {
		// `typeof null === "object"` in JS, so exclude null explicitly.
		let cookie: Omit<SetCookieInit, "value"> =
			this.options.cookie == null || typeof this.options.cookie !== "object"
				? {}
				: this.options.cookie;

		// With form_post the provider sends the user back with a cross-site
		// POST, and browsers only attach SameSite=None cookies to it.
		if (this.options.responseMode === "form_post" && !cookie.sameSite) {
			return { ...cookie, sameSite: "None" };
		}

		return cookie;
	}

	/**
	 * Read the authorization response parameters. With `form_post` they come
	 * in the body of a POST request, otherwise in the URL query string.
	 */
	private async callbackParams(request: Request): Promise<URLSearchParams> {
		let url = new URL(request.url);
		if (request.method !== "POST") return url.searchParams;

		let contentType = request.headers.get("Content-Type") ?? "";
		if (!contentType.startsWith("application/x-www-form-urlencoded")) {
			return url.searchParams;
		}

		if (request.bodyUsed) return url.searchParams;
		let body = new URLSearchParams(await request.clone().text());
		return body.has("state") ? body : url.searchParams;
	}

	/**
	 * This method handles the specific authentication flow for the strategy.
	 * It extracts the necessary information from the request, validates it,
	 * and calls the callback function to authenticate the user.
	 *
	 * @param request - The incoming request to authenticate
	 * @param options - Override options for this authentication request
	 * @returns A promise that resolves to the authenticated session data
	 * @throws Appropriate error if authentication fails
	 */
	override async authenticate(
		request: Request,
		options: OAuth2Strategy.AuthenticateOptions = {},
	): Promise<SessionData> {
		let params = await this.callbackParams(request);

		let stateFromURL = params.get("state");

		if (!this.isCallbackRequest(request, stateFromURL)) {
			let { state, codeVerifier, nonce, url } =
				await this.createAuthorizationURL(options.scopes);

			let audience = arrayify(options.audience ?? this.options.audience ?? []);
			for (let aud of audience) {
				if (aud.length > 0) url.searchParams.append("audience", aud);
			}

			if (this.dpop) {
				// Bind the authorization code to the DPoP key.
				url.searchParams.set("dpop_jkt", await this.dpop.thumbprint());
			}

			if (this.options.responseMode && this.options.responseMode !== "query") {
				url.searchParams.set("response_mode", this.options.responseMode);
			}

			if (options.prompt) {
				url.searchParams.set("prompt", arrayify(options.prompt).join(" "));
			}

			if (options.maxAge !== undefined && options.maxAge >= 0) {
				url.searchParams.set("max_age", options.maxAge.toString());
			}

			if (options.loginHint) {
				url.searchParams.set("login_hint", options.loginHint);
			}

			if (options.uiLocales) {
				url.searchParams.set(
					"ui_locales",
					arrayify(options.uiLocales).join(" "),
				);
			}

			if (options.acrValues) {
				url.searchParams.set("acr_values", options.acrValues);
			}

			if (options.claims) {
				url.searchParams.set("claims", JSON.stringify(options.claims));
			}

			if (options.idTokenHint) {
				url.searchParams.set("id_token_hint", options.idTokenHint);
			}

			for (let [key, value] of resourceParams(
				options.resource ?? this.options.resource,
			)) {
				url.searchParams.append(key, value);
			}

			url.search = this.authorizationParams(
				url.searchParams,
				request,
				options,
			).toString();

			let store = StateStore.fromRequest(
				request,
				this.cookieName,
				this.cookieOptions,
			);
			let { requestObjectSigningKey } = this.options;
			if (requestObjectSigningKey) {
				url = await this.createRequestObject(url, requestObjectSigningKey);
			}

			if (this.options.pushedAuthorizationRequests) {
				url = await this.pushAuthorizationRequest(url);
			}

			store.set(state, codeVerifier, nonce);

			throw redirect(url.toString(), {
				headers: {
					"Set-Cookie": store
						.toSetCookie(this.cookieName, this.cookieOptions)
						.toString(),
				},
			});
		}

		if (stateFromURL === null) {
			throw new ReferenceError("Missing state on URL.");
		}

		let store = StateStore.fromRequest(
			request,
			this.cookieName,
			this.cookieOptions,
		);

		if (!store.has()) {
			throw new ReferenceError("Missing state on cookie.");
		}

		if (!isState(stateFromURL) || !store.has(stateFromURL)) {
			throw new RangeError("State in URL doesn't match state in cookie.");
		}

		// RFC 9207: the issuer in the response tells which provider sent it, so
		// a response from another provider (a mix-up attack) is rejected
		// before the code or error is used.
		let iss = params.get("iss");
		if (iss !== null) {
			if (this.options.issuer && iss !== this.options.issuer) {
				throw new RangeError(
					"Issuer in the authorization response doesn't match the expected issuer.",
				);
			}
		} else if (this.options.requireIssuerParameter) {
			throw new ReferenceError("Missing issuer in the authorization response.");
		}

		let error = params.get("error");

		if (error) {
			let description = params.get("error_description");
			let uri = params.get("error_uri");
			throw new OAuth2RequestError(error, description, uri, stateFromURL);
		}

		let code = params.get("code");

		if (!code) throw new ReferenceError("Missing code in the URL");

		let codeVerifier = store.get(stateFromURL);

		if (!codeVerifier) {
			throw new ReferenceError("Missing code verifier on cookie.");
		}

		let tokens = await this.validateAuthorizationCode(
			code,
			codeVerifier,
			resourceParams(options.resource ?? this.options.resource),
		);

		if (this.options.validateIDToken && tokens.hasIdToken()) {
			validateIDTokenClaims(tokens.idToken(), {
				clientId: this.options.clientId,
				issuer: this.options.issuer,
				nonce: store.getNonce(stateFromURL),
				clockTolerance: this.options.clockTolerance ?? 30,
			});
			await this.verifyIDTokenSignature(tokens.idToken());
		}

		// The state cookie is single-use, give the app a header to delete it.
		let headers = this.stateCookieDeletion(store, stateFromURL);

		return await this.callback({ request, tokens, headers });
	}

	/**
	 * Get the headers that delete the state cookie of the flow a callback
	 * request belongs to. Use them when `authenticate` throws on the callback,
	 * so the cookie doesn't stay until it expires. A successful callback
	 * already gets them as `headers`.
	 *
	 * Only the cookie of the request's own `state` is deleted, so sign-ins
	 * running in other tabs keep working. Nothing is added when the request
	 * has no `state` or no cookie for it.
	 *
	 * Pass a `Headers` you already have to append the `Set-Cookie` to it;
	 * the same instance is returned.
	 *
	 * @example
	 * export async function loader({ request }: Route.LoaderArgs) {
	 *   try {
	 *     let { user, headers } = await authenticator.authenticate("provider", request);
	 *     // ...
	 *   } catch (error) {
	 *     if (error instanceof Response) throw error;
	 *     let headers = new Headers({ "Cache-Control": "no-store" });
	 *     await strategy.deleteStateCookie(request, headers);
	 *     return redirect("/login", { headers });
	 *   }
	 * }
	 */
	async deleteStateCookie(
		request: Request,
		headers: Headers = new Headers(),
	): Promise<Headers> {
		let state = (await this.callbackParams(request)).get("state");
		if (state === null || !isState(state)) return headers;

		let store = StateStore.fromRequest(
			request,
			this.cookieName,
			this.cookieOptions,
		);
		return this.stateCookieDeletion(store, state, headers);
	}

	private stateCookieDeletion(
		store: StateStore,
		state: State,
		headers = new Headers(),
	): Headers {
		let deleteCookie = store.toDeleteCookie(state, this.cookieOptions);
		if (deleteCookie) headers.append("Set-Cookie", deleteCookie.toString());
		return headers;
	}

	/**
	 * Whether the request is the provider's redirect back to the app, which
	 * finishes the flow, or a request that starts it.
	 *
	 * By default a request with a `state` parameter is a callback. With
	 * `matchRedirectURIPath` and a `redirectURI`, only a request to its path
	 * is a callback: a request to that path without a `state` fails instead
	 * of starting a new flow, and a `state` parameter on any other path is
	 * ignored.
	 */
	private isCallbackRequest(request: Request, state: string | null): boolean {
		let { redirectURI, matchRedirectURIPath = false } = this.options;
		if (
			!matchRedirectURIPath ||
			redirectURI === null ||
			redirectURI === undefined
		) {
			return state !== null;
		}
		let callbackPath = new URL(redirectURI, request.url).pathname;
		return (
			trimTrailingSlash(new URL(request.url).pathname) ===
			trimTrailingSlash(callbackPath)
		);
	}

	/**
	 * Send the parameters of the authorization URL to the PAR endpoint and
	 * return the URL to redirect to, which only has `client_id` and the
	 * `request_uri` returned by the provider.
	 */
	protected async pushAuthorizationRequest(url: URL): Promise<URL> {
		let endpoint = this.options.pushedAuthorizationRequestEndpoint;
		if (!endpoint) {
			throw new Error("Pushed authorization request endpoint is not set.");
		}

		let { request_uri } = await this.client.pushAuthorizationRequest(
			endpoint.toString(),
			url.searchParams,
		);

		let redirectURL = new URL(url);
		redirectURL.search = "";
		redirectURL.searchParams.set("client_id", this.options.clientId);
		redirectURL.searchParams.set("request_uri", request_uri);
		return redirectURL;
	}

	/**
	 * Move the parameters of the authorization URL into a signed request
	 * object (RFC 9101 JWT-Secured Authorization Request) and return the URL
	 * with `client_id` and `request`. `response_type` and `scope` are kept
	 * outside too, because OpenID Connect requires them in the query.
	 */
	protected async createRequestObject(
		url: URL,
		signingKey: SigningKey,
	): Promise<URL> {
		let { key, alg, kid } = signingKey;
		if (!isJWSAlgorithm(alg)) {
			throw new Error(`Unsupported JWS algorithm: ${alg}`);
		}

		let claims: Record<string, unknown> = {};
		for (let [name, value] of url.searchParams) {
			if (name === "claims") claims[name] = JSON.parse(value);
			else if (name === "max_age") claims[name] = Number(value);
			else if (name in claims)
				claims[name] = arrayify(claims[name]).concat(value);
			else claims[name] = value;
		}

		let now = Math.floor(Date.now() / 1000);
		let requestObject = await new JWT({
			...claims,
			iss: this.options.clientId,
			aud:
				this.options.issuer ??
				new URL(this.options.authorizationEndpoint).origin,
			client_id: this.options.clientId,
			jti: crypto.randomUUID(),
			iat: now,
			nbf: now,
			exp: now + 300,
		}).signWith(key, {
			alg,
			header: {
				typ: "oauth-authz-req+jwt",
				...(kid === undefined ? {} : { kid }),
			},
		});

		let requestURL = new URL(url);
		requestURL.search = "";
		requestURL.searchParams.set("client_id", this.options.clientId);
		for (let name of ["response_type", "scope"]) {
			let value = url.searchParams.get(name);
			if (value !== null) requestURL.searchParams.set(name, value);
		}
		requestURL.searchParams.set("request", requestObject);
		return requestURL;
	}

	private jwks: Promise<RemoteJWKSet> | undefined;

	/**
	 * Verify the signature of an ID token. HMAC (HS*) tokens are checked with
	 * the client secret, others with the provider keys at `jwksURI`. Without a
	 * `jwksURI` asymmetric signatures are not checked, which OIDC allows for
	 * ID tokens received from the token endpoint over TLS.
	 */
	protected async verifyIDTokenSignature(idToken: string) {
		let header = iife(() => {
			try {
				return JWT.decode(idToken).protectedHeader;
			} catch (error) {
				throw new IDTokenValidationError("The ID token can't be decoded.", {
					cause: error,
				});
			}
		});

		let alg = header?.alg;
		if (typeof alg !== "string" || alg === "none") {
			throw new IDTokenValidationError("The ID token is not signed.");
		}

		let allowed = this.options.idTokenSigningAlgorithms;
		if (allowed && !allowed.includes(alg)) {
			throw new IDTokenValidationError(
				`The ID token is signed with ${alg}, which is not allowed.`,
			);
		}

		if (!isJWSAlgorithm(alg)) {
			throw new IDTokenValidationError(
				`The ID token is signed with ${alg}, which is not supported.`,
			);
		}

		let keys = iife(() => {
			if (isHMACAlgorithm(alg)) {
				if (this.options.clientSecret === null) {
					throw new IDTokenValidationError(
						`The ID token is signed with ${alg}, but there's no client secret to verify it.`,
					);
				}
				return this.options.clientSecret;
			}
			// Without a JWK Set an asymmetric signature can't be checked, which
			// OIDC allows for ID tokens received from the token endpoint over TLS.
			let jwksURI = this.options.jwksURI;
			if (!jwksURI) return null;
			this.jwks ??= createRemoteJWKSet(jwksURI, {
				fetch: this.options.fetch,
				timeout: this.options.timeout,
			});
			return this.jwks;
		});
		if (keys === null) return;

		try {
			await JWT.verify(idToken, await keys, {
				algorithms: [alg],
				clockTolerance: this.options.clockTolerance ?? 30,
			});
		} catch (error) {
			let jwksError = toJWKSError(error);
			if (jwksError) throw jwksError;
			if (isSignatureError(error)) {
				throw new IDTokenValidationError("The ID token signature is invalid.", {
					cause: error,
				});
			}
			throw new IDTokenValidationError("The ID token can't be verified.", {
				cause: error,
			});
		}
	}

	protected async createAuthorizationURL(scopes?: string | string[]) {
		let state = generateState();
		let codeVerifier = generateCodeVerifier();
		if (!isState(state) || !isCodeVerifier(codeVerifier)) {
			throw new Error("Failed to generate a state and code verifier.");
		}
		let scopeList = arrayify(scopes ?? this.options.scopes ?? []);

		let url = await this.client.createAuthorizationURLWithPKCE(
			this.options.authorizationEndpoint.toString(),
			state,
			this.options.codeChallengeMethod ?? CodeChallengeMethod.S256,
			codeVerifier,
			scopeList,
		);

		// OIDC: bind the ID token to this browser session with a nonce.
		let nonce = iife(() => {
			if (!this.options.validateIDToken) return undefined;
			if (!scopeList.includes("openid")) return undefined;
			let nonce = generateState();
			url.searchParams.set("nonce", nonce);
			return nonce;
		});

		return { state, codeVerifier, nonce, url };
	}

	protected validateAuthorizationCode(
		code: string,
		codeVerifier: string,
		extraParams?: URLSearchParams,
	) {
		return this.client.validateAuthorizationCode(
			this.options.tokenEndpoint.toString(),
			code,
			codeVerifier,
			extraParams,
		);
	}

	/**
	 * Return extra parameters to be included in the authorization request.
	 *
	 * Some OAuth 2.0 providers allow additional, non-standard parameters to be
	 * included when requesting authorization.  Since these parameters are not
	 * standardized by the OAuth 2.0 specification, OAuth 2.0-based authentication
	 * strategies can override this function in order to populate these
	 * parameters as required by the provider.
	 *
	 * @param searchParams - The existing URL search parameters for the authorization request
	 * @param request - The request that initiated the authentication flow
	 * @param options - The options passed to the authenticate method
	 * @returns The modified URL search parameters including any additional parameters
	 */
	protected authorizationParams(
		searchParams: URLSearchParams,
		// oxlint-disable-next-line no-unused-vars - needed for overrides
		request: Request,
		// oxlint-disable-next-line no-unused-vars - needed for overrides
		options: OAuth2Strategy.AuthenticateOptions = {},
	): URLSearchParams {
		return new URLSearchParams(searchParams);
	}

	/**
	 * Get a new OAuth2 Tokens object using the refresh token once the previous
	 * access token has expired.
	 * @param refreshToken The refresh token to use to get a new access token
	 * @param scopes The scopes to request, defaults to the configured scopes
	 * @param options.resource The resource indicators (RFC 8707) to request the
	 * token for, defaults to the configured `resource`
	 * @returns The new OAuth2 tokens object
	 * @example
	 * ```ts
	 * let tokens = await strategy.refreshToken(refreshToken);
	 * console.log(tokens.accessToken());
	 * ```
	 */
	public refreshToken(
		refreshToken: string,
		scopes?: string[],
		options: { resource?: string | string[] } = {},
	) {
		return this.client.refreshAccessToken(
			this.options.tokenEndpoint.toString(),
			refreshToken,
			arrayify(scopes ?? this.options.scopes ?? []),
			resourceParams(options.resource ?? this.options.resource),
		);
	}

	/**
	 * Get an access token for your application itself, not for a user, with
	 * the client credentials grant (RFC 6749 section 4.4). Useful to call
	 * APIs machine-to-machine.
	 *
	 * @param options.scopes The scopes to request, defaults to the configured
	 * scopes
	 * @param options.resource The resource indicators (RFC 8707), defaults to
	 * the configured `resource`
	 * @param options.audience The API to get a token for, for providers that
	 * use an `audience` parameter (e.g. Auth0), defaults to the configured
	 * `audience`
	 * @example
	 * ```ts
	 * let tokens = await strategy.clientCredentials({ scopes: ["read:reports"] });
	 * let response = await fetch(url, {
	 *   headers: { Authorization: `Bearer ${tokens.accessToken()}` },
	 * });
	 * ```
	 */
	public clientCredentials(
		options: Pick<
			OAuth2Strategy.AuthenticateOptions,
			"scopes" | "resource" | "audience"
		> = {},
	) {
		let params = resourceParams(options.resource ?? this.options.resource);
		for (let audience of arrayify(
			options.audience ?? this.options.audience ?? [],
		)) {
			if (audience.length > 0) params.append("audience", audience);
		}
		return this.client.clientCredentialsGrant(
			this.options.tokenEndpoint.toString(),
			arrayify(options.scopes ?? this.options.scopes ?? []),
			params,
		);
	}

	/**
	 * Exchange a token for another one with the token exchange grant (RFC
	 * 8693), e.g. to get a token for a downstream API on behalf of the user,
	 * or to impersonate or delegate.
	 *
	 * The new token is in `tokens.accessToken()`, whatever its type; read
	 * `tokens.data.issued_token_type` for the type.
	 *
	 * @example
	 * ```ts
	 * let tokens = await strategy.exchangeToken({
	 *   subjectToken: userAccessToken,
	 *   subjectTokenType: OAuth2Strategy.TokenType.AccessToken,
	 *   audience: "https://downstream.example.com",
	 * });
	 * ```
	 */
	public exchangeToken(options: OAuth2Strategy.TokenExchangeOptions) {
		let params = resourceParams(options.resource);
		params.set("subject_token", options.subjectToken);
		params.set("subject_token_type", options.subjectTokenType);
		if (options.actorToken) {
			params.set("actor_token", options.actorToken);
			params.set(
				"actor_token_type",
				options.actorTokenType ?? OAuth2Strategy.TokenType.AccessToken,
			);
		}
		if (options.requestedTokenType) {
			params.set("requested_token_type", options.requestedTokenType);
		}
		for (let audience of arrayify(options.audience ?? [])) {
			if (audience.length > 0) params.append("audience", audience);
		}
		let scopes = arrayify(options.scopes ?? []);
		if (scopes.length > 0) params.set("scope", scopes.join(" "));
		return this.client.grant(
			this.options.tokenEndpoint.toString(),
			"urn:ietf:params:oauth:grant-type:token-exchange",
			params,
		);
	}

	/**
	 * Start the device authorization grant (RFC 8628), for devices that can't
	 * show a browser, such as a CLI or a TV. Show the user `user_code` and
	 * `verification_uri`, then call `waitForDeviceAuthorization`.
	 *
	 * @example
	 * ```ts
	 * let authorization = await strategy.requestDeviceAuthorization();
	 * console.log(`Go to ${authorization.verification_uri} and enter ${authorization.user_code}`);
	 * let tokens = await strategy.waitForDeviceAuthorization(authorization);
	 * ```
	 */
	public requestDeviceAuthorization(
		options: Pick<
			OAuth2Strategy.AuthenticateOptions,
			"scopes" | "resource" | "audience"
		> = {},
	): Promise<DeviceAuthorization> {
		let endpoint = this.options.deviceAuthorizationEndpoint;
		if (!endpoint) throw new Error("Device authorization endpoint is not set.");

		let params = resourceParams(options.resource ?? this.options.resource);
		let scopes = arrayify(options.scopes ?? this.options.scopes ?? []);
		if (scopes.length > 0) params.set("scope", scopes.join(" "));
		for (let audience of arrayify(
			options.audience ?? this.options.audience ?? [],
		)) {
			if (audience.length > 0) params.append("audience", audience);
		}

		return this.client.deviceAuthorization(endpoint.toString(), params);
	}

	/**
	 * Ask the token endpoint once whether the user approved the device.
	 * Throws an OAuth2RequestError with code `authorization_pending` or
	 * `slow_down` while waiting, and `access_denied` or `expired_token` when
	 * it's over. Prefer `waitForDeviceAuthorization`, which handles those.
	 */
	public pollDeviceAuthorization(deviceCode: string) {
		let params = new URLSearchParams({ device_code: deviceCode });
		return this.client.grant(
			this.options.tokenEndpoint.toString(),
			"urn:ietf:params:oauth:grant-type:device_code",
			params,
		);
	}

	/**
	 * Poll the token endpoint until the user approves or denies the device,
	 * or the codes expire, waiting the interval the provider asks for and
	 * slowing down when told to.
	 *
	 * @param authorization The result of `requestDeviceAuthorization`
	 * @param options.signal Abort the wait, e.g. when the user cancels
	 * @throws OAuth2RequestError with `access_denied` or `expired_token`
	 */
	public async waitForDeviceAuthorization(
		authorization: DeviceAuthorization,
		options: { signal?: AbortSignal } = {},
	): Promise<OAuth2Tokens> {
		let interval = (authorization.interval ?? 5) * 1000;
		let deadline = Date.now() + authorization.expires_in * 1000;

		while (true) {
			await sleep(interval, options.signal);
			if (Date.now() > deadline) {
				throw new OAuth2RequestError(
					"expired_token",
					"The device code expired before the user approved it.",
					null,
					null,
				);
			}
			try {
				return await this.pollDeviceAuthorization(authorization.device_code);
			} catch (error) {
				if (!(error instanceof OAuth2RequestError)) throw error;
				if (error.code === "authorization_pending") continue;
				if (error.code === "slow_down") {
					interval += 5000;
					continue;
				}
				throw error;
			}
		}
	}

	/**
	 * Uses the token revocation endpoint of the identity provider to revoke the
	 * access token and make it invalid.
	 *
	 * @param token The access or refresh token to revoke
	 * @param tokenTypeHint Whether `token` is an `access_token` or a
	 * `refresh_token`, so the server can find it faster
	 * @example
	 * ```ts
	 * // Get it from where you stored it
	 * let refreshToken = await getRefreshToken();
	 * await strategy.revokeToken(refreshToken, "refresh_token");
	 * ```
	 */
	public revokeToken(token: string, tokenTypeHint?: TokenTypeHint) {
		let endpoint = this.options.tokenRevocationEndpoint;
		if (!endpoint) throw new Error("Token revocation endpoint is not set.");
		return this.client.revokeToken(endpoint.toString(), token, tokenTypeHint);
	}

	/**
	 * Get the claims about the user from the provider's UserInfo endpoint.
	 *
	 * Pass the `sub` claim of the ID token as `expectedSubject`: OIDC requires
	 * checking that the UserInfo response is about the same user.
	 *
	 * @param accessToken The access token returned by the provider
	 * @param options.expectedSubject The `sub` the response must have
	 * @param options.tokenType The token type, defaults to `Bearer`
	 * @example
	 * ```ts
	 * new OAuth2Strategy(options, async ({ tokens }) => {
	 *   let { sub } = tokens.idTokenClaims();
	 *   return await strategy.userInfo(tokens.accessToken(), { expectedSubject: sub });
	 * });
	 * ```
	 */
	public async userInfo(
		accessToken: string,
		options: { expectedSubject?: string; tokenType?: string } = {},
	): Promise<UserInfo> {
		let endpoint = this.options.userInfoEndpoint;
		if (!endpoint) throw new Error("UserInfo endpoint is not set.");

		let tokenType = options.tokenType ?? (this.dpop ? "DPoP" : "Bearer");
		let fetch = this.options.fetch ?? globalThis.fetch;
		let dpop = tokenType.toLowerCase() === "dpop" ? this.dpop : undefined;
		let nonceChanged = false;

		let send = async () => {
			let headers = new Headers();
			if (dpop) {
				headers.set(
					"DPoP",
					await dpop.proof("GET", endpoint.toString(), accessToken),
				);
			}
			return await fetchUserInfo(endpoint.toString(), accessToken, {
				fetch: async (input, init) => {
					let response = await fetch(input, init);
					nonceChanged = dpop?.observe(endpoint.toString(), response) ?? false;
					return response;
				},
				timeout: this.options.timeout,
				tokenType,
				headers,
			});
		};

		let userInfo = await iife(async () => {
			try {
				return await send();
			} catch (error) {
				// A resource server asks for a DPoP nonce with a 401 and DPoP-Nonce.
				if (!(error instanceof UnexpectedResponseError)) throw error;
				if (error.status !== 401 || !nonceChanged) throw error;
				return await send();
			}
		});

		if (
			options.expectedSubject !== undefined &&
			userInfo.sub !== options.expectedSubject
		) {
			throw new UserInfoError(
				"The UserInfo sub doesn't match the expected subject.",
			);
		}

		return userInfo;
	}

	/**
	 * Create a DPoP proof to send, as the `DPoP` header, with a request that
	 * uses a DPoP-bound access token. Requires the `dpop` option.
	 *
	 * @param method The HTTP method of the request
	 * @param url The URL of the request
	 * @param accessToken The access token sent in `Authorization: DPoP <token>`
	 * @example
	 * ```ts
	 * let url = "https://api.example.com/me";
	 * let response = await fetch(url, {
	 *   headers: {
	 *     Authorization: `DPoP ${accessToken}`,
	 *     DPoP: await strategy.dpopProof("GET", url, accessToken),
	 *   },
	 * });
	 * ```
	 */
	public async dpopProof(
		method: string,
		url: URLConstructor,
		accessToken?: string,
	): Promise<string> {
		if (!this.dpop) throw new Error("DPoP is not enabled.");
		return await this.dpop.proof(method, url, accessToken);
	}

	/**
	 * Build the URL to log the user out of the provider (OpenID Connect
	 * RP-Initiated Logout). Redirect the user to it after you end your own
	 * session.
	 *
	 * @example
	 * ```ts
	 * export async function action({ request }: Route.ActionArgs) {
	 *   let session = await sessionStorage.getSession(request.headers.get("cookie"));
	 *   let url = strategy.logoutURL({
	 *     idTokenHint: session.get("idToken"),
	 *     postLogoutRedirectURI: "https://example.com/",
	 *   });
	 *   return redirect(url.toString(), {
	 *     headers: { "Set-Cookie": await sessionStorage.destroySession(session) },
	 *   });
	 * }
	 * ```
	 */
	public logoutURL(options: OAuth2Strategy.LogoutOptions = {}): URL {
		let endpoint = this.options.endSessionEndpoint;
		if (!endpoint) throw new Error("End session endpoint is not set.");

		let url = new URL(endpoint);
		url.searchParams.set("client_id", this.options.clientId);
		if (options.idTokenHint) {
			url.searchParams.set("id_token_hint", options.idTokenHint);
		}
		if (options.logoutHint) {
			url.searchParams.set("logout_hint", options.logoutHint);
		}
		if (options.postLogoutRedirectURI) {
			url.searchParams.set(
				"post_logout_redirect_uri",
				options.postLogoutRedirectURI.toString(),
			);
		}
		if (options.state) url.searchParams.set("state", options.state);
		if (options.uiLocales) {
			url.searchParams.set("ui_locales", arrayify(options.uiLocales).join(" "));
		}
		return url;
	}

	/**
	 * Ask the provider whether a token is active and what it grants (RFC 7662
	 * Token Introspection). Requires `introspectionEndpoint`.
	 *
	 * @param token The access or refresh token to introspect
	 * @param tokenTypeHint Whether `token` is an `access_token` or a
	 * `refresh_token`
	 * @example
	 * ```ts
	 * let result = await strategy.introspectToken(accessToken);
	 * if (!result.active) throw redirect("/login");
	 * ```
	 */
	public introspectToken(token: string, tokenTypeHint?: TokenTypeHint) {
		let endpoint = this.options.introspectionEndpoint;
		if (!endpoint) throw new Error("Introspection endpoint is not set.");
		return this.client.introspectToken(
			endpoint.toString(),
			token,
			tokenTypeHint,
		);
	}

	/**
	 * Discover the OAuth2 issuer and create a new OAuth2Strategy instance from
	 * the OIDC configuration that is returned.
	 *
	 * This method will fetch the OIDC configuration from the issuer and create a
	 * new OAuth2Strategy instance with the provided options and callback
	 * function.
	 *
	 * If the provider has no OpenID configuration, the RFC 8414 OAuth 2.0
	 * Authorization Server Metadata is used instead.
	 *
	 * @param uri The URI of the issuer, this can be a full URL or just the domain
	 * @param options The rest of the options to pass to the OAuth2Strategy constructor, clientId, clientSecret, redirectURI, and scopes are required.
	 * @param callback The callback function to use with the OAuth2Strategy instance
	 * @returns A new OAuth2Strategy instance
	 * @example
	 * ```ts
	 * let strategy = await OAuth2Strategy.discover(
	 *   "https://accounts.google.com",
	 *   {
	 *     clientId: "your-client-id",
	 *     clientSecret: "your-client-secret",
	 *     redirectURI: "https://your-app.com/auth/callback",
	 *     scopes: ["openid", "email", "profile"],
	 *   },
	 *   async ({ tokens }) => {
	 *     return getUserProfile(tokens.access_token);
	 *   },
	 * );
	 */
	static async discover<U, M extends OAuth2Strategy<U> = OAuth2Strategy<U>>(
		this: new (
			options: OAuth2Strategy.ConstructorOptions,
			callback: Strategy.CallbackFunction<U, OAuth2Strategy.CallbackOptions>,
		) => M,
		uri: string | URL,
		options: Pick<
			OAuth2Strategy.ConstructorOptions,
			"clientId" | "clientSecret" | "cookie" | "redirectURI" | "scopes"
		> &
			Partial<
				Omit<
					OAuth2Strategy.ConstructorOptions,
					"clientId" | "clientSecret" | "cookie" | "redirectURI" | "scopes"
				>
			>,
		callback: Strategy.CallbackFunction<U, OAuth2Strategy.CallbackOptions>,
	) {
		let metadata = await fetchMetadata(uri, options);

		let tokenEndpointAuthMethod =
			options.tokenEndpointAuthMethod ??
			pickTokenEndpointAuthMethod(
				metadata.token_endpoint_auth_methods_supported,
				options.clientAssertionKey !== undefined,
			);

		// RFC 8705: with a TLS client certificate, use the mTLS endpoint
		// aliases when the provider has them.
		let mtls =
			tokenEndpointAuthMethod === "tls_client_auth" ||
			tokenEndpointAuthMethod === "self_signed_tls_client_auth";
		let alias = <T extends string | undefined>(
			name: string,
			fallback: T,
		): string | T =>
			(mtls ? metadata.mtls_endpoint_aliases?.[name] : undefined) ?? fallback;

		return new this(
			{
				authorizationEndpoint: metadata.authorization_endpoint,
				tokenEndpoint: alias("token_endpoint", metadata.token_endpoint),
				tokenRevocationEndpoint: alias(
					"revocation_endpoint",
					metadata.revocation_endpoint,
				),
				jwksURI: metadata.jwks_uri,
				userInfoEndpoint: alias(
					"userinfo_endpoint",
					metadata.userinfo_endpoint,
				),
				endSessionEndpoint: metadata.end_session_endpoint,
				pushedAuthorizationRequestEndpoint: alias(
					"pushed_authorization_request_endpoint",
					metadata.pushed_authorization_request_endpoint,
				),
				pushedAuthorizationRequests:
					metadata.require_pushed_authorization_requests,
				deviceAuthorizationEndpoint: alias(
					"device_authorization_endpoint",
					metadata.device_authorization_endpoint,
				),
				introspectionEndpoint: alias(
					"introspection_endpoint",
					metadata.introspection_endpoint,
				),
				// Always default to S256, even when the provider only lists plain:
				// downgrading silently would weaken PKCE. Pass codeChallengeMethod
				// to opt into plain for such a provider.
				codeChallengeMethod: CodeChallengeMethod.S256,
				issuer: metadata.issuer,
				requireIssuerParameter:
					metadata.authorization_response_iss_parameter_supported,
				tokenEndpointAuthMethod,
				...options,
			},
			callback,
		);
	}
}

/**
 * Choose a client authentication method the provider supports. With a
 * client assertion key private_key_jwt wins, otherwise HTTP Basic is
 * preferred. RFC 8414 says a provider that doesn't list any supports
 * client_secret_basic.
 */
function pickTokenEndpointAuthMethod(
	supported: string[] | undefined,
	hasClientAssertionKey = false,
): TokenEndpointAuthMethod {
	if (hasClientAssertionKey && supported?.includes("private_key_jwt")) {
		return "private_key_jwt";
	}
	if (!supported || supported.includes("client_secret_basic")) {
		return "client_secret_basic";
	}
	if (supported.includes("client_secret_post")) return "client_secret_post";
	if (supported.includes("client_secret_jwt")) return "client_secret_jwt";
	return "client_secret_basic";
}

function sleep(ms: number, signal?: AbortSignal) {
	return new Promise<void>((resolve, reject) => {
		if (!signal) {
			setTimeout(resolve, ms);
			return;
		}
		signal.throwIfAborted();
		let onAbort = () => {
			clearTimeout(timer);
			reject(signal.reason);
		};
		let timer = setTimeout(() => {
			signal.removeEventListener("abort", onAbort);
			resolve();
		}, ms);
		signal.addEventListener("abort", onAbort, { once: true });
	});
}

/**
 * Build the `resource` parameters (RFC 8707) for a request, skipping empty
 * values.
 */
function resourceParams(resource: string | string[] | undefined) {
	let params = new URLSearchParams();
	for (let value of arrayify(resource ?? [])) {
		if (value.length > 0) params.append("resource", value);
	}
	return params;
}

export namespace OAuth2Strategy {
	/**
	 * Valid prompt values for OIDC authentication requests.
	 *
	 * Controls the authentication and consent prompts shown to the user:
	 * - `none`: No prompts are shown, fails if user is not authenticated
	 * - `login`: Forces user to re-authenticate
	 * - `consent`: Forces user to consent to permissions
	 * - `select_account`: Forces user to select an account
	 *
	 * Can be used as a single value or array of values for multiple prompts.
	 */
	export type Prompt = "none" | "login" | "consent" | "select_account";

	export interface CallbackOptions {
		/** The request that triggered the verification flow */
		request: Request;
		/** The OAuth2 tokens retrieved from the identity provider */
		tokens: OAuth2Tokens;
		/**
		 * Headers to add to the response you send after the callback. They
		 * delete the cookie that stored the state of this flow.
		 *
		 * @example
		 * new OAuth2Strategy(options, async ({ tokens, headers }) => {
		 *   return { user: await getUser(tokens), headers };
		 * });
		 */
		headers: Headers;
	}

	export interface ConstructorOptions
		extends
			Pick<AuthenticateOptions, "scopes" | "audience" | "resource">,
			FetchOptions {
		/**
		 * Name and attributes of the cookie that stores the OAuth state and PKCE
		 * code verifier between the authorization redirect and the callback.
		 *
		 * The cookie name is `<resolved-name>:<uuid>`. By default `resolved-name`
		 * is `__Host-oauth2`: `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`, and
		 * no `Domain`. Only a cookie whose name matches that pattern exactly is
		 * read on the callback.
		 *
		 * Pass `secure: false` to omit `Secure` and the `__Host-` prefix, for an
		 * origin that is not a secure context. Setting `domain` also omits the
		 * prefix, because a `__Host-` cookie cannot include a Domain attribute.
		 * When the prefix is used, `Path` is `/` and `Domain` is omitted.
		 *
		 * Those opt-outs apply only when `name` does not already start with
		 * `__Host-`. A name that already has that prefix stays host-only:
		 * `Secure` stays on and `Domain` is removed. Drop the prefix from
		 * `name` when you set `secure: false` or `domain`.
		 *
		 * @default "oauth2"
		 */
		cookie?: string | (Omit<SetCookieInit, "value"> & { name: string });

		/**
		 * This is the Client ID of your application, provided to you by the Identity
		 * Provider you're using to authenticate users.
		 */
		clientId: string;
		/**
		 * This is the Client Secret of your application, provided to you by the
		 * Identity Provider you're using to authenticate users.
		 */
		clientSecret: string | null;

		/**
		 * The endpoint the Identity Provider asks you to send users to log in, or
		 * authorize your application.
		 */
		authorizationEndpoint: URLConstructor;
		/**
		 * The endpoint the Identity Provider uses to let you exchange an access
		 * code for an access and refresh token.
		 */
		tokenEndpoint: URLConstructor;
		/**
		 * The URL of your application where the Identity Provider will redirect the
		 * user after they've logged in or authorized your application.
		 */
		redirectURI: URLConstructor | null;

		/**
		 * The endpoint the Identity Provider uses to revoke an access or refresh
		 * token, this can be useful to log out the user.
		 */
		tokenRevocationEndpoint?: URLConstructor;

		/**
		 * The code challenge method to use when sending the authorization request.
		 * This is used when the Identity Provider requires a code challenge to be
		 * sent with the authorization request.
		 * @default "CodeChallengeMethod.S256"
		 */
		codeChallengeMethod?: CodeChallengeMethod;

		/**
		 * How the client authenticates at the token endpoint (code exchange,
		 * refresh and revocation) when `clientSecret` is set.
		 *
		 * - `client_secret_basic`: send the client ID and secret in an HTTP Basic
		 *   `Authorization` header.
		 * - `client_secret_post`: send `client_id` and `client_secret` in the
		 *   request body, for providers that expect them there (e.g. Auth0
		 *   applications set to "Client Secret (Post)").
		 * - `client_secret_jwt`: send a short-lived JWT signed with the client
		 *   secret (HS256) as `client_assertion` (RFC 7523). The secret itself
		 *   never leaves your server.
		 * - `private_key_jwt`: send a short-lived JWT signed with
		 *   `clientAssertionKey` as `client_assertion` (RFC 7523). Set
		 *   `clientSecret` to `null`; the provider knows your public key.
		 * - `tls_client_auth` and `self_signed_tls_client_auth`: authenticate
		 *   with a TLS client certificate (RFC 8705). Pass a `fetch` that
		 *   presents the certificate; only `client_id` is sent in the body.
		 *
		 * When `clientSecret` is `null`, only `client_id` is sent in the body,
		 * whatever this option says.
		 * @default "client_secret_basic"
		 */
		tokenEndpointAuthMethod?: TokenEndpointAuthMethod;

		/**
		 * The `aud` claim of the client assertion JWTs sent with JWT client
		 * authentication. Some providers expect their issuer identifier here.
		 * @default the URL of the endpoint the request is sent to
		 */
		clientAssertionAudience?: URLConstructor;

		/**
		 * The private key that signs client assertions with `private_key_jwt`.
		 *
		 * @example
		 * {
		 *   key: JSON.parse(process.env.OAUTH_PRIVATE_JWK),
		 *   alg: "ES256",
		 *   kid: "2024-01",
		 * }
		 */
		clientAssertionKey?: SigningKey;

		/**
		 * How the provider returns the authorization response.
		 *
		 * - `query`: in the query string of a GET request to `redirectURI`.
		 * - `form_post`: in the body of a POST request to `redirectURI` (OAuth
		 *   2.0 Form Post Response Mode). The code never shows up in URLs, logs
		 *   or the Referer header. Handle the callback in a route `action`.
		 *
		 * With `form_post` the state cookie defaults to `SameSite=None`, because
		 * browsers don't send `Lax` cookies with a cross-site POST.
		 * @default "query"
		 */
		responseMode?: "query" | "form_post";

		/**
		 * Use the path of `redirectURI` to tell the callback apart from a
		 * request that starts the flow, instead of the `state` parameter.
		 *
		 * A request to that path finishes the flow, and throws a
		 * `ReferenceError` if it has no `state` instead of starting a new
		 * flow. A request to any other path starts the flow, even when its URL
		 * has a `state` parameter. Has no effect without a `redirectURI`.
		 *
		 * @default false
		 */
		matchRedirectURIPath?: boolean;

		/**
		 * The issuer identifier of the provider, e.g.
		 * `https://accounts.google.com`. When the provider adds an `iss`
		 * parameter to the authorization response (RFC 9207), it must match
		 * this value. `discover` sets it from the provider metadata.
		 */
		issuer?: string;

		/**
		 * Reject authorization responses without an `iss` parameter. Turn it on
		 * for providers that send it, to defend against mix-up attacks when you
		 * use more than one provider. `discover` sets it from the provider's
		 * `authorization_response_iss_parameter_supported`.
		 * @default false
		 */
		requireIssuerParameter?: boolean;

		/**
		 * Check the ID token in the token response before calling the
		 * callback: its claims (`iss`, `aud`, `azp`, `exp`, `iat` and a
		 * `nonce` sent with the authorization request when the scopes include
		 * `openid`), and its signature with the client secret or the keys at
		 * `jwksURI`. A failed check throws an `IDTokenValidationError`.
		 * @default false
		 */
		validateIDToken?: boolean;

		/**
		 * Seconds of clock skew allowed between your server and the provider
		 * when checking the `exp` and `iat` claims of the ID token.
		 * @default 30
		 */
		clockTolerance?: number;

		/**
		 * The URL of the provider's JSON Web Key Set. With `validateIDToken`,
		 * the signature of the ID token is verified with those keys. `discover`
		 * sets it from the provider's `jwks_uri`.
		 */
		jwksURI?: URLConstructor;

		/**
		 * The JWS algorithms accepted for ID token signatures. By default any
		 * supported algorithm except `none` is accepted: RS256, RS384, RS512,
		 * PS256, PS384, PS512, ES256, ES384, ES512, EdDSA, and HS256, HS384,
		 * HS512 with the client secret.
		 */
		idTokenSigningAlgorithms?: string[];

		/**
		 * The OIDC UserInfo endpoint, used by `userInfo()`. `discover` sets it
		 * from the provider's `userinfo_endpoint`.
		 */
		userInfoEndpoint?: URLConstructor;

		/**
		 * The OIDC end session endpoint, used by `logoutURL()`. `discover` sets
		 * it from the provider's `end_session_endpoint`.
		 */
		endSessionEndpoint?: URLConstructor;

		/**
		 * The RFC 7662 token introspection endpoint, used by
		 * `introspectToken()`. `discover` sets it from the provider's
		 * `introspection_endpoint`.
		 */
		introspectionEndpoint?: URLConstructor;

		/**
		 * The RFC 9126 pushed authorization request (PAR) endpoint. `discover`
		 * sets it from `pushed_authorization_request_endpoint`.
		 */
		pushedAuthorizationRequestEndpoint?: URLConstructor;

		/**
		 * Send the authorization request parameters to
		 * `pushedAuthorizationRequestEndpoint` first, authenticated as the
		 * client, and redirect the user with only the returned `request_uri`.
		 * The parameters can't be read or changed in the browser. `discover`
		 * turns it on when the provider requires it.
		 * @default false
		 */
		pushedAuthorizationRequests?: boolean;

		/**
		 * Sign the authorization request with this key and send it as a
		 * `request` object (RFC 9101 JWT-Secured Authorization Request), so
		 * the provider can check the parameters came from you, unchanged. Its
		 * `aud` is `issuer`, or the origin of `authorizationEndpoint`. Combine
		 * it with `pushedAuthorizationRequests` to push the signed request.
		 */
		requestObjectSigningKey?: SigningKey;

		/**
		 * Bind tokens to a key pair with DPoP (RFC 9449). The token and PAR
		 * requests carry a DPoP proof, the authorization request carries the
		 * key thumbprint as `dpop_jkt`, and `userInfo()` sends DPoP-bound
		 * tokens with a proof. Use `dpopProof()` for your own API requests.
		 * Server nonces (`use_dpop_nonce`) are handled.
		 *
		 * The public key must be extractable, the private key needn't be.
		 *
		 * @example
		 * {
		 *   alg: "ES256",
		 *   keyPair: await crypto.subtle.generateKey(
		 *     { name: "ECDSA", namedCurve: "P-256" },
		 *     false,
		 *     ["sign", "verify"],
		 *   ),
		 * }
		 */
		dpop?: DPoPOptions;

		/**
		 * The RFC 8628 device authorization endpoint, used by
		 * `requestDeviceAuthorization()`. `discover` sets it from
		 * `device_authorization_endpoint`.
		 */
		deviceAuthorizationEndpoint?: URLConstructor;
	}

	/**
	 * Token type identifiers for token exchange (RFC 8693 section 3).
	 */
	export const TokenType = {
		AccessToken: "urn:ietf:params:oauth:token-type:access_token",
		RefreshToken: "urn:ietf:params:oauth:token-type:refresh_token",
		IdToken: "urn:ietf:params:oauth:token-type:id_token",
		JWT: "urn:ietf:params:oauth:token-type:jwt",
		SAML1: "urn:ietf:params:oauth:token-type:saml1",
		SAML2: "urn:ietf:params:oauth:token-type:saml2",
	} as const;

	/**
	 * Options for `exchangeToken()` (RFC 8693 section 2.1).
	 */
	export interface TokenExchangeOptions {
		/** The token that represents the party the new token is for. */
		subjectToken: string;
		/** The type of `subjectToken`, e.g. `TokenType.AccessToken`. */
		subjectTokenType: string;
		/** The token of the party acting on behalf of the subject. */
		actorToken?: string;
		/** The type of `actorToken`, defaults to `TokenType.AccessToken`. */
		actorTokenType?: string;
		/** The type of token you want back. */
		requestedTokenType?: string;
		/** The service(s) the new token is for, by logical name or URL. */
		audience?: string | string[];
		/** The resource(s) the new token is for (RFC 8707). */
		resource?: string | string[];
		/** The scopes to request. */
		scopes?: string | string[];
	}

	/**
	 * Options for `logoutURL()` (OpenID Connect RP-Initiated Logout 1.0).
	 */
	export interface LogoutOptions {
		/** The ID token you got at login, so the provider knows the session. */
		idTokenHint?: string;
		/** A hint about the user logging out, e.g. their email. */
		logoutHint?: string;
		/**
		 * Where to send the user after logging out. It must be registered with
		 * the provider.
		 */
		postLogoutRedirectURI?: URLConstructor;
		/** An opaque value the provider passes back to postLogoutRedirectURI. */
		state?: string;
		/** Preferred locales for the logout UI. */
		uiLocales?: string | string[];
	}

	/**
	 * Options that can be defined at authentication time to override the default
	 * behavior of the OAuth2Strategy for a specific authentication request.
	 */
	export interface AuthenticateOptions {
		/**
		 * The scopes you want to request from the Identity Provider, this is a list
		 * of strings that represent the permissions you want to request from the
		 * user.
		 */
		scopes?: string | string[];

		/**
		 * The audience of the token to request from the Identity Provider. This is
		 * used when the Identity Provider requires a specific audience to be set on
		 * the token.
		 * @example
		 * "your-api-audience"
		 * @example
		 * ["your-api-audience", "another-audience"]
		 */
		audience?: string | string[];

		/**
		 * Controls the authentication and consent prompts shown to the user.
		 * Can be a single value or array of values.
		 * @see {@link Prompt} for valid values and their descriptions.
		 * @example
		 * "login"
		 * @example
		 * ["login", "consent"]
		 */
		prompt?: Prompt | Prompt[];

		/**
		 * Maximum age in seconds since the user's last authentication.
		 * If exceeded, the user will be prompted to re-authenticate.
		 *
		 * @example
		 * 1800 // 30 minutes
		 * @example
		 * 3600 // 1 hour
		 */
		maxAge?: number;

		/**
		 * Hint about the user's identity (email, username, etc.) to pre-fill
		 * the authentication form and improve user experience.
		 *
		 * The format and interpretation of this hint depend on the identity
		 * provider.
		 *
		 * @example
		 * "john_doe"
		 * @example
		 * "john@example.com"
		 * @example
		 * "+1234567890"
		 * @example
		 * "user123"
		 */
		loginHint?: string;

		/**
		 * Preferred locales for the authentication UI.
		 * Can be a single locale string or array of locale strings.
		 * @example
		 * "en-US"
		 * @example
		 * ["en-US", "es-ES", "fr-FR"]
		 */
		uiLocales?: string | string[];

		/**
		 * Authentication Context Class Reference values that specify the
		 * authentication methods that the authorization server is being
		 * requested to use or has used when authenticating the user.
		 * Multiple values can be provided as a space-separated string.
		 */
		acrValues?: string;

		/**
		 * Specific claims to request from the identity provider.
		 * Object will be automatically stringified to JSON.
		 * @example
		 * { userinfo: { name: null, email: null } }
		 */
		claims?: Jsonify<any>;

		/**
		 * Previously issued ID token as a hint about the user's session.
		 * Can be used to optimize the authentication flow.
		 */
		idTokenHint?: string;

		/**
		 * Target service or resource for which the token is being requested.
		 * Useful in scenarios where tokens need to be scoped to specific APIs.
		 * @example
		 * "https://api.example.com/"
		 * @example
		 * ["https://api.example.com/", "https://another-api.example.com/"]
		 */
		resource?: string | string[];
	}
}

function trimTrailingSlash(pathname: string): string {
	return pathname.length > 1 && pathname.endsWith("/")
		? pathname.slice(0, -1)
		: pathname;
}
