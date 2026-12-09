![](/assets/header.png)

# Remix Auth

### Simple Authentication for [Remix](https://remix.run) and [React Router](https://reactrouter.com) apps.

## Support the Project

If you find Remix Auth useful, please consider [sponsoring the project](https://github.com/sponsors/sergiodxa). Your support helps maintain this stable, production-ready library!

## Features

- Full **Server-Side** Authentication
- Complete **TypeScript** Support
- **Strategy**-based Authentication
- Implement **custom** strategies

## Overview

Remix Auth is a complete open-source authentication solution for Remix and React Router applications.

Heavily inspired by [Passport.js](https://passportjs.org), but completely rewrote it from scratch to work on top of the [Web Fetch API](https://developer.mozilla.org/en-US/docs/Web/API/Fetch_API). Remix Auth can be dropped in to any Remix or React Router based application with minimal setup.

As with Passport.js, it uses the strategy pattern to support the different authentication flows. Form and OAuth 2.0 strategies ship with Remix Auth; other strategies are published individually as separate npm packages.

## Installation

```bash
npm install remix-auth
```

## Supported Authentication Methods

Remix Auth includes built-in strategies and supports community ones:

- Form Strategy (`remix-auth/form`) - Username/password form-based authentication
- OAuth 2.0 (`remix-auth/oauth2`) - Generic OAuth 2.0 / OIDC authentication
- [GitHub](https://github.com/sergiodxa/remix-auth-github) - GitHub authentication

For a complete list of community-maintained strategies, check the [Community Strategies discussion](https://github.com/sergiodxa/remix-auth/discussions/111).

> [!TIP]
> Check in the strategies what versions of Remix Auth they support, as they may not be updated to the latest version.

## Usage

Import the `Authenticator` class and instantiate it with your authentication strategies.

```ts
// app/services/auth.server.ts
import { Authenticator } from "remix-auth";
import { FormStrategy, InvalidCredentialsError } from "remix-auth/form";
import { createCookieSessionStorage } from "react-router";

// Create a session storage
export const sessionStorage = createCookieSessionStorage({
	cookie: {
		name: "__session",
		httpOnly: true,
		path: "/",
		sameSite: "lax",
		secrets: ["s3cr3t"], // replace this with an actual secret
		secure: process.env.NODE_ENV === "production",
	},
});

// A hash to compare against when the user doesn't exist, so a failed login
// takes the same time whether the email is registered or not
const DUMMY_HASH = await bcrypt.hash("dummy-password", 10);

// Your authentication logic (replace with your actual DB/API calls)
async function login(email: string, password: string) {
	// Verify credentials and return user data or throw an error
	const user = await db.user.findUnique({ where: { email } });
	const valid = await bcrypt.compare(password, user?.password ?? DUMMY_HASH);
	if (!user || !valid) {
		// Same error for an unknown email and a wrong password, so the response
		// doesn't reveal which accounts exist
		throw new InvalidCredentialsError("Invalid email or password");
	}

	return {
		id: user.id,
		email: user.email,
		name: user.name,
		// ... other user properties
	};
}

// Create an instance of the authenticator with your strategies
export const authenticator = new Authenticator({
	strategies: {
		// Form strategy for username/password authentication
		"user-pass": new FormStrategy(async ({ form }) => {
			const email = form.get("email") as string;
			const password = form.get("password") as string;

			if (!email || !password) {
				throw new Error("Email and password are required");
			}

			// The return type will be automatically inferred from your login function
			return await login(email, password);
		}),

		// You can add multiple strategies with different names
		// This is useful for having different authentication flows
	},
});

// Infer the session data type from the authenticator
export type SessionData = Authenticator.infer<typeof authenticator>;
```

The `SessionData` type is automatically inferred from your strategies using `Authenticator.infer<typeof authenticator>`. This ensures type safety and eliminates the need to manually define the session data type. The type will be whatever your strategies return after identifying the authenticated user - it can be the complete user data, a string with a token, or any other data structure you need.

Each strategy is registered with a name (the key in the strategies object), which is used to identify it during the authentication process. You can use the same strategy multiple times with different names, which is especially useful for OAuth2 strategies.

Once we have at least one strategy registered, it is time to set up the routes.

First, create a `/login` page. Here we will render a form to get the email and password of the user and use Remix Auth to authenticate the user.

```tsx
// app/routes/login.tsx or equivalent route file
import { Form, data, redirect } from "react-router";
import { authenticator, sessionStorage } from "~/services/auth.server";

// Import this from correct place for your route
import type { Route } from "./+types";

// First we create our UI with the form doing a POST and the inputs with
// the names we are going to use in the strategy
export default function Component({ actionData }: Route.ComponentProps) {
	return (
		<div>
			<h1>Login</h1>

			{actionData?.error ? (
				<div className="error">{actionData.error}</div>
			) : null}

			<Form method="post">
				<div>
					<label htmlFor="email">Email</label>
					<input type="email" name="email" id="email" required />
				</div>

				<div>
					<label htmlFor="password">Password</label>
					<input
						type="password"
						name="password"
						id="password"
						autoComplete="current-password"
						required
					/>
				</div>

				<button type="submit">Sign In</button>
			</Form>
		</div>
	);
}

// Second, we need to export an action function, here we will use the
// `authenticator.authenticate` method
export async function action({ request }: Route.ActionArgs) {
	try {
		// we call the method with the name of the strategy we want to use and the
		// request object
		let sessionData = await authenticator.authenticate("user-pass", request);

		let session = await sessionStorage.getSession(
			request.headers.get("cookie"),
		);

		session.set("user", sessionData);

		// Redirect to the home page after successful login
		return redirect("/", {
			headers: {
				"Set-Cookie": await sessionStorage.commitSession(session),
			},
		});
	} catch (error) {
		// Return validation errors or authentication errors
		if (error instanceof Error) {
			return data({ error: error.message });
		}

		// Re-throw any other errors (including redirects)
		throw error;
	}
}

// Finally, we need to export a loader function to check if the user is already
// authenticated and redirect them to the dashboard
export async function loader({ request }: Route.LoaderArgs) {
	let session = await sessionStorage.getSession(request.headers.get("cookie"));
	let user = session.get("user");

	// If the user is already authenticated redirect to the dashboard
	if (user) return redirect("/dashboard");

	// Otherwise return null to render the login page
	return data(null);
}
```

The sessionStorage can be created using React Router's session storage hepler, is up to you to decide what session storage mechanism you want to use, or how you plan to keep the user data after authentication, maybe you just need a plain cookie.

## Advanced Usage

### Redirect the user to different routes based on their data

Say we have `/dashboard` and `/onboarding` routes, and after the user authenticates, you need to check some value in their data to know if they are onboarded or not.

```ts
export async function action({ request }: Route.ActionArgs) {
	let sessionData = await authenticator.authenticate("user-pass", request);

	let session = await sessionStorage.getSession(request.headers.get("cookie"));
	session.set("user", sessionData);

	// commit the session
	let headers = new Headers({
		"Set-Cookie": await sessionStorage.commitSession(session),
	});

	// and do your validation to know where to redirect the user
	if (isOnboarded(sessionData)) return redirect("/dashboard", { headers });
	return redirect("/onboarding", { headers });
}
```

### Handle errors

In case of error, the authenticator and the strategy will simply throw an error. You can catch it and handle it as you wish.

```ts
export async function action({ request }: Route.ActionArgs) {
	try {
		return await authenticator.authenticate("user-pass", request);
	} catch (error) {
		if (error instanceof Error) {
			// here the error related to the authentication process
		}

		throw error; // Re-throw other values or unhandled errors
	}
}
```

If no strategy is registered with the name you pass, `authenticate` throws an `UnknownStrategyError`. This is useful when the name comes from the URL, like a `/auth/:provider` route.

```ts
import { UnknownStrategyError } from "remix-auth";

export async function loader({ request, params }: Route.LoaderArgs) {
	try {
		let provider = params.provider as keyof typeof authenticator.strategies;
		return await authenticator.authenticate(provider, request);
	} catch (error) {
		if (error instanceof UnknownStrategyError) {
			throw new Response("Not Found", { status: 404 });
		}
		throw error;
	}
}
```

> [!TIP]
> Some strategies may throw a redirect response, this is common on OAuth2/OIDC flows as they need to redirect the user to the identity provider and then back to the application, ensure you re-throw anything that's not a handled error
> Use `if (error instanceof Response) throw error;` at the beginning of the catch block to re-throw any response first in case you want to handle it differently.

### Logout the user

Because you're in charge of keeping the user data after login, how you handle the logout will depend on that. You can simply remove the user data from the session, or you can create a new session, or you can even invalidate the session.

If you also want to end the user's session at an OpenID Connect provider, set `endSessionEndpoint` (`discover` sets it from `end_session_endpoint`) and redirect to `strategy.logoutURL({ idTokenHint, postLogoutRedirectURI })` after destroying your session.

```ts
export async function action({ request }: Route.ActionArgs) {
	let session = await sessionStorage.getSession(request.headers.get("cookie"));
	return redirect("/login", {
		headers: { "Set-Cookie": await sessionStorage.destroySession(session) },
	});
}
```

### Protect a route

To protect a route, you can use the `loader` function to check if the user is authenticated. If not, you can redirect them to the login page.

```ts
export async function loader({ request }: Route.LoaderArgs) {
	let session = await sessionStorage.getSession(request.headers.get("cookie"));
	let user = session.get("user");
	if (!user) throw redirect("/login");
	return null;
}
```

This is outside the scope of Remix Auth as where you store the user data depends on your application.

A simple way could be to create an `authenticate` helper.

```ts
export async function authenticate(
	request: Request,
	returnTo?: string,
): Promise<SessionData> {
	let session = await sessionStorage.getSession(request.headers.get("cookie"));
	let user = session.get("user") as SessionData | null;
	if (user) return user;
	if (returnTo) session.set("returnTo", returnTo);
	throw redirect("/login", {
		headers: { "Set-Cookie": await sessionStorage.commitSession(session) },
	});
}
```

Then in your loaders and actions call that:

```ts
export async function loader({ request }: Route.LoaderArgs) {
	let sessionData = await authenticate(request, "/dashboard");
	// use the session data here
}
```

### Choose how the OAuth2 client authenticates

By default, `OAuth2Strategy` sends the client ID and secret to the token endpoint in an HTTP Basic `Authorization` header (`client_secret_basic`). If your provider expects them in the request body, set `tokenEndpointAuthMethod` to `client_secret_post`. This applies to the code exchange, `refreshToken` and `revokeToken`, and also works with `OAuth2Strategy.discover`. If you don't set it, `discover` picks one from the provider's `token_endpoint_auth_methods_supported`, preferring `client_secret_basic`.

```ts
// Auth0 application with "Client Secret (Post)" as the authentication method
new OAuth2Strategy(
	{ ...options, tokenEndpointAuthMethod: "client_secret_post" },
	verify,
);
```

To keep the secret on your server, use `client_secret_jwt`: each request carries a short-lived JWT signed with the secret (HS256) as `client_assertion` (RFC 7523). Its `aud` is the URL of the endpoint the request goes to; set `clientAssertionAudience` if your provider expects something else, such as its issuer identifier.

When `clientSecret` is `null` (a public client), only `client_id` is sent in the body, whatever this option says.

### Customize the requests sent to the OAuth2 provider

`OAuth2Strategy` (and `OAuth2Strategy.discover`) accept a `fetch` option to replace the `fetch` used for every request to the provider, and a `timeout` option, in milliseconds, after which a request is aborted with an `OAuth2FetchError`.

```ts
new OAuth2Strategy(
	{
		...options,
		timeout: 5_000,
		fetch: (input, init) => {
			console.log("OAuth2 request", input);
			return fetch(input, init);
		},
	},
	verify,
);
```

### Start and finish the OAuth2 flow on different routes

By default, `OAuth2Strategy` finishes the flow when the request has a `state` parameter and starts it otherwise. That means a request to your callback route without a `state`, such as a reload after the state cookie expired, sends the user to the provider again, and a login page whose URL happens to have a `state` parameter fails as a callback.

Set `matchRedirectURIPath: true` to use the path of `redirectURI` instead. A request to that path finishes the flow, and a request to any other path starts it, even when its URL has a `state` parameter.

```ts
new OAuth2Strategy({ ...options, matchRedirectURIPath: true }, verify);
```

A request to the callback path without a `state` then throws a `ReferenceError` instead of starting a new flow. Catch it in the callback route and send the user back to your login page.

### Delete the OAuth2 state cookie after the callback

`OAuth2Strategy` keeps the state and PKCE code verifier of each flow in a short-lived cookie. Once the callback succeeds, the callback receives `headers` with a `Set-Cookie` that deletes it. Return them from your callback and add them to your response.

```ts
let strategy = new OAuth2Strategy(options, async ({ tokens, headers }) => {
	return { user: await getUser(tokens), headers };
});

export async function loader({ request }: Route.LoaderArgs) {
	let { user, headers } = await authenticator.authenticate("provider", request);
	let session = await sessionStorage.getSession(request.headers.get("cookie"));
	session.set("user", user);
	headers.append("Set-Cookie", await sessionStorage.commitSession(session));
	return redirect("/dashboard", { headers });
}
```

When the callback fails, for example because the user denied access or the state doesn't match, `authenticate` throws and your callback doesn't run. Get the same headers from `strategy.deleteStateCookie(request)` and add them to the response you send instead. Pass a `Headers` you already have as the second argument to append the `Set-Cookie` to it.

```ts
export async function loader({ request }: Route.LoaderArgs) {
	try {
		let { user, headers } = await authenticator.authenticate(
			"provider",
			request,
		);
		// ...
	} catch (error) {
		if (error instanceof Response) throw error;
		let headers = new Headers({ "Cache-Control": "no-store" });
		await strategy.deleteStateCookie(request, headers);
		return redirect("/login", { headers });
	}
}
```

Only the cookie of that flow is deleted, so a sign-in running in another tab keeps working. Any cookie you don't delete expires on its own after five minutes, or the `maxAge` you set.

### Receive the OAuth2 callback with `form_post`

Set `responseMode: "form_post"` to ask the provider to send the authorization response in the body of a POST request instead of the query string, so the code never shows up in URLs, logs or the `Referer` header. Handle the callback in an `action`.

```ts
new OAuth2Strategy({ ...options, responseMode: "form_post" }, verify);

// app/routes/auth.callback.tsx
export async function action({ request }: Route.ActionArgs) {
	let user = await authenticator.authenticate("provider", request);
	// ...
}
```

Because the provider sends that POST from another site, the state cookie defaults to `SameSite=None` in this mode. Browsers don't attach `Lax` cookies to cross-site POST requests.

### Defend against mix-up attacks with the `iss` parameter

When you use more than one provider, a malicious one could try to get your app to send it a code issued by another one (a mix-up attack). Providers that support RFC 9207 add an `iss` parameter to the authorization response. Set `issuer` and `requireIssuerParameter` so the strategy checks it before using the code.

```ts
new OAuth2Strategy(
	{
		...options,
		issuer: "https://idp.example.com",
		requireIssuerParameter: true,
	},
	verify,
);
```

`OAuth2Strategy.discover` sets both from the provider metadata.

### Use OpenID Connect ID tokens

Set `validateIDToken: true` to check the ID token before your callback runs. When the scopes include `openid`, `OAuth2Strategy` then sends a `nonce` with the authorization request and keeps it in the state cookie. If the token response has an `id_token`, the strategy checks its claims before calling your callback, and throws an `IDTokenValidationError` if any check fails:

- `iss` matches the `issuer` option, when set (`discover` sets it)
- `aud` includes your client ID, and `azp` matches it when present
- `exp` and `iat` are valid, with `clockTolerance` seconds of skew (30 by default)
- `nonce` matches the one sent

Read the claims in your callback with `tokens.idTokenClaims()`.

```ts
let strategy = await OAuth2Strategy.discover(
	"https://accounts.google.com",
	{ ...options, scopes: ["openid", "email", "profile"], validateIDToken: true },
	async ({ tokens }) => {
		let claims = tokens.idTokenClaims();
		return await findOrCreateUser({ id: claims.sub, email: claims.email });
	},
);
```

#### Verify ID token signatures

With `validateIDToken`, set `jwksURI` (`discover` sets it from `jwks_uri`) to verify the signature of the ID token with the provider's public keys. The key set is cached for up to ten minutes, and fetched again (at most once every 30 seconds) when a token uses a key ID it doesn't know. When no key in the set fits the token, or the set can't be fetched in time, `authenticate` throws a `JWKSError`. ID tokens signed with `HS256`, `HS384` or `HS512` are verified with the client secret. Unsigned (`alg: none`) ID tokens are always rejected. Limit the accepted algorithms with `idTokenSigningAlgorithms`.

```ts
new OAuth2Strategy(
	{
		...options,
		validateIDToken: true,
		jwksURI: "https://idp.example.com/.well-known/jwks.json",
		idTokenSigningAlgorithms: ["RS256"],
	},
	verify,
);
```

### Get the user's claims from the UserInfo endpoint

Set `userInfoEndpoint` (`discover` sets it from `userinfo_endpoint`) and call `strategy.userInfo(accessToken)`. Pass the `sub` of the ID token as `expectedSubject`, so the response is checked to be about the same user.

```ts
let strategy = await OAuth2Strategy.discover(
	"https://accounts.google.com",
	{ ...options, scopes: ["openid", "email", "profile"] },
	async ({ tokens }) => {
		let { sub } = tokens.idTokenClaims();
		return await strategy.userInfo(tokens.accessToken(), {
			expectedSubject: sub,
		});
	},
);
```

### Check whether a token is still active

Set `introspectionEndpoint` (`discover` sets it from `introspection_endpoint`) and call `strategy.introspectToken(token, tokenTypeHint?)` to ask the provider whether a token is active and what it grants (RFC 7662). The request uses the same client authentication as the token endpoint.

```ts
let result = await strategy.introspectToken(accessToken, "access_token");
if (!result.active) throw redirect("/login");
```

### Authenticate with a private key (`private_key_jwt`)

With `private_key_jwt` the client proves who it is with a short-lived JWT signed by its private key, and the provider checks it with the public key you registered. There's no shared secret to leak. Set `clientSecret` to `null` and pass the private key, as a `CryptoKey` or a private JWK, in `clientAssertionKey`.

```ts
new OAuth2Strategy(
	{
		...options,
		clientSecret: null,
		tokenEndpointAuthMethod: "private_key_jwt",
		clientAssertionKey: {
			key: JSON.parse(process.env.OAUTH_PRIVATE_JWK!),
			alg: "ES256",
			kid: "2024-01",
		},
	},
	verify,
);
```

With `discover`, passing `clientAssertionKey` is enough: `private_key_jwt` is picked when the provider supports it.

### Authenticate with a TLS client certificate (mTLS)

For `tls_client_auth` and `self_signed_tls_client_auth` (RFC 8705), the client is authenticated by the TLS client certificate, and only `client_id` is sent in the body. Fetch can't be given a certificate in a portable way, so pass a `fetch` that presents it. For example, with Node.js and `undici`:

```ts
import { Agent, fetch } from "undici";

let dispatcher = new Agent({
	connect: { cert: process.env.CLIENT_CERT, key: process.env.CLIENT_KEY },
});

await OAuth2Strategy.discover(
	"https://idp.example.com",
	{
		...options,
		clientSecret: null,
		tokenEndpointAuthMethod: "tls_client_auth",
		fetch: (input, init) => fetch(input, { ...init, dispatcher }),
	},
	verify,
);
```

`discover` uses the provider's `mtls_endpoint_aliases` for the token, revocation, introspection and UserInfo endpoints when one of these methods is set.

### Use Pushed Authorization Requests (PAR)

With `pushedAuthorizationRequests: true`, the strategy sends the authorization request parameters straight to the provider's PAR endpoint (RFC 9126), authenticated as the client, and redirects the user with only the `client_id` and the `request_uri` it gets back. The parameters can't be read or changed in the browser.

```ts
new OAuth2Strategy(
	{
		...options,
		pushedAuthorizationRequestEndpoint: "https://idp.example.com/par",
		pushedAuthorizationRequests: true,
	},
	verify,
);
```

`discover` sets the endpoint from `pushed_authorization_request_endpoint`, and turns PAR on when the provider sets `require_pushed_authorization_requests`.

### Sign the authorization request (JAR)

Set `requestObjectSigningKey` to send the authorization parameters as a signed `request` object (RFC 9101), so the provider can check they came from you, unchanged. The object's `aud` is `issuer`, or the origin of `authorizationEndpoint` if `issuer` isn't set. It combines with PAR: the signed object is what gets pushed.

```ts
new OAuth2Strategy(
	{
		...options,
		requestObjectSigningKey: {
			key: JSON.parse(process.env.OAUTH_PRIVATE_JWK!),
			alg: "PS256",
			kid: "2024-01",
		},
	},
	verify,
);
```

### Bind tokens to a key with DPoP

Pass a key pair in `dpop` to use DPoP (RFC 9449). The provider binds the tokens to that key, so a stolen token is useless without the private key. The authorization request carries the key thumbprint as `dpop_jkt`, token and PAR requests carry a DPoP proof, and `userInfo()` sends DPoP-bound tokens with a proof. When a server asks for a nonce (`use_dpop_nonce`), the request is retried once with it.

```ts
let keyPair = await crypto.subtle.generateKey(
	{ name: "ECDSA", namedCurve: "P-256" },
	false, // the private key can't be exported, the public key always can
	["sign", "verify"],
);

let strategy = new OAuth2Strategy(
	{ ...options, dpop: { keyPair, alg: "ES256" } },
	verify,
);
```

The key pair has to outlive the login: keep using the same one for refreshes and API calls. For your own API requests, create a proof with `strategy.dpopProof(method, url, accessToken)`:

```ts
let url = "https://api.example.com/me";
await fetch(url, {
	headers: {
		Authorization: `DPoP ${accessToken}`,
		DPoP: await strategy.dpopProof("GET", url, accessToken),
	},
});
```

### Get a token for your application (client credentials)

To call an API as your application rather than as a user, use `strategy.clientCredentials()`. It uses the client credentials grant with the same client authentication, DPoP and endpoint as the strategy.

```ts
let tokens = await strategy.clientCredentials({
	scopes: ["read:reports"],
	audience: "https://api.example.com", // for providers like Auth0
});
```

### Exchange a token for another one (RFC 8693)

Use `strategy.exchangeToken()` to trade a token for another one, for example to call a downstream API on behalf of the user. The `OAuth2Strategy.TokenType` constants hold the standard token type identifiers.

```ts
let tokens = await strategy.exchangeToken({
	subjectToken: userAccessToken,
	subjectTokenType: OAuth2Strategy.TokenType.AccessToken,
	audience: "https://downstream.example.com",
	scopes: ["read"],
});
```

### Log in on devices without a browser (device authorization)

For a CLI, a TV or another device that can't show a login page, use the device authorization grant (RFC 8628). Set `deviceAuthorizationEndpoint` (`discover` sets it from `device_authorization_endpoint`), show the user the code, and wait for them to approve it on another device.

```ts
let authorization = await strategy.requestDeviceAuthorization();
console.log(
	`Go to ${authorization.verification_uri} and enter ${authorization.user_code}`,
);
let tokens = await strategy.waitForDeviceAuthorization(authorization);
```

`waitForDeviceAuthorization` polls at the interval the provider asks for, slows down when told to, and throws an `OAuth2RequestError` with `access_denied` or `expired_token` when the user denies or the code expires. Pass `{ signal }` to cancel it.

### Handle invalid form submissions

`FormStrategy` only accepts form submissions: a request other than `GET` or `HEAD`, with an `application/x-www-form-urlencoded` or `multipart/form-data` body that can be parsed. Anything else, such as a JSON body, throws an `InvalidRequestError` before your callback runs. Answer it with a 400.

```ts
import { InvalidRequestError } from "remix-auth/form";

export async function action({ request }: Route.ActionArgs) {
	try {
		let user = await authenticator.authenticate("user-pass", request);
		// ...
	} catch (error) {
		if (error instanceof InvalidRequestError) {
			return data({ error: "Invalid request" }, { status: 400 });
		}
		throw error;
	}
}
```

### Protect form logins against CSRF

Browsers send a `Sec-Fetch-Site` header saying where a request came from. Set `csrf: true` and `FormStrategy` uses it to reject forms submitted from other sites (cross-site request forgery, including login CSRF) with a `CSRFError`, before reading the body. It then accepts `same-origin` and `none` (a request the user started directly). Requests without the header, from older browsers or non-browser clients, are let through: cover them with `SameSite` cookies or a CSRF token in your app if you need to.

```ts
import { CSRFError, FormStrategy } from "remix-auth/form";

// Accept forms from your own origin and requests the user started directly
new FormStrategy({ csrf: true }, verify);

// Also accept forms from other subdomains of your site
new FormStrategy({ csrf: { allow: ["same-origin", "same-site"] } }, verify);
```

Answer a `CSRFError` with a 403.

### Consume the request body

`FormStrategy` reads the form from a clone of the request, so you can still read the body after `authenticate`. That keeps a second copy of the body in memory. If you don't need the body afterwards (the callback gets `form`), set `consumeBody: true` to read the request itself, which helps with large forms such as file uploads.

```ts
new FormStrategy({ consumeBody: true }, async ({ form }) => {
	// ...
});
```

### Validate the form with a schema

Pass any [Standard Schema](https://standardschema.dev) (`remix/data-schema`, Zod, Valibot, ArkType...) as `schema`, and the callback receives the validated, typed output as `data`. A form that doesn't match throws a `FormValidationError` before your callback runs, with the `issues` and a `fieldErrors()` helper. The form is turned into an object first: a field that appears once is a string (or a `File`), one that appears more than once is an array.

```ts
import { object, string } from "remix/data-schema";
import { email, minLength } from "remix/data-schema/checks";
import { FormStrategy, FormValidationError } from "remix-auth/form";

let strategy = new FormStrategy(
	{
		schema: object({
			email: string().pipe(email()),
			password: string().pipe(minLength(8)),
		}),
	},
	async ({ data }) => await login(data.email, data.password),
);

export async function action({ request }: Route.ActionArgs) {
	try {
		return await authenticator.authenticate("user-pass", request);
	} catch (error) {
		if (error instanceof FormValidationError) {
			return data({ errors: error.fieldErrors() }, { status: 400 });
		}
		throw error;
	}
}
```

`fieldErrors()` groups the messages by field name, so you can render each one next to its input. Issues that aren't about a single field are under the `""` key.

```ts
// error.fieldErrors()
{
	email: ["Expected valid email"],
	password: ["Expected at least 8 characters"],
}
```

```tsx
export default function Login({ actionData }: Route.ComponentProps) {
	let errors = actionData?.errors;
	return (
		<Form method="post">
			<input type="email" name="email" />
			{errors?.email?.map((message) => (
				<p key={message}>{message}</p>
			))}
			<input type="password" name="password" />
			{errors?.password?.map((message) => (
				<p key={message}>{message}</p>
			))}
			<button>Sign in</button>
		</Form>
	);
}
```

### Create a strategy

All strategies extend the `Strategy` abstract class exported by Remix Auth. You can create your own strategies by extending this class and implementing the `authenticate` method.

```ts
import { Strategy } from "remix-auth/strategy";

export namespace MyStrategy {
	export interface ConstructorOptions {
		// The values you will pass to the constructor
	}

	export interface CallbackOptions {
		// The values you will pass to the callback function
	}
}

export class MyStrategy<SessionData> extends Strategy<
	SessionData,
	MyStrategy.CallbackOptions
> {
	constructor(
		protected options: MyStrategy.ConstructorOptions,
		callback: Strategy.CallbackFunction<
			SessionData,
			MyStrategy.CallbackOptions
		>,
	) {
		super(callback);
	}

	async authenticate(request: Request): Promise<SessionData> {
		// Your logic here, you can use `this.options` to get constructor options
		// Extract data from the request and call the callback
		return await this.callback({/* your callback options here */});
	}
}
```

At some point in your `authenticate` method, you will need to call `this.callback(options)` to call the callback function the application defined.

The options will depend on the second generic you pass to the `Strategy` class.

What you want to pass to the `callback` method is up to you and what your authentication flow needs.

#### Strategy with extra authenticate parameters

You can also create strategies that accept additional parameters in their `authenticate` method. This is useful when you need to pass extra configuration or options at authentication time.

```ts
export class LoginStrategy<SessionData> extends Strategy<
	SessionData,
	LoginStrategy.CallbackOptions
> {
	constructor(
		callback: Strategy.CallbackFunction<
			SessionData,
			LoginStrategy.CallbackOptions
		>,
	) {
		super(callback);
	}

	async authenticate(
		request: Request,
		usernameField: string,
		passwordField = "password",
	): Promise<SessionData> {
		let formData = await request.formData();

		return await this.callback({
			form: formData,
			fields: {
				username: usernameField,
				password: passwordField,
			},
		});
	}
}

export namespace LoginStrategy {
	export interface CallbackOptions {
		form: FormData;
		fields: { username: string; password: string };
	}
}
```

When using this strategy, you can pass the extra parameters to the authenticate method:

```ts
// In your authenticator setup
const authenticator = new Authenticator({
	strategies: {
		login: new LoginStrategy(async ({ form, fields }) => {
			const username = form.get(fields.username) as string;
			const password = form.get(fields.password) as string;

			if (username && password) {
				return await findUserByCredentials(username, password);
			}
			throw new Error("Invalid login data");
		}),
	},
});

// In your route action
export async function action({ request }: Route.ActionArgs) {
	// Pass the username field name as an extra parameter
	let sessionData = await authenticator.authenticate("login", request, "email");
	// ... rest of your logic
}
```

#### Store intermediate state

If your strategy needs to store intermediate state, you can override the `contructor` method to expect a `Cookie` object, or even a `SessionStorage` object.

```ts
import { SetCookie } from "@remix-run/headers";

export class MyStrategy<SessionData> extends Strategy<
	SessionData,
	MyStrategy.CallbackOptions
> {
	constructor(
		protected cookieName: string,
		callback: Strategy.CallbackFunction<
			SessionData,
			MyStrategy.CallbackOptions
		>,
	) {
		super(callback);
	}

	async authenticate(request: Request): Promise<SessionData> {
		let header = new SetCookie({
			name: this.cookieName,
			value: "some value",
			// more options
		});
		// More code
	}
}
```

The result of `header.toString()` will be a string you have to send to the browser using the `Set-Cookie` header, this can be done by throwing a redirect with the header.

```ts
export class MyStrategy<SessionData> extends Strategy<
	SessionData,
	MyStrategy.CallbackOptions
> {
	constructor(
		protected cookieName: string,
		callback: Strategy.CallbackFunction<
			SessionData,
			MyStrategy.CallbackOptions
		>,
	) {
		super(callback);
	}

	async authenticate(request: Request): Promise<SessionData> {
		let header = new SetCookie({
			name: this.cookieName,
			value: "some value",
			// more options
		});
		throw redirect("/some-route", {
			headers: { "Set-Cookie": header.toString() },
		});
	}
}
```

Then you can read the value in the next request using the `Cookie` object from the `@remix-run/headers` package.

```ts
import { Cookie } from "@remix-run/headers";

export class MyStrategy<SessionData> extends Strategy<
	SessionData,
	MyStrategy.CallbackOptions
> {
	constructor(
		protected cookieName: string,
		callback: Strategy.CallbackFunction<
			SessionData,
			MyStrategy.CallbackOptions
		>,
	) {
		super(callback);
	}

	async authenticate(request: Request): Promise<SessionData> {
		let cookie = new Cookie(request.headers.get("cookie") ?? "");
		let value = cookie.get(this.cookieName);
		// More code
	}
}
```

#### Use AsyncLocalStorage to pass context data to strategy callbacks

If you need to pass additional context data from your middleware, loader, or action functions to your strategy callbacks (such as a database instance, request context, or user preferences), you can use the `AsyncLocalStorage` API. This is particularly useful when you want to avoid tight coupling between your strategies and specific database or service implementations.

```ts
import { AsyncLocalStorage } from "async_hooks";

// Define the context data you want to pass to strategies
export const asyncLocalStorage = new AsyncLocalStorage<{
	db: DatabaseInstance;
	requestId: string;
	// ... other context values
}>();

// In your strategy callback, access the context
export const authenticator = new Authenticator({
	strategies: {
		"user-pass": new FormStrategy(async ({ form }) => {
			const email = form.get("email") as string;
			const password = form.get("password") as string;

			if (!email || !password) {
				throw new Error("Email and password are required");
			}

			// Access the context from AsyncLocalStorage
			const store = asyncLocalStorage.getStore();
			if (!store) throw new Error("Authentication context not available");

			const { db, requestId } = store;

			// Use the database instance from context
			const user = await db.user.findUnique({ where: { email } });
			if (!user || !(await bcrypt.compare(password, user.password))) {
				throw new Error("Invalid email or password");
			}

			// Log with request ID for debugging
			console.log(`User ${user.id} authenticated for request ${requestId}`);

			return {
				id: user.id,
				email: user.email,
				name: user.name,
			};
		}),
	},
});
```

Then you can set the context in your route functions:

```ts
export async function action({ request }: Route.ActionArgs) {
	// Set up the context for the authentication
	const context = {
		db: getDatabaseInstance(),
		requestId: generateRequestId(),
	};

	// Run authentication with the context
	let sessionData = await asyncLocalStorage.run(context, () =>
		authenticator.authenticate("user-pass", request),
	);

	let session = await sessionStorage.getSession(request.headers.get("cookie"));
	session.set("user", sessionData);

	return redirect("/dashboard", {
		headers: { "Set-Cookie": await sessionStorage.commitSession(session) },
	});
}
```

## License

See [LICENSE](./LICENSE).

## Author

- [Sergio Xalambrí](https://sergiodxa.com)
