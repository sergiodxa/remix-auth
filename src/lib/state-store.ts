import { Cookie, SetCookie, type SetCookieInit } from "@remix-run/headers";

/**
 * Branded type for State to improve type safety.
 */
export type State = string & { __brand: "State" };

/**
 * Branded type for CodeVerifier to improve type safety.
 */
export type CodeVerifier = string & { __brand: "CodeVerifier" };

/**
 * Check that a value can be a state: a non-empty string of visible ASCII
 * characters (RFC 6749 appendix A.5). An empty state never matches.
 */
export function isState(value: string): value is State {
	return /^[\x20-\x7E]+$/.test(value);
}

/**
 * Check that a value is a PKCE code verifier: 43 to 128 unreserved
 * characters (RFC 7636 section 4.1).
 */
export function isCodeVerifier(value: string): value is CodeVerifier {
	return /^[A-Za-z0-9\-._~]{43,128}$/.test(value);
}

/**
 * This class is used to store the state and code verifier for the OAuth2 flow.
 *
 * If the user is redirected to the authorization endpoint, we need to store the
 * state and code verifier in a cookie so we can check that the state matches
 * when the user is redirected back to the application.
 *
 * The problem is that the user can open multiple tabs, and we need to keep
 * track of the state and code verifier for each tab. This class helps us do
 * that.
 *
 * It's a simple class that stores the state in a Set and the code verifier in a
 * Map. The state is used as the key to the code verifier, so we can easily
 * retrieve it when needed. We also have a method to convert the store to a
 * string, so we can store it in a cookie.
 *
 * The class also has a static method to create a new instance from a Request
 * object, this is useful when we need to get the store from the cookie.
 *
 * Cookies are named `<name>:<uuid>`. By default `name` is `__Host-oauth2`.
 * `fromRequest` reads a cookie only when the full name matches.
 */
export class StateStore {
	states = new Set<State>();
	codeVerifiers = new Map<State, CodeVerifier>();
	nonces = new Map<State, string>();

	/**
	 * The current state value to be serialized in the next toString() call.
	 * This is set by the set() method and represents the state for the current
	 * authentication flow. Each OAuth2Strategy creates its own StateStore
	 * instance per authentication request, so there's no risk of race conditions
	 * between concurrent authentication flows.
	 */
	state: State | undefined;

	/**
	 * The current code verifier to be serialized in the next toString() call.
	 * This is set by the set() method and corresponds to the current state.
	 * Each OAuth2Strategy creates its own StateStore instance per authentication
	 * request, so there's no risk of race conditions between concurrent
	 * authentication flows.
	 */
	codeVerifier: CodeVerifier | undefined;

	/**
	 * The name of the cookie each state was read from, filled by
	 * `fromRequest`, so the cookie can be deleted once the flow completes.
	 */
	cookieNames = new Map<State, string>();

	constructor(params = new URLSearchParams()) {
		for (let [key, value] of params) {
			if (key === "state") continue;
			if (key.startsWith(NONCE_PREFIX)) {
				let state = key.slice(NONCE_PREFIX.length);
				if (isState(state)) this.nonces.set(state, value);
				continue;
			}
			// Skip anything that isn't a state and code verifier pair, such as a
			// tampered cookie.
			if (!isState(key) || !isCodeVerifier(value)) continue;
			this.states.add(key);
			this.codeVerifiers.set(key, value);
		}
	}

	/**
	 * Append a new state and code verifier to the store.
	 *
	 * This method sets the instance properties `state` and `codeVerifier` which
	 * will be used by the next toString() call to serialize the current state.
	 * It also adds the state and verifier to the collection properties (states
	 * Set and codeVerifiers Map) for validation purposes.
	 *
	 * Note: The instance properties track the "current" state being set. Since
	 * each OAuth2 authentication flow creates its own StateStore instance and
	 * calls set() followed immediately by toString() in the same request, there
	 * is no risk of race conditions between concurrent authentication flows.
	 */
	set(state: State, verifier?: CodeVerifier, nonce?: string) {
		this.state = state;
		this.codeVerifier = verifier;

		this.states.add(state);
		if (verifier) this.codeVerifiers.set(state, verifier);
		if (nonce) this.nonces.set(state, nonce);
	}

	/**
	 * Get the OIDC nonce sent with the given state, if any
	 */
	getNonce(state: State) {
		return this.nonces.get(state);
	}

	/**
	 * Check if the store has the given state
	 */
	has(state?: State) {
		// Compare against undefined, not truthiness: an empty string is a state
		// value (and never a valid one), not a request to check for any state.
		if (state !== undefined) return this.states.has(state);
		return this.states.size > 0;
	}

	/**
	 * Get the code verifier for the given state
	 */
	get(state: State) {
		return this.codeVerifiers.get(state);
	}

	/**
	 * Convert the store to a string.
	 *
	 * This method serializes only the current state and code verifier (set via
	 * the set() method) into a URL-encoded string suitable for storing in a
	 * cookie.
	 *
	 * The serialization includes:
	 * - A "state" parameter with the current state value
	 * - A parameter with the state as the key and the code verifier as the value
	 *
	 * Note: This method only serializes the instance properties (state and
	 * codeVerifier), not the entire collection of states/verifiers. This is
	 * intentional as each OAuth2 flow creates its own StateStore instance and
	 * only needs to serialize its own state.
	 *
	 * @returns A URL-encoded string representation of the current state and code
	 * verifier, or an empty string if either is not set.
	 */
	toString() {
		if (!this.state) return "";
		if (!this.codeVerifier) return "";

		let params = new URLSearchParams();

		params.set("state", this.state);
		params.set(this.state, this.codeVerifier);
		let nonce = this.nonces.get(this.state);
		if (nonce) params.set(`${NONCE_PREFIX}${this.state}`, nonce);

		return params.toString();
	}

	/**
	 * Serialize the current state into a `Set-Cookie` header.
	 *
	 * The cookie name is `<resolved-name>:<uuid>`. `resolved-name` is
	 * `__Host-<cookieName>` unless a `domain` is set or `secure` is `false`.
	 * A `cookieName` that already starts with `__Host-` is kept as-is, and the
	 * cookie is still emitted with `Secure`, `Path=/`, and no `Domain`.
	 */
	toSetCookie(
		cookieName = "oauth2",
		options: Omit<SetCookieInit, "value"> = {},
	) {
		let id = crypto.randomUUID();
		let baseName = resolveStateCookieName(cookieName, options);
		let hostCookie = baseName.startsWith("__Host-");

		let header = new SetCookie({
			httpOnly: true, // Prevents JavaScript from accessing the cookie
			maxAge: 60 * 5, // 5 minutes
			path: "/", // Allow the cookie to be sent to any path
			sameSite: "Lax", // Sent on the top-level return from the identity provider
			secure: true,
			...options,
			value: this.toString(),
			name: `${baseName}:${id}`,
		});

		// `__Host-` requires Secure, Path=/, and no Domain. Enforce those even
		// when the caller passed other attributes.
		if (hostCookie) {
			header.secure = true;
			header.path = "/";
			header.domain = undefined;
		}

		return header;
	}

	/**
	 * Create a new instance from the request's cookies.
	 *
	 * A cookie is used only when its name is exactly `<resolved-name>:<uuid>`.
	 * `resolved-name` follows the same rules as {@link StateStore.toSetCookie}.
	 * Names that merely start with the configured name are ignored. Every
	 * matching cookie is combined so concurrent flows (multiple tabs) can be
	 * checked together.
	 */
	static fromRequest(
		request: Request,
		cookieName = "oauth2",
		options: Omit<SetCookieInit, "value"> = {},
	) {
		let baseName = resolveStateCookieName(cookieName, options);
		let pattern = stateCookiePattern(baseName);
		let cookie = new Cookie(request.headers.get("cookie") ?? "");

		let params = new URLSearchParams();
		let cookieNames = new Map<State, string>();

		for (let name of cookie.names) {
			if (!pattern.test(name)) continue;
			let value = cookie.get(name);
			if (!value) continue;
			for (let [key, item] of new URLSearchParams(value)) {
				params.append(key, item);
				if (key === "state" || key.startsWith(NONCE_PREFIX)) continue;
				if (isState(key)) cookieNames.set(key, name);
			}
		}

		let store = new StateStore(params);
		store.cookieNames = cookieNames;
		return store;
	}

	/**
	 * Create a `Set-Cookie` header that deletes the cookie holding `state`, or
	 * undefined if the state was not read from a cookie.
	 *
	 * The attributes match the ones used by {@link StateStore.toSetCookie}, so
	 * the browser treats it as the same cookie.
	 */
	toDeleteCookie(state: State, options: Omit<SetCookieInit, "value"> = {}) {
		let name = this.cookieNames.get(state);
		if (!name) return undefined;

		let header = new SetCookie({
			httpOnly: true,
			path: "/",
			sameSite: "Lax",
			secure: true,
			...options,
			name,
			value: "",
			maxAge: 0,
			expires: new Date(0),
		});

		if (name.startsWith("__Host-")) {
			header.secure = true;
			header.path = "/";
			header.domain = undefined;
		}

		return header;
	}
}

/** Cookie keys holding a nonce are `nonce.<state>`, states never have a dot. */
const NONCE_PREFIX = "nonce.";

/**
 * `__Host-` cookies must be Secure, Path=/, and host-only (no Domain).
 * Skip adding the prefix when the caller sets a domain or turns Secure off.
 * A name that already starts with `__Host-` is preserved, so those options
 * do not remove the prefix.
 */
function resolveStateCookieName(
	cookieName: string,
	options: { domain?: string; secure?: boolean },
) {
	let name = cookieName || "oauth2";
	if (name.startsWith("__Host-")) return name;
	if (options.domain) return name;
	if (options.secure === false) return name;
	return `__Host-${name}`;
}

/** `crypto.randomUUID()` shape, matched case-sensitively against the cookie name. */
const STATE_COOKIE_ID =
	"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";

function stateCookiePattern(cookieName: string) {
	return new RegExp(`^${escapeRegExp(cookieName)}:${STATE_COOKIE_ID}$`);
}

function escapeRegExp(value: string) {
	return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
