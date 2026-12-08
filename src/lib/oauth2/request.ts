/**
 * OAuth 2.0 token endpoint request helpers.
 *
 * Adapted from Arctic by pilcrowOnPaper (MIT).
 */

import { iife } from "@sdxc/iife";
import { encodeBase64 } from "./encoding.js";
import { OAuth2Tokens } from "./tokens.js";

/**
 * Options for the HTTP requests the client sends to the provider.
 */
/**
 * The `fetch` signature remix-auth calls. `globalThis.fetch` fits it, and so
 * does any wrapper around it.
 */
export type Fetch = (
	input: RequestInfo | URL,
	init?: RequestInit,
) => Promise<Response>;

export interface FetchOptions {
	/**
	 * The `fetch` implementation to use. Useful to add a proxy, client
	 * certificates (mTLS), logging, or to mock the provider in tests.
	 * @default globalThis.fetch
	 */
	fetch?: Fetch;
	/**
	 * Abort a request to the provider after this many milliseconds.
	 * @default undefined (no timeout)
	 */
	timeout?: number;
}

export function createOAuth2Request(
	endpoint: string,
	body: URLSearchParams,
	options: FetchOptions = {},
): Request {
	let bodyBytes = new TextEncoder().encode(body.toString());
	let request = new Request(endpoint, {
		method: "POST",
		body: bodyBytes,
		signal: createTimeoutSignal(options.timeout),
	});
	request.headers.set("Content-Type", "application/x-www-form-urlencoded");
	request.headers.set("Accept", "application/json");
	// Required by GitHub, and probably by others as well
	request.headers.set("User-Agent", "remix-auth");
	// Required by Reddit
	request.headers.set("Content-Length", bodyBytes.byteLength.toString());
	return request;
}

/**
 * Encode client credentials for HTTP Basic authentication.
 *
 * Per RFC 6749 §2.3.1, the client ID and secret are each
 * `application/x-www-form-urlencoded` encoded before they are joined with `:`
 * and Base64-encoded. Without that step, reserved characters like `:` or `+`
 * in either value are misparsed by conforming authorization servers.
 */
export function encodeBasicCredentials(
	username: string,
	password: string,
): string {
	let encoded = `${formUrlEncode(username)}:${formUrlEncode(password)}`;
	let bytes = new TextEncoder().encode(encoded);
	return encodeBase64(bytes);
}

function formUrlEncode(value: string): string {
	return encodeURIComponent(value).replaceAll("%20", "+");
}

/**
 * Create an AbortSignal that aborts after `timeout` milliseconds, or
 * undefined when no timeout is set.
 */
export function createTimeoutSignal(timeout?: number) {
	if (timeout === undefined) return undefined;
	return AbortSignal.timeout(timeout);
}

export async function sendTokenRequest(
	request: Request,
	fetch: Fetch = globalThis.fetch,
): Promise<OAuth2Tokens> {
	return new OAuth2Tokens(
		await sendJSONRequest(request, fetch, "access_token"),
	);
}

/**
 * Send a request to an OAuth 2.0 endpoint that answers with a JSON object,
 * and turn OAuth error responses into OAuth2RequestError.
 *
 * @param successField A field that is always in a successful response. A 200
 * response with `error` and without this field is treated as an error, which
 * some providers (GitHub, for example) send for failed requests.
 */
export async function sendJSONRequest(
	request: Request,
	fetch: Fetch = globalThis.fetch,
	successField?: string,
): Promise<object> {
	let response = await iife(async () => {
		try {
			return await fetch(request);
		} catch (e) {
			throw new OAuth2FetchError(e);
		}
	});

	if (response.status === 400 || response.status === 401) {
		let data: unknown = await iife(async () => {
			try {
				return await response.json();
			} catch {
				throw new UnexpectedResponseError(response.status);
			}
		});
		if (typeof data !== "object" || data === null) {
			throw new UnexpectedErrorResponseBodyError(response.status, data);
		}
		throw iife(() => {
			try {
				return createOAuth2RequestError(data);
			} catch {
				return new UnexpectedErrorResponseBodyError(response.status, data);
			}
		});
	}

	if (response.status === 200 || response.status === 201) {
		let data: unknown = await iife(async () => {
			try {
				return await response.json();
			} catch {
				throw new UnexpectedResponseError(response.status);
			}
		});
		if (typeof data !== "object" || data === null) {
			throw new UnexpectedErrorResponseBodyError(response.status, data);
		}
		if ("error" in data && !(successField && successField in data)) {
			throw iife(() => {
				try {
					return createOAuth2RequestError(data);
				} catch {
					return new UnexpectedErrorResponseBodyError(response.status, data);
				}
			});
		}
		return data;
	}

	if (response.body !== null) {
		await response.body.cancel();
	}
	throw new UnexpectedResponseError(response.status);
}

export async function sendTokenRevocationRequest(
	request: Request,
	fetch: Fetch = globalThis.fetch,
): Promise<void> {
	let response = await iife(async () => {
		try {
			return await fetch(request);
		} catch (e) {
			throw new OAuth2FetchError(e);
		}
	});

	if (response.status === 400 || response.status === 401) {
		let data: unknown = await iife(async () => {
			try {
				return await response.json();
			} catch {
				throw new UnexpectedErrorResponseBodyError(response.status, null);
			}
		});
		if (typeof data !== "object" || data === null) {
			throw new UnexpectedErrorResponseBodyError(response.status, data);
		}
		throw iife(() => {
			try {
				return createOAuth2RequestError(data);
			} catch {
				return new UnexpectedErrorResponseBodyError(response.status, data);
			}
		});
	}

	if (response.status === 200) {
		if (response.body !== null) {
			await response.body.cancel();
		}
		return;
	}

	if (response.body !== null) {
		await response.body.cancel();
	}
	throw new UnexpectedResponseError(response.status);
}

export function createOAuth2RequestError(result: object): OAuth2RequestError {
	let code: string;
	if ("error" in result && typeof result.error === "string") {
		code = result.error;
	} else {
		throw new Error("Invalid error response");
	}

	let description: string | null = null;
	let uri: string | null = null;
	let state: string | null = null;

	if ("error_description" in result) {
		if (typeof result.error_description !== "string") {
			throw new Error("Invalid data");
		}
		description = result.error_description;
	}
	if ("error_uri" in result) {
		if (typeof result.error_uri !== "string") {
			throw new Error("Invalid data");
		}
		uri = result.error_uri;
	}
	if ("state" in result) {
		if (typeof result.state !== "string") {
			throw new Error("Invalid data");
		}
		state = result.state;
	}

	return new OAuth2RequestError(code, description, uri, state);
}

export class OAuth2FetchError extends Error {
	constructor(cause: unknown) {
		super("Failed to send request", { cause });
	}
}

export class OAuth2RequestError extends Error {
	code: string;
	description: string | null;
	uri: string | null;
	state: string | null;

	constructor(
		code: string,
		description: string | null,
		uri: string | null,
		state: string | null,
	) {
		super(`OAuth request error: ${code}`);
		this.code = code;
		this.description = description;
		this.uri = uri;
		this.state = state;
	}
}

export class UnexpectedResponseError extends Error {
	status: number;

	constructor(responseStatus: number) {
		super("Unexpected error response");
		this.status = responseStatus;
	}
}

export class UnexpectedErrorResponseBodyError extends Error {
	status: number;
	data: unknown;

	constructor(status: number, data: unknown) {
		super("Unexpected error response body");
		this.status = status;
		this.data = data;
	}
}
