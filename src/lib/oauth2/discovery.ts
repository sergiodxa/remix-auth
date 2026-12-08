/**
 * Authorization server metadata discovery (OpenID Connect Discovery 1.0 and
 * RFC 8414 OAuth 2.0 Authorization Server Metadata).
 */

import { iife } from "@sdxc/iife";
import { isRecord, isStringArray } from "../guards.js";
import { type FetchOptions, createTimeoutSignal } from "./request.js";

const OPENID_CONFIGURATION = "openid-configuration";
const OAUTH_AUTHORIZATION_SERVER = "oauth-authorization-server";

/**
 * The subset of the provider metadata that remix-auth uses. Every other
 * field the provider returns is kept in `raw`.
 */
export interface AuthorizationServerMetadata {
	issuer: string;
	authorization_endpoint: string;
	token_endpoint: string;
	revocation_endpoint?: string;
	jwks_uri?: string;
	userinfo_endpoint?: string;
	end_session_endpoint?: string;
	introspection_endpoint?: string;
	device_authorization_endpoint?: string;
	pushed_authorization_request_endpoint?: string;
	require_pushed_authorization_requests?: boolean;
	/**
	 * Endpoints to use instead of the regular ones when authenticating with a
	 * TLS client certificate (RFC 8705 section 5).
	 */
	mtls_endpoint_aliases?: Record<string, string>;
	code_challenge_methods_supported?: string[];
	token_endpoint_auth_methods_supported?: string[];
	authorization_response_iss_parameter_supported?: boolean;
	/** The full metadata document, as returned by the provider. */
	raw: Record<string, unknown>;
}

/**
 * Thrown by `OAuth2Strategy.discover` when the provider metadata can't be
 * fetched or doesn't pass validation.
 */
export class OAuth2DiscoveryError extends Error {
	override name = "OAuth2DiscoveryError";
}

/**
 * Fetch and validate the metadata of the provider at `uri`.
 *
 * `uri` is the issuer identifier (e.g. `https://accounts.google.com`) or the
 * full URL of the metadata document. For an issuer identifier, these URLs are
 * tried in order until one answers with a 2xx status:
 *
 * 1. `<issuer>/.well-known/openid-configuration` (OIDC Discovery)
 * 2. `<origin>/.well-known/oauth-authorization-server<path>` (RFC 8414)
 * 3. `<origin>/.well-known/openid-configuration<path>` (RFC 8414 section 5,
 *    only when the issuer has a path)
 */
export async function fetchMetadata(
	uri: string | URL,
	options: FetchOptions = {},
): Promise<AuthorizationServerMetadata> {
	let { urls, issuer } = metadataURLs(uri);

	let fetch = options.fetch ?? globalThis.fetch;
	let response = await iife(async () => {
		for (let url of urls) {
			assertSecure(url, "metadata URL");
			let response = await fetch(url, {
				headers: { Accept: "application/json" },
				signal: createTimeoutSignal(options.timeout),
			});
			if (response.ok) return response;
			await response.body?.cancel();
		}

		throw new OAuth2DiscoveryError(`Failed to discover issuer at ${issuer}`);
	});

	let raw: unknown = await response.json();
	if (!isRecord(raw)) {
		throw new OAuth2DiscoveryError("The provider metadata is not an object.");
	}

	return validateMetadata(raw, issuer);
}

function validateMetadata(
	raw: Record<string, unknown>,
	expectedIssuer: string,
): AuthorizationServerMetadata {
	let issuer = requiredString(raw, "issuer");

	// OIDC Discovery 1.0 section 4.3: the issuer in the metadata must be the
	// one the metadata was requested for. This stops a provider (or anyone who
	// can change its metadata) from impersonating another one.
	if (trimSlash(issuer) !== trimSlash(expectedIssuer)) {
		throw new OAuth2DiscoveryError(
			`The issuer in the metadata (${issuer}) doesn't match the expected issuer (${expectedIssuer}).`,
		);
	}

	let metadata: AuthorizationServerMetadata = {
		issuer,
		authorization_endpoint: requiredEndpoint(raw, "authorization_endpoint"),
		token_endpoint: requiredEndpoint(raw, "token_endpoint"),
		revocation_endpoint: endpoint(raw, "revocation_endpoint"),
		jwks_uri: endpoint(raw, "jwks_uri"),
		userinfo_endpoint: endpoint(raw, "userinfo_endpoint"),
		end_session_endpoint: endpoint(raw, "end_session_endpoint"),
		introspection_endpoint: endpoint(raw, "introspection_endpoint"),
		device_authorization_endpoint: endpoint(
			raw,
			"device_authorization_endpoint",
		),
		pushed_authorization_request_endpoint: endpoint(
			raw,
			"pushed_authorization_request_endpoint",
		),
		require_pushed_authorization_requests:
			raw.require_pushed_authorization_requests === true,
		mtls_endpoint_aliases: endpointAliases(raw, "mtls_endpoint_aliases"),
		code_challenge_methods_supported: stringArray(
			raw,
			"code_challenge_methods_supported",
		),
		token_endpoint_auth_methods_supported: stringArray(
			raw,
			"token_endpoint_auth_methods_supported",
		),
		authorization_response_iss_parameter_supported:
			raw.authorization_response_iss_parameter_supported === true,
		raw,
	};

	return metadata;
}

/**
 * Work out the metadata URLs to try and the issuer they belong to.
 */
function metadataURLs(uri: string | URL): { urls: URL[]; issuer: string } {
	let url = new URL(uri);
	let index = url.pathname.indexOf("/.well-known/");

	if (index !== -1) {
		let issuer = new URL(url.origin);
		let rest = url.pathname.slice(index + "/.well-known/".length);
		let slash = rest.indexOf("/");
		if (index === 0 && slash !== -1) {
			// RFC 8414 form, the issuer path comes after the well-known name:
			// https://idp.example/.well-known/oauth-authorization-server/tenant
			issuer.pathname = rest.slice(slash);
		} else {
			// OIDC form, the well-known path is appended to the issuer:
			// https://idp.example/tenant/.well-known/openid-configuration
			issuer.pathname = url.pathname.slice(0, index);
		}
		return { urls: [url], issuer: stripRootSlash(issuer) };
	}

	let issuer = stripRootSlash(url);
	let path = url.pathname === "/" ? "" : trimSlash(url.pathname);

	let urls = [
		new URL(`${url.origin}${path}/.well-known/${OPENID_CONFIGURATION}`),
		new URL(`${url.origin}/.well-known/${OAUTH_AUTHORIZATION_SERVER}${path}`),
	];
	if (path) {
		urls.push(
			new URL(`${url.origin}/.well-known/${OPENID_CONFIGURATION}${path}`),
		);
	}

	return { urls, issuer };
}

/** `new URL("https://idp.example").toString()` adds a `/` the issuer lacks. */
function stripRootSlash(url: URL) {
	return url.pathname === "/" ? url.origin : `${url.origin}${url.pathname}`;
}

/**
 * Endpoints must use HTTPS. Loopback hosts are allowed over HTTP for local
 * development.
 */
export function assertSecure(url: URL, name: string) {
	if (url.protocol === "https:") return;
	if (url.protocol === "http:" && isLoopback(url.hostname)) return;
	throw new OAuth2DiscoveryError(`The ${name} must use https: ${url}`);
}

function isLoopback(hostname: string) {
	return (
		hostname === "localhost" ||
		hostname.endsWith(".localhost") ||
		hostname === "127.0.0.1" ||
		hostname === "[::1]"
	);
}

function trimSlash(value: string) {
	return value.endsWith("/") ? value.slice(0, -1) : value;
}

function requiredString(raw: Record<string, unknown>, key: string) {
	let value = raw[key];
	if (typeof value !== "string" || value.length === 0) {
		throw new OAuth2DiscoveryError(`The provider metadata is missing ${key}.`);
	}
	return value;
}

function endpoint(
	raw: Record<string, unknown>,
	key: string,
): string | undefined {
	if (raw[key] === undefined) return undefined;
	return requiredEndpoint(raw, key);
}

function requiredEndpoint(raw: Record<string, unknown>, key: string): string {
	let value = requiredString(raw, key);
	let url = iife(() => {
		try {
			return new URL(value);
		} catch {
			throw new OAuth2DiscoveryError(`The ${key} is not a valid URL: ${value}`);
		}
	});
	assertSecure(url, key);
	return value;
}

function endpointAliases(
	raw: Record<string, unknown>,
	key: string,
): Record<string, string> | undefined {
	let value = raw[key];
	if (value === undefined) return undefined;
	if (!isRecord(value)) {
		throw new OAuth2DiscoveryError(`The ${key} must be an object.`);
	}
	let aliases: Record<string, string> = {};
	for (let name of Object.keys(value)) {
		aliases[name] = requiredEndpoint(value, name);
	}
	return aliases;
}

function stringArray(
	raw: Record<string, unknown>,
	key: string,
): string[] | undefined {
	let value = raw[key];
	if (value === undefined) return undefined;
	if (!isStringArray(value)) {
		throw new OAuth2DiscoveryError(`The ${key} must be an array of strings.`);
	}
	return value;
}
