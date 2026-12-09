/**
 * Authorization server metadata discovery (OpenID Connect Discovery 1.0).
 */

import { iife } from "@sdxc/iife";
import { isRecord, isStringArray } from "../guards.js";
import { type FetchOptions, createTimeoutSignal } from "./request.js";

const OPENID_CONFIGURATION = ".well-known/openid-configuration";

/**
 * The subset of the provider metadata that remix-auth uses. Every other
 * field the provider returns is kept in `raw`.
 */
export interface AuthorizationServerMetadata {
	issuer: string;
	authorization_endpoint: string;
	token_endpoint: string;
	revocation_endpoint?: string;
	code_challenge_methods_supported?: string[];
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
 * full URL of the metadata document.
 */
export async function fetchMetadata(
	uri: string | URL,
	options: FetchOptions = {},
): Promise<AuthorizationServerMetadata> {
	let { url, issuer } = metadataURL(uri);

	assertSecure(url, "metadata URL");

	let fetch = options.fetch ?? globalThis.fetch;
	let response = await fetch(url, {
		headers: { Accept: "application/json" },
		signal: createTimeoutSignal(options.timeout),
	});

	if (!response.ok) {
		throw new OAuth2DiscoveryError(`Failed to discover issuer at ${url}`);
	}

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
		code_challenge_methods_supported: stringArray(
			raw,
			"code_challenge_methods_supported",
		),
		raw,
	};

	return metadata;
}

/**
 * Work out the metadata URL and the issuer it belongs to.
 */
function metadataURL(uri: string | URL) {
	let url = new URL(uri);

	if (url.pathname.includes("/.well-known/")) {
		let issuer = new URL(url);
		issuer.pathname = url.pathname.slice(
			0,
			url.pathname.indexOf("/.well-known/"),
		);
		issuer.search = "";
		return { url, issuer: issuer.toString() };
	}

	let issuer = url.toString();
	url.pathname = url.pathname.endsWith("/")
		? `${url.pathname}${OPENID_CONFIGURATION}`
		: `${url.pathname}/${OPENID_CONFIGURATION}`;
	return { url, issuer };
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
