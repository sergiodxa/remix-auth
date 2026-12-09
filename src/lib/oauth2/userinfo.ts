/**
 * OpenID Connect UserInfo endpoint (OIDC Core 1.0 section 5.3).
 */

import { iife } from "@sdxc/iife";
import { isRecord } from "../guards.js";
import {
	type FetchOptions,
	OAuth2FetchError,
	UnexpectedResponseError,
	createTimeoutSignal,
} from "./request.js";

/**
 * Thrown when the UserInfo response can't be used.
 */
export class UserInfoError extends Error {
	override name = "UserInfoError";
}

/**
 * The claims returned by the UserInfo endpoint. Only `sub` is guaranteed.
 */
export interface UserInfo {
	sub: string;
	name?: string;
	given_name?: string;
	family_name?: string;
	email?: string;
	email_verified?: boolean;
	picture?: string;
	locale?: string;
	[claim: string]: unknown;
}

export async function fetchUserInfo(
	endpoint: string,
	accessToken: string,
	options: FetchOptions & { tokenType?: string; headers?: HeadersInit } = {},
): Promise<UserInfo> {
	let headers = new Headers(options.headers);
	headers.set("Accept", "application/json");
	if (!headers.has("Authorization")) {
		headers.set(
			"Authorization",
			`${options.tokenType ?? "Bearer"} ${accessToken}`,
		);
	}

	let fetch = options.fetch ?? globalThis.fetch;
	let response = await iife(async () => {
		try {
			return await fetch(endpoint, {
				headers,
				signal: createTimeoutSignal(options.timeout),
			});
		} catch (error) {
			throw new OAuth2FetchError(error);
		}
	});

	if (!response.ok) {
		await response.body?.cancel();
		throw new UnexpectedResponseError(response.status);
	}

	let contentType = response.headers.get("Content-Type") ?? "";
	if (contentType.startsWith("application/jwt")) {
		await response.body?.cancel();
		throw new UserInfoError(
			"Signed or encrypted UserInfo responses are not supported.",
		);
	}

	let body: unknown = await response.json().catch(() => null);
	if (!isRecord(body)) {
		throw new UserInfoError("The UserInfo response is not a JSON object.");
	}
	return parseUserInfo(body);
}

/**
 * Check the UserInfo claims (OIDC Core 1.0 section 5.1): `sub` is required,
 * and each standard claim this type names must have the type it defines.
 * Other claims are kept as they come.
 */
function parseUserInfo(body: Record<string, unknown>): UserInfo {
	let { sub } = body;
	if (typeof sub !== "string") {
		throw new UserInfoError("The UserInfo response has no sub claim.");
	}

	let userInfo: UserInfo = { sub };
	for (let [key, value] of Object.entries(body)) {
		switch (key) {
			case "sub":
				break;
			case "name":
			case "given_name":
			case "family_name":
			case "email":
			case "picture":
			case "locale":
				if (typeof value !== "string") throw invalidClaim(key);
				userInfo[key] = value;
				break;
			case "email_verified":
				if (typeof value !== "boolean") throw invalidClaim(key);
				userInfo[key] = value;
				break;
			default:
				userInfo[key] = value;
		}
	}
	return userInfo;
}

function invalidClaim(key: string): UserInfoError {
	return new UserInfoError(`The UserInfo ${key} claim is invalid.`);
}
