/**
 * Built-in OAuth 2.0 authorization-code client used by `OAuth2Strategy`.
 *
 * Replaces the deprecated `arctic` dependency. Core protocol helpers are
 * adapted from Arctic by pilcrowOnPaper; see `./LICENSE` for the upstream MIT
 * copyright and permission notice that ships with this module.
 */

export {
	CodeChallengeMethod,
	OAuth2Client,
	type DeviceAuthorization,
	type OAuth2ClientOptions,
	type PushedAuthorizationResponse,
	type SigningKey,
	type TokenEndpointAuthMethod,
	type ActiveTokenIntrospection,
	type InactiveTokenIntrospection,
	type TokenIntrospection,
	type TokenTypeHint,
} from "./client.js";
export {
	type Fetch,
	type FetchOptions,
	OAuth2FetchError,
	OAuth2RequestError,
	UnexpectedErrorResponseBodyError,
	UnexpectedResponseError,
	createTimeoutSignal,
} from "./request.js";
export {
	createS256CodeChallenge,
	generateCodeVerifier,
	generateState,
	OAuth2Tokens,
} from "./tokens.js";
export {
	type AuthorizationServerMetadata,
	OAuth2DiscoveryError,
	fetchMetadata,
} from "./discovery.js";
export {
	type IDTokenClaims,
	IDTokenValidationError,
	validateIDTokenClaims,
} from "./id-token.js";
export {
	JWKSError,
	type RemoteJWKSet,
	createRemoteJWKSet,
	isSignatureError,
	toJWKSError,
} from "./jwks.js";
export { type JWSAlgorithm, isHMACAlgorithm, isJWSAlgorithm } from "./jws.js";
export { type UserInfo, UserInfoError, fetchUserInfo } from "./userinfo.js";
export { DPoP, type DPoPOptions } from "./dpop.js";
