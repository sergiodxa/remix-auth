import { Strategy } from "../strategy.js";

/**
 * A strategy for authenticating users based on form data submitted in a
 * request.
 *
 * @template SessionData - The type of data to be stored in the session upon successful authentication.
 * @extends Strategy
 */
export class FormStrategy<SessionData> extends Strategy<
	SessionData,
	FormStrategy.CallbackOptions
> {
	protected options: FormStrategy.ConstructorOptions;

	/**
	 * @param callback Receives the form data and returns the session data
	 */
	constructor(
		callback: Strategy.CallbackFunction<
			SessionData,
			FormStrategy.CallbackOptions
		>,
	);
	/**
	 * @param options Options for the strategy, such as CSRF protection
	 * @param callback Receives the form data and returns the session data
	 */
	constructor(
		options: FormStrategy.ConstructorOptions,
		callback: Strategy.CallbackFunction<
			SessionData,
			FormStrategy.CallbackOptions
		>,
	);
	constructor(
		...args:
			| [
					callback: Strategy.CallbackFunction<
						SessionData,
						FormStrategy.CallbackOptions
					>,
			  ]
			| [
					options: FormStrategy.ConstructorOptions,
					callback: Strategy.CallbackFunction<
						SessionData,
						FormStrategy.CallbackOptions
					>,
			  ]
	) {
		if (args.length === 1) {
			super(args[0]);
			this.options = {};
		} else {
			super(args[1]);
			this.options = args[0];
		}
	}

	/**
	 * Throw a CSRFError when the browser says the request came from a site
	 * that is not allowed.
	 */
	protected checkSecFetchSite(request: Request) {
		if (this.options.csrf === false) return;
		let site = request.headers.get("Sec-Fetch-Site");
		if (site === null) return;
		let allowed = this.options.csrf?.allow ?? DEFAULT_ALLOWED_SITES;
		if (!isSecFetchSite(site) || !allowed.includes(site)) {
			throw new CSRFError(site);
		}
	}

	/**
	 * This method handles the specific authentication flow for the strategy.
	 * It extracts the necessary information from the request, validates it,
	 * and calls the callback function to authenticate the user.
	 *
	 * @param request - The incoming request to authenticate
	 * @returns A promise that resolves to the authenticated session data
	 * @throws {BodyUsedError} If the request body was already consumed
	 * @throws {InvalidRequestError} If the request is not a form submission
	 * @throws {CSRFError} If the browser says the request came from another site
	 * @throws Appropriate error if authentication fails
	 */
	override async authenticate(request: Request): Promise<SessionData> {
		this.checkSecFetchSite(request);
		if (request.bodyUsed) throw new BodyUsedError();
		let form = await readForm(request.clone());
		return await this.callback({ form, request });
	}
}

/**
 * The `Sec-Fetch-Site` values accepted by default: requests from your own
 * origin, and requests the user started directly (`none`, e.g. a bookmark).
 */
const DEFAULT_ALLOWED_SITES: FormStrategy.SecFetchSite[] = [
	"same-origin",
	"none",
];

const SEC_FETCH_SITES: readonly string[] = [
	"same-origin",
	"same-site",
	"cross-site",
	"none",
] satisfies FormStrategy.SecFetchSite[];

function isSecFetchSite(value: string): value is FormStrategy.SecFetchSite {
	return SEC_FETCH_SITES.includes(value);
}

const FORM_CONTENT_TYPES = [
	"application/x-www-form-urlencoded",
	"multipart/form-data",
];

/**
 * Read the form data of a request, or throw InvalidRequestError if it isn't
 * a form submission with a valid body.
 */
async function readForm(request: Request): Promise<FormData> {
	if (request.method === "GET" || request.method === "HEAD") {
		throw new InvalidRequestError(
			`FormStrategy expects a form submission, got a ${request.method} request.`,
		);
	}

	let contentType = request.headers.get("Content-Type") ?? "";
	let [essence = ""] = contentType.split(";");
	let mediaType = essence.trim().toLowerCase();
	if (!FORM_CONTENT_TYPES.includes(mediaType)) {
		throw new InvalidRequestError(
			`FormStrategy expects a form body (${FORM_CONTENT_TYPES.join(" or ")}), got ${mediaType ? `"${mediaType}"` : "no Content-Type"}.`,
		);
	}

	try {
		return await request.formData();
	} catch (error) {
		throw new InvalidRequestError("The request body is not valid form data.", {
			cause: error,
		});
	}
}

/**
 * Thrown by FormStrategy when the browser reports, through the
 * `Sec-Fetch-Site` header, that the form was submitted from a site that is
 * not allowed: a cross-site request forgery (CSRF) attempt, such as login
 * CSRF. Answer it with a 403 Forbidden.
 */
export class CSRFError extends Error {
	override name = "CSRFError";

	constructor(public secFetchSite: string) {
		super(
			`The form was submitted from a site that is not allowed (Sec-Fetch-Site: ${secFetchSite}).`,
		);
	}
}

/**
 * Thrown by FormStrategy when the request is not a form submission: a GET or
 * HEAD request, a body that isn't `application/x-www-form-urlencoded` or
 * `multipart/form-data`, or a body that can't be parsed.
 *
 * Answer it with a 400 Bad Request.
 */
export class InvalidRequestError extends Error {
	override name = "InvalidRequestError";
}

/**
 * Thrown when `authenticator.authenticate` is called with a FormStrategy and
 * the request body was already read.
 *
 * To fix it, move body-dependent logic into the strategy callback, or clone the
 * request before reading (`request.clone().formData()`).
 *
 * @example
 * let formData = await request.clone().formData();
 * // do something with formData
 * let sessionData = await authenticator.authenticate("form", request);
 *
 * @example
 * new FormStrategy(async ({ form }) => {
 *   // do something with form here
 * });
 */
export class BodyUsedError extends Error {
	override name = "BodyUsedError";

	constructor() {
		super(
			"Your request.body was already used. This means you called `request.formData()` or another way to read the body before using Remix Auth's FormStrategy. Because FormStrategy needs to read the body, ensure that you either don't read it yourself by moving your logic to the strategy callback or clone the request before reading the body with `request.clone().formData()`.",
		);
	}
}

export namespace FormStrategy {
	/**
	 * The values of the `Sec-Fetch-Site` request header.
	 */
	export type SecFetchSite =
		"same-origin" | "same-site" | "cross-site" | "none";

	export interface ConstructorOptions {
		/**
		 * Reject forms submitted from other sites, using the `Sec-Fetch-Site`
		 * header browsers send. Requests without the header, from older
		 * browsers or non-browser clients, are let through; combine it with
		 * `SameSite` session cookies or a CSRF token in your app if you need
		 * to cover them.
		 *
		 * Pass `false` to turn the check off, or `allow` to choose which
		 * `Sec-Fetch-Site` values are accepted, e.g. add `same-site` if your
		 * login form lives on another subdomain.
		 *
		 * @default { allow: ["same-origin", "none"] }
		 */
		csrf?: false | { allow?: SecFetchSite[] };
	}

	/**
	 * Options that are passed to the callback function.
	 */
	export interface CallbackOptions {
		/**
		 * The parsed form data from the request.
		 *
		 * Here you can read any input value using the FormData API.
		 */
		form: FormData;

		/**
		 * The request that triggered the authentication.
		 */
		request: Request;
	}
}
