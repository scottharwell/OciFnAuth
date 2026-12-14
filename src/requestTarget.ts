/**
 * Builds the value of the `(request-target)` pseudo-header used in OCI request signing.
 *
 * OCI verifies the signature against the request line it actually receives, so the path and
 * query must be taken from the URL being sent, byte for byte. The query is never rebuilt from
 * decoded parameters: that would change percent-encoding, drop repeated names, and reorder
 * values, and the signature would no longer match.
 *
 * The URL is parsed with the WHATWG URL parser, which keeps existing percent-escapes and `+`
 * as they are and only escapes characters that cannot appear on the wire (such as spaces),
 * the same way an HTTP client must before sending. Any `#fragment` is dropped, since it is
 * never sent to the server.
 */
export function buildRequestTarget(method: string, url: string): string {
	const parsedUrl = new URL(url);
	return `${method.toLowerCase()} ${parsedUrl.pathname}${parsedUrl.search}`;
}
