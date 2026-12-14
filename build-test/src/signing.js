"use strict";
// Pure helpers for deciding what to sign. Kept free of Paw globals so they can be unit tested.
Object.defineProperty(exports, "__esModule", { value: true });
exports.isObjectStorageUpload = isObjectStorageUpload;
exports.methodRequiresBodyHeaders = methodRequiresBodyHeaders;
exports.getHeadersToSign = getHeadersToSign;
exports.utf8ByteLength = utf8ByteLength;
exports.getContentLength = getContentLength;
const BODY_METHODS = ["POST", "PUT", "PATCH"];
const BODY_HEADERS = ["content-length", "content-type", "x-content-sha256"];
// Object Storage PutObject and UploadPart are both `PUT /n/{namespace}/b/{bucket}/o/{object}`
// (UploadPart adds uploadId and uploadPartNum query parameters).
function isObjectStorageUpload(method, pathname) {
    return method.toUpperCase() === "PUT" && /^\/n\/[^/]+\/b\/[^/]+\/o\/.+/.test(pathname);
}
function methodRequiresBodyHeaders(method, pathname) {
    return BODY_METHODS.includes(method.toUpperCase()) && !isObjectStorageUpload(method, pathname);
}
/**
 * Headers to include in the signing string, in order.
 * For PutObject/UploadPart OCI only requires (request-target), host and date. Any of the
 * body headers that are present on the request must still be signed.
 */
function getHeadersToSign(method, pathname, hasHeader) {
    const headers = ["date", "(request-target)", "host"];
    if (methodRequiresBodyHeaders(method, pathname)) {
        headers.push(...BODY_HEADERS);
    }
    else if (isObjectStorageUpload(method, pathname)) {
        for (const name of BODY_HEADERS) {
            if (hasHeader(name)) {
                headers.push(name);
            }
        }
    }
    if (hasHeader("x-date")) {
        headers[0] = "x-date";
    }
    return headers;
}
/** Number of bytes `text` occupies when UTF-8 encoded (matches TextEncoder, without needing it). */
function utf8ByteLength(text) {
    let bytes = 0;
    for (let i = 0; i < text.length; i++) {
        const code = text.charCodeAt(i);
        if (code < 0x80) {
            bytes += 1;
        }
        else if (code < 0x800) {
            bytes += 2;
        }
        else if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length
            && text.charCodeAt(i + 1) >= 0xdc00 && text.charCodeAt(i + 1) <= 0xdfff) {
            bytes += 4;
            i++;
        }
        else {
            bytes += 3;
        }
    }
    return bytes;
}
/**
 * Content length to sign. An explicit numeric content-length header wins, because a body
 * exposed to the extension as a string cannot reliably tell binary data from text. Otherwise
 * the UTF-8 length of the body is used.
 */
function getContentLength(explicitHeader, body) {
    if (typeof explicitHeader === "string" && /^\d+$/.test(explicitHeader.trim())) {
        return parseInt(explicitHeader.trim(), 10);
    }
    if (typeof body === "string") {
        return utf8ByteLength(body);
    }
    return 0;
}
