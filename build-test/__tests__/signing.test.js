"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const node_test_1 = __importDefault(require("node:test"));
const strict_1 = __importDefault(require("node:assert/strict"));
const signing_1 = require("../src/signing");
const none = () => false;
const has = (...names) => (n) => names.includes(n);
const putObject = "/n/mynamespace/b/mybucket/o/folder/file.bin";
(0, node_test_1.default)("PUT to a non-upload path signs the body headers", () => {
    strict_1.default.deepEqual((0, signing_1.getHeadersToSign)("PUT", "/20160918/instances", none), ["date", "(request-target)", "host", "content-length", "content-type", "x-content-sha256"]);
});
(0, node_test_1.default)("POST and PATCH sign the body headers", () => {
    for (const m of ["POST", "PATCH", "post"]) {
        strict_1.default.equal((0, signing_1.methodRequiresBodyHeaders)(m, "/x"), true);
    }
});
(0, node_test_1.default)("GET and DELETE sign only the base headers", () => {
    strict_1.default.deepEqual((0, signing_1.getHeadersToSign)("GET", "/x", none), ["date", "(request-target)", "host"]);
    strict_1.default.deepEqual((0, signing_1.getHeadersToSign)("DELETE", "/x", none), ["date", "(request-target)", "host"]);
});
(0, node_test_1.default)("PutObject and UploadPart are exempt from body headers", () => {
    strict_1.default.equal((0, signing_1.isObjectStorageUpload)("PUT", putObject), true);
    strict_1.default.equal((0, signing_1.isObjectStorageUpload)("put", putObject), true);
    strict_1.default.equal((0, signing_1.methodRequiresBodyHeaders)("PUT", putObject), false);
    strict_1.default.deepEqual((0, signing_1.getHeadersToSign)("PUT", putObject, none), ["date", "(request-target)", "host"]);
});
(0, node_test_1.default)("only PUT on an object path is exempt", () => {
    strict_1.default.equal((0, signing_1.isObjectStorageUpload)("POST", putObject), false);
    strict_1.default.equal((0, signing_1.isObjectStorageUpload)("PUT", "/n/ns/b/bucket"), false);
    strict_1.default.equal((0, signing_1.isObjectStorageUpload)("PUT", "/n/ns/b/bucket/o/"), false);
    strict_1.default.equal((0, signing_1.methodRequiresBodyHeaders)("POST", "/n/ns/b/bucket/o/x"), true);
});
(0, node_test_1.default)("exempt uploads still sign body headers that are present", () => {
    strict_1.default.deepEqual((0, signing_1.getHeadersToSign)("PUT", putObject, has("content-length", "content-type")), ["date", "(request-target)", "host", "content-length", "content-type"]);
});
(0, node_test_1.default)("x-date replaces date when present", () => {
    strict_1.default.equal((0, signing_1.getHeadersToSign)("GET", "/x", has("x-date"))[0], "x-date");
    strict_1.default.equal((0, signing_1.getHeadersToSign)("PUT", putObject, has("x-date"))[0], "x-date");
});
(0, node_test_1.default)("utf8ByteLength matches TextEncoder", () => {
    for (const s of ["", "abc", "é", "€", "😀", "a😀b€é", "\ud800", "\u0000ÿĀ"]) {
        strict_1.default.equal((0, signing_1.utf8ByteLength)(s), new TextEncoder().encode(s).length, JSON.stringify(s));
    }
});
(0, node_test_1.default)("explicit content-length header wins over the body", () => {
    strict_1.default.equal((0, signing_1.getContentLength)("1048576", "tiny"), 1048576);
    strict_1.default.equal((0, signing_1.getContentLength)(" 12 ", "tiny"), 12);
});
(0, node_test_1.default)("content-length falls back to UTF-8 body length", () => {
    strict_1.default.equal((0, signing_1.getContentLength)(undefined, "héllo"), 6);
    strict_1.default.equal((0, signing_1.getContentLength)("abc", "héllo"), 6);
    strict_1.default.equal((0, signing_1.getContentLength)(undefined, null), 0);
    strict_1.default.equal((0, signing_1.getContentLength)(undefined, undefined), 0);
});
