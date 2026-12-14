import test from 'node:test';
import assert from 'node:assert/strict';
import {
	getContentLength,
	getHeadersToSign,
	isObjectStorageUpload,
	methodRequiresBodyHeaders,
	utf8ByteLength
} from '../src/signing.ts';

const none = () => false;
const has = (...names: string[]) => (n: string) => names.includes(n);
const putObject = "/n/mynamespace/b/mybucket/o/folder/file.bin";

test("PUT to a non-upload path signs the body headers", () => {
	assert.deepEqual(getHeadersToSign("PUT", "/20160918/instances", none),
		["date", "(request-target)", "host", "content-length", "content-type", "x-content-sha256"]);
});

test("POST and PATCH sign the body headers", () => {
	for (const m of ["POST", "PATCH", "post"]) {
		assert.equal(methodRequiresBodyHeaders(m, "/x"), true);
	}
});

test("GET and DELETE sign only the base headers", () => {
	assert.deepEqual(getHeadersToSign("GET", "/x", none), ["date", "(request-target)", "host"]);
	assert.deepEqual(getHeadersToSign("DELETE", "/x", none), ["date", "(request-target)", "host"]);
});

test("PutObject and UploadPart are exempt from body headers", () => {
	assert.equal(isObjectStorageUpload("PUT", putObject), true);
	assert.equal(isObjectStorageUpload("put", putObject), true);
	assert.equal(methodRequiresBodyHeaders("PUT", putObject), false);
	assert.deepEqual(getHeadersToSign("PUT", putObject, none), ["date", "(request-target)", "host"]);
});

test("only PUT on an object path is exempt", () => {
	assert.equal(isObjectStorageUpload("POST", putObject), false);
	assert.equal(isObjectStorageUpload("PUT", "/n/ns/b/bucket"), false);
	assert.equal(isObjectStorageUpload("PUT", "/n/ns/b/bucket/o/"), false);
	assert.equal(methodRequiresBodyHeaders("POST", "/n/ns/b/bucket/o/x"), true);
});

test("exempt uploads still sign body headers that are present", () => {
	assert.deepEqual(
		getHeadersToSign("PUT", putObject, has("content-length", "content-type")),
		["date", "(request-target)", "host", "content-length", "content-type"]);
});

test("x-date replaces date when present", () => {
	assert.equal(getHeadersToSign("GET", "/x", has("x-date"))[0], "x-date");
	assert.equal(getHeadersToSign("PUT", putObject, has("x-date"))[0], "x-date");
});

test("utf8ByteLength matches TextEncoder", () => {
	for (const s of ["", "abc", "é", "€", "😀", "a😀b€é", "\ud800", "\u0000ÿĀ"]) {
		assert.equal(utf8ByteLength(s), new TextEncoder().encode(s).length, JSON.stringify(s));
	}
});

test("explicit content-length header wins over the body", () => {
	assert.equal(getContentLength("1048576", "tiny"), 1048576);
	assert.equal(getContentLength(" 12 ", "tiny"), 12);
});

test("content-length falls back to UTF-8 body length", () => {
	assert.equal(getContentLength(undefined, "héllo"), 6);
	assert.equal(getContentLength("abc", "héllo"), 6);
	assert.equal(getContentLength(undefined, null), 0);
	assert.equal(getContentLength(undefined, undefined), 0);
});
