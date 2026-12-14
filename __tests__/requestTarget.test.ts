import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildRequestTarget } from '../src/requestTarget.ts';

test('path without query', () => {
	assert.equal(buildRequestTarget('GET', 'https://h.example.com/20160918/instances'), 'get /20160918/instances');
});

test('lowercases the method', () => {
	assert.equal(buildRequestTarget('POST', 'https://h.example.com/a'), 'post /a');
});

test('keeps query order and existing percent-encoding', () => {
	assert.equal(
		buildRequestTarget('GET', 'https://h.example.com/a?z=1&a=hello%20world&m=%2Fx%2By'),
		'get /a?z=1&a=hello%20world&m=%2Fx%2By'
	);
});

test('keeps repeated parameter names', () => {
	assert.equal(
		buildRequestTarget('GET', 'https://h.example.com/a?id=1&id=2&id=3'),
		'get /a?id=1&id=2&id=3'
	);
});

test('does not re-encode characters the client leaves alone', () => {
	assert.equal(
		buildRequestTarget('GET', 'https://h.example.com/a?q=a+b&t=2020-01-01T00:00:00Z&k=v,w'),
		'get /a?q=a+b&t=2020-01-01T00:00:00Z&k=v,w'
	);
});

test('keeps valueless and empty parameters', () => {
	assert.equal(buildRequestTarget('GET', 'https://h.example.com/a?flag&x=&y=1'), 'get /a?flag&x=&y=1');
});

test('escapes raw spaces as the HTTP client would', () => {
	assert.equal(buildRequestTarget('GET', 'https://h.example.com/a?q=a b'), 'get /a?q=a%20b');
});

test('drops the fragment', () => {
	assert.equal(buildRequestTarget('GET', 'https://h.example.com/a?x=1#frag'), 'get /a?x=1');
});

test('no trailing ? when the query is empty', () => {
	assert.equal(buildRequestTarget('GET', 'https://h.example.com/a'), 'get /a');
});
