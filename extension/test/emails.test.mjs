import { test } from 'node:test';
import assert from 'node:assert/strict';
import { findEmails, parseRecipients } from '../src/emails.js';

test('addresses are found in page text', () => {
  assert.deepEqual(findEmails("O'Brien@Example.com, 'quoted@x.com' (a.b+c@x.co.uk); <d@x.com>"), ["o'brien@example.com", 'quoted@x.com', 'a.b+c@x.co.uk', 'd@x.com']);
  assert.deepEqual(findEmails('no address @ here'), []);
  assert.deepEqual(findEmails(null), []);
});

test('recipient fields take plain and named addresses, and keep mistakes visible', () => {
  assert.deepEqual(parseRecipients('a@x.com b@x.com,c@x.com;A@X.com\nd@x.com'), ['a@x.com', 'b@x.com', 'c@x.com', 'd@x.com']);
  assert.deepEqual(parseRecipients('"Doe, Bob" <Bob@x.com>, Alice B <alice@x.com>'), ['bob@x.com', 'alice@x.com']);
  assert.deepEqual(parseRecipients('Al <a@x.com> Bo <b@x.com> c@x.com'), ['a@x.com', 'b@x.com', 'c@x.com']);
  assert.deepEqual(parseRecipients('bob, b@x.com'), ['bob', 'b@x.com']);
  assert.deepEqual(parseRecipients(''), []);
});
