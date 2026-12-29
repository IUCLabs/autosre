"use strict";

// Run with: node --test internal/wiki/static/_queue.test.js (the leading _ keeps it out of the embedded assets).
const test = require("node:test");
const assert = require("node:assert");
const { dropBefore } = require("./queue.js");

const refs = ["a", "b", "c", "d"];

test("dropping in place moves nothing", () => {
  for (let i = 0; i < refs.length; i++) {
    assert.strictEqual(dropBefore(refs, i, i, false), null);
    assert.strictEqual(dropBefore(refs, i, i + 1, false), null);
  }
});

test("dropping above a row sends that row as before", () => {
  assert.strictEqual(dropBefore(refs, 3, 0, false), "a");
  assert.strictEqual(dropBefore(refs, 2, 1, false), "b");
  assert.strictEqual(dropBefore(refs, 0, 2, false), "c");
  assert.strictEqual(dropBefore(refs, 0, 3, true), "d");
});

test("dropping below the last row sends the end only when nothing is hidden", () => {
  assert.strictEqual(dropBefore(refs, 0, 4, false), "");
  assert.strictEqual(dropBefore(refs, 0, 4, true), null);
  assert.strictEqual(dropBefore(refs, 3, 4, false), null);
});

test("out-of-range indexes move nothing", () => {
  assert.strictEqual(dropBefore(refs, -1, 0, false), null);
  assert.strictEqual(dropBefore(refs, 4, 0, false), null);
  assert.strictEqual(dropBefore(refs, 0, 5, false), null);
  assert.strictEqual(dropBefore(refs, 1, -1, false), null);
  assert.strictEqual(dropBefore([], 0, 0, false), null);
});
