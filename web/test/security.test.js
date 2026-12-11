'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { mongoose } = require('../db');
const Bookmark = require('../models/Bookmark');
const Item = require('../models/Item');
const Section = require('../models/Section');
const User = require('../models/User');
const { ensureCsrfToken, requireCsrf, validateRequestInput } = require('../security');

function responseStub() {
  return {
    statusCode: 200,
    locals: {},
    status(code) {
      this.statusCode = code;
      return this;
    },
    render(view, locals) {
      this.view = view;
      this.locals = locals;
      return this;
    },
  };
}

test('Mongoose query sanitization and strict query mode are enabled', () => {
  assert.equal(mongoose.get('sanitizeFilter'), true);
  assert.equal(mongoose.get('strictQuery'), true);
  assert.ok(Item.schema.indexes().some(([index]) => index.section === 1));
  assert.ok(Item.schema.indexes().some(([index]) => index.title === 'text' && index['chapters.body'] === 'text'));
  assert.ok(User.schema.indexes().some(([index, options]) => index.username === 1 && options.unique));
  assert.ok(User.schema.indexes().some(([index, options]) => index.email === 1 && options.unique));
  assert.ok(Section.schema.indexes().some(([index, options]) => index.slug === 1 && options.unique));
  assert.ok(Bookmark.schema.indexes().some(([index, options]) =>
    index.userId === 1 && index.itemId === 1 && options.unique));
});

test('request validation accepts scalar values and rejects nested or operator-shaped values', () => {
  const validResponse = responseStub();
  let calledNext = false;
  validateRequestInput(
    { method: 'POST', body: { q: 'archive', page: 2 }, query: {}, params: {} },
    validResponse,
    () => { calledNext = true; },
  );
  assert.equal(calledNext, true);

  for (const body of [
    { filter: { $ne: null } },
    { 'profile.email': 'reader@example.test' },
    { q: ['one', 'two'] },
  ]) {
    const response = responseStub();
    validateRequestInput(
      { method: 'POST', body, query: {}, params: {} },
      response,
      () => assert.fail('invalid input should not continue'),
    );
    assert.equal(response.statusCode, 400);
  }
});

test('missing bodies on state-changing requests are rejected', () => {
  const response = responseStub();
  validateRequestInput(
    { method: 'POST', body: undefined, query: {}, params: {} },
    response,
    () => assert.fail('missing request body should not continue'),
  );
  assert.equal(response.statusCode, 400);
});

test('synchronizer CSRF token is generated and compared safely', () => {
  const session = {};
  const getResponse = responseStub();
  ensureCsrfToken({ session }, getResponse, () => {});
  assert.match(session.csrfToken, /^[a-f0-9]{64}$/);
  assert.equal(getResponse.locals.csrfToken, session.csrfToken);

  const postResponse = responseStub();
  let calledNext = false;
  requireCsrf(
    { session, body: { _csrf: session.csrfToken } },
    postResponse,
    () => { calledNext = true; },
  );
  assert.equal(calledNext, true);

  const rejectedResponse = responseStub();
  requireCsrf({ session, body: { _csrf: 'wrong-token' } }, rejectedResponse, () => {
    assert.fail('invalid token should not continue');
  });
  assert.equal(rejectedResponse.statusCode, 403);
});
