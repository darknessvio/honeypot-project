'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const express = require('express');
const ejs = require('ejs');
const fs = require('fs');
const path = require('path');
const { articles } = require('../content');
const { coverUrlFor } = require('../gutenberg-cover');
const Item = require('../models/Item');
const publicRoutes = require('../routes/public');
const { classicWorks, loadManuscripts, restrictedRecords, splitIntoChapters, stripGutenbergBoilerplate, validateContent } = require('../seed');

test('seed content meets the requested item and word-count requirements', () => {
  assert.equal(articles.length, 17);
  assert.equal(classicWorks.length, 13);
  assert.doesNotThrow(() => validateContent(classicWorks));
  assert.equal(restrictedRecords.length, 6);
  assert.ok(restrictedRecords.every(item => item.access === 'restricted'));
  for (const article of articles) {
    const wordCount = article.chapters.map(chapter => chapter.body).join(' ').trim().split(/\s+/).length;
    assert.ok(wordCount >= 400 && wordCount <= 900, `${article.slug} has ${wordCount} words`);
  }
});

test('Gutenberg boilerplate is removed and chapter headings are preserved', () => {
  const raw = `Header details\n*** START OF THE PROJECT GUTENBERG EBOOK SAMPLE ***\nCHAPTER I\nFirst passage.\n\nCHAPTER II\nSecond passage.\n*** END OF THE PROJECT GUTENBERG EBOOK SAMPLE ***\nFooter details`;
  const text = stripGutenbergBoilerplate(raw);
  const chapters = splitIntoChapters(text);
  assert.equal(chapters.length, 2);
  assert.equal(chapters[0].title, 'CHAPTER I');
  assert.match(chapters[0].body, /First passage/);
  assert.doesNotMatch(text, /Header details|Footer details/);
});

test('Gutenberg manuscripts receive cover URLs from their existing work IDs', () => {
  const manuscripts = loadManuscripts();
  assert.equal(manuscripts.length, 13);
  assert.ok(manuscripts.every(item => /^https:\/\/www\.gutenberg\.org\/cache\/epub\/\d+\/pg\d+\.cover\.medium\.jpg$/.test(item.coverUrl)));
  assert.equal(manuscripts.find(item => item.slug === 'frankenstein').coverUrl, 'https://www.gutenberg.org/cache/epub/84/pg84.cover.medium.jpg');
});

test('existing catalogue records derive covers from their Gutenberg source without reseeding', () => {
  assert.equal(coverUrlFor({ source: 'Text from Project Gutenberg: https://www.gutenberg.org/ebooks/84' }), 'https://www.gutenberg.org/cache/epub/84/pg84.cover.medium.jpg');
  assert.equal(coverUrlFor({ coverUrl: 'https://www.gutenberg.org/cached-cover.jpg', source: '' }), 'https://www.gutenberg.org/cached-cover.jpg');
  assert.equal(coverUrlFor({ source: 'An unrelated source' }), '');
});

test('classified access page does not offer sign-in or account creation', async () => {
  const view = path.join(__dirname, '..', 'views', 'request-access.ejs');
  const rendered = await ejs.renderFile(view, {
    title: 'Request Access',
    currentUser: { id: 'user-id', username: 'reader' },
    csrfToken: 'token',
    records: [],
  });
  assert.match(rendered, /Restricted access for private members/);
  assert.match(rendered, /Classified documents/);
  assert.match(rendered, /Request access/);
  assert.doesNotMatch(rendered, /login|register|sign in|create an account|registered members/i);
});

test('signed-in access page links classified records to their request forms', async () => {
  const view = path.join(__dirname, '..', 'views', 'request-access.ejs');
  const rendered = await ejs.renderFile(view, {
    title: 'Request Access',
    currentUser: { id: 'user-id', username: 'reader' },
    csrfToken: 'token',
    records: [{
      _id: '0123456789abcdef01234567',
      title: 'Classified incident register',
      author: 'Repository staff',
      year: '2026',
      summary: 'A restricted record.',
    }],
  });
  assert.match(rendered, /Classified incident register/);
  assert.match(rendered, /href="\/access\/request\?item=0123456789abcdef01234567">Request access/);
  assert.doesNotMatch(rendered, /href="\/(?:login|register)"|sign in|create an account/i);
});

test('anonymous access page does not query or expose restricted record metadata', async t => {
  const originalFind = Item.find;
  Item.find = () => { throw new Error('Anonymous requests must not query restricted records.'); };
  t.after(() => { Item.find = originalFind; });

  const app = express();
  app.set('view engine', 'ejs');
  app.set('views', path.join(__dirname, '..', 'views'));
  app.use((req, res, next) => {
    res.locals.currentUser = null;
    res.locals.csrfToken = null;
    next();
  });
  app.use(publicRoutes);
  const server = app.listen(0, '127.0.0.1');
  t.after(() => new Promise(resolve => server.close(resolve)));
  await new Promise(resolve => server.once('listening', resolve));

  const response = await fetch(`http://127.0.0.1:${server.address().port}/request-access`);
  const rendered = await response.text();
  assert.equal(response.status, 200);
  assert.match(rendered, /Classified documents/);
  assert.match(rendered, /Request access/);
  assert.doesNotMatch(rendered, /Classified incident register/);
});

test('section listings render Gutenberg book covers', async () => {
  const view = path.join(__dirname, '..', 'views', 'section.ejs');
  const coverUrl = 'https://www.gutenberg.org/cache/epub/84/pg84.cover.medium.jpg';
  const rendered = await ejs.renderFile(view, {
    title: 'Classic Manuscripts',
    currentUser: null,
    csrfToken: '',
    section: { slug: 'classic-manuscripts', name: 'Classic Manuscripts', blurb: 'Public-domain books.' },
    items: [{ slug: 'frankenstein', title: 'Frankenstein', author: 'Mary Shelley', year: '1818', summary: 'A novel.', access: 'public', coverUrl }],
    page: 1,
    pages: 1,
    manuscriptCount: 1,
  });
  assert.match(rendered, new RegExp(`<img class="book-cover" src="${coverUrl.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"`));
});

test('account password form is collapsed behind the Change password control', async () => {
  const view = path.join(__dirname, '..', 'views', 'account.ejs');
  const rendered = await ejs.renderFile(view, {
    title: 'Account',
    currentUser: { id: 'user-id', username: 'reader' },
    csrfToken: 'token',
    user: { username: 'reader', email: 'reader@example.test', createdAt: new Date('2025-01-01T00:00:00Z') },
    bookmarks: [],
    error: null,
    notice: null,
    csrfToken: 'token',
  });
  assert.match(rendered, /<details class="prose-panel password-panel">\s*<summary class="button">Change password<\/summary>/);
  assert.match(rendered, /<form action="\/account\/password"/);
});

test('every EJS view compiles', () => {
  const viewsDirectory = path.join(__dirname, '..', 'views');
  const files = [];
  function collect(directory) {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const file = path.join(directory, entry.name);
      if (entry.isDirectory()) collect(file);
      else if (entry.name.endsWith('.ejs')) files.push(file);
    }
  }
  collect(viewsDirectory);
  assert.ok(files.length > 0);
  for (const file of files) {
    assert.doesNotThrow(() => ejs.compile(fs.readFileSync(file, 'utf8'), { filename: file }), file);
  }
});

test('reader output escapes catalog values and manuscript text', async () => {
  const view = path.join(__dirname, '..', 'views', 'item.ejs');
  const rendered = await ejs.renderFile(view, {
    title: 'Reader',
    currentUser: null,
    csrfToken: '',
    section: { slug: 'classic-manuscripts', name: 'Classic Manuscripts' },
    item: {
      slug: 'sample',
      title: '<script>alert(1)</script>',
      author: 'Archive editor',
      year: '2025',
      summary: 'A <img src=x onerror=alert(1)> summary.',
      source: 'Public-domain source',
      intro: 'Editorial note.',
      chapters: [{ title: 'Opening', body: '<svg onload=alert(1)>' }],
    },
    isGated: false,
    bookmarked: false,
  });
  assert.match(rendered, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  assert.match(rendered, /&lt;svg onload=alert\(1\)&gt;/);
  assert.doesNotMatch(rendered, /<script>alert\(1\)<\/script>/);
  assert.doesNotMatch(rendered, /<svg onload=alert\(1\)>/);
});
