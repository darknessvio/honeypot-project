'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const ejs = require('ejs');
const fs = require('fs');
const path = require('path');
const { articles } = require('../content');
const { classicWorks, restrictedRecords, splitIntoChapters, stripGutenbergBoilerplate, validateContent } = require('../seed');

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
