'use strict';

const express = require('express');
const { mongoose } = require('../db');
const Bookmark = require('../models/Bookmark');
const Item = require('../models/Item');
const Section = require('../models/Section');
const { coverUrlFor } = require('../gutenberg-cover');
const { ensureCsrfToken, requireCsrf, validateRequestInput } = require('../security');
const { strictInput } = require('../strict-input');
const { requireLogin } = require('../middleware/auth');

const router = express.Router();
const PAGE_SIZE = 10;
const MAX_PAGE = 1000;
const SUSPICIOUS = [
  /'\s*(?:or|and)\s+['"(\d]/i,
  /\bunion\b[\s\S]{0,40}\bselect\b/i,
  /\bselect\b[\s\S]{1,60}\bfrom\b/i,
  /<\s*\/?\s*script\b/i,
  /\bon(?:error|load|click)\s*=/i,
  /javascript\s*:/i,
  /\.\.[/\\]/,
  /%2e%2e(?:%2f|%5c)/i,
];

router.use(strictInput);

function parsePage(value) {
  if (value === undefined) return 1;
  if (typeof value !== 'string' || !/^[1-9]\d{0,3}$/.test(value)) return null;
  const page = Number(value);
  return page <= MAX_PAGE ? page : null;
}

function suspiciousSearch(value) {
  let decoded = value;
  for (let count = 0; count < 2; count += 1) {
    try {
      const next = decodeURIComponent(decoded.replace(/\+/g, ' '));
      if (next === decoded) break;
      decoded = next;
    } catch {
      break;
    }
  }
  return SUSPICIOUS.some(pattern => pattern.test(value) || pattern.test(decoded));
}

function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function makeParts(text, terms) {
  const alternatives = [...terms].sort((a, b) => b.length - a.length).map(escapeRegex);
  if (!alternatives.length) return [{ text, matched: false }];
  const matcher = new RegExp(`(${alternatives.join('|')})`, 'ig');
  const parts = [];
  let previous = 0;
  for (const match of text.matchAll(matcher)) {
    const index = match.index;
    if (index > previous) parts.push({ text: text.slice(previous, index), matched: false });
    parts.push({ text: match[0], matched: true });
    previous = index + match[0].length;
  }
  if (previous < text.length) parts.push({ text: text.slice(previous), matched: false });
  return parts.length ? parts : [{ text, matched: false }];
}

function makeSnippet(text, terms) {
  const lower = text.toLowerCase();
  const firstMatch = terms
    .map(term => lower.indexOf(term.toLowerCase()))
    .filter(index => index >= 0)
    .sort((a, b) => a - b)[0];
  const start = firstMatch > 90 ? firstMatch - 70 : 0;
  const end = Math.min(text.length, start + 220);
  const excerpt = `${start > 0 ? '…' : ''}${text.slice(start, end)}${end < text.length ? '…' : ''}`;
  return makeParts(excerpt, terms);
}

router.get('/section/classics', (req, res) => res.redirect(301, '/section/classic-manuscripts'));
router.get('/section/classic-books', (req, res) => res.redirect(301, '/section/classic-manuscripts'));

router.get('/section/:slug', async (req, res) => {
  const section = await Section.findOne({ slug: req.params.slug }).lean();
  if (!section) {
    return res.status(404).render('error', {
      title: 'Section not found',
      message: 'The requested collection section is not available.',
    });
  }
  const page = parsePage(req.query.page);
  if (!page) {
    return res.status(400).render('error', {
      title: 'Invalid page',
      message: 'Choose a valid page number.',
    });
  }
  const listingFilter = {
    section: section.slug,
  };
  const [total, foundItems] = await Promise.all([
    Item.countDocuments(listingFilter),
    Item.find(listingFilter)
      .sort({ title: 1 })
      .skip((page - 1) * PAGE_SIZE)
      .limit(PAGE_SIZE)
      .select('slug title author year summary access coverUrl source')
      .lean(),
  ]);
  const items = foundItems.map(item => ({
    ...item,
    coverUrl: item.access === 'restricted' ? '' : coverUrlFor(item),
  }));
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  res.render('section', {
    title: section.name,
    section,
    items,
    page,
    pages,
    manuscriptCount: section.slug === 'classic-manuscripts' ? total : null,
  });
});

router.get('/item/:slug', async (req, res) => {
  const foundItem = await Item.findOne({ slug: req.params.slug }).lean();
  const item = foundItem && { ...foundItem, coverUrl: coverUrlFor(foundItem) };
  if (!item || item.access === 'restricted') {
    return res.status(404).render('error', {
      title: 'Record not found',
      message: 'The requested record is not available.',
    });
  }
  const isMember = Boolean(res.locals.currentUser);
  const isGated = item.access === 'members' && !isMember;
  if (!isGated && isMember) ensureCsrfToken(req, res, () => {});
  const section = await Section.findOne({ slug: item.section }).select('name slug').lean();
  const bookmarked = isMember
    ? Boolean(await Bookmark.exists({ userId: res.locals.currentUser.id, itemId: item._id }))
    : false;
  const chapterParam = typeof req.query.chapter === 'string' && /^\d+$/.test(req.query.chapter)
    ? Number(req.query.chapter)
    : 0;
  const chapterIndex = item.chapters.length
    ? Math.min(Math.max(chapterParam, 0), item.chapters.length - 1)
    : 0;
  res.render('item', {
    title: item.title,
    item,
    section,
    isGated,
    bookmarked,
    chapterIndex,
  });
});

router.post('/item/:slug/bookmark', requireLogin, requireCsrf, async (req, res) => {
  const item = await Item.findOne({
    slug: req.params.slug,
    access: mongoose.trusted({ $ne: 'restricted' }),
  })
    .select('_id access')
    .lean();
  if (!item) {
    return res.status(404).render('error', {
      title: 'Record not found',
      message: 'The requested record is not available.',
    });
  }
  if (item.access === 'members' && !req.user) {
    return requireLogin(req, res, () => {});
  }
  await Bookmark.updateOne(
    { userId: res.locals.currentUser.id, itemId: item._id },
    { $setOnInsert: { userId: res.locals.currentUser.id, itemId: item._id } },
    { upsert: true },
  );
  res.redirect(303, `/item/${encodeURIComponent(req.params.slug)}`);
});

router.get('/search', async (req, res) => {
  const q = req.query.q || '';
  const sectionSlug = req.query.section || '';
  const page = parsePage(req.query.page);
  if (!page || typeof q !== 'string' || q.length > 120 ||
      typeof sectionSlug !== 'string' || sectionSlug.length > 64) {
    return res.status(400).render('error', {
      title: 'Invalid search',
      message: 'Search text or filters are not valid.',
    });
  }
  const [sections, selectedSection] = await Promise.all([
    Section.find({}).sort({ order: 1 }).lean(),
    sectionSlug ? Section.findOne({ slug: sectionSlug }).lean() : Promise.resolve(null),
  ]);
  if (sectionSlug && !selectedSection) {
    return res.status(400).render('error', {
      title: 'Invalid section',
      message: 'Choose a section from the archive.',
    });
  }
  if (q && suspiciousSearch(q)) {
    return res.status(400).render('fake-search-error', { title: 'Search temporarily unavailable' });
  }
  if (!q.trim()) {
    return res.render('search', {
      title: 'Search the Archive',
      q,
      sectionSlug,
      sections,
      results: [],
      page,
      pages: 1,
      previousUrl: null,
      nextUrl: null,
      searched: false,
    });
  }
  const terms = [...new Set(q.trim().split(/\s+/).filter(Boolean))].slice(0, 8);
  const filter = { $text: { $search: q } };
  if (sectionSlug) filter.section = sectionSlug;
  const pipeline = [
    { $match: { ...filter, access: { $ne: 'restricted' } } },
    { $addFields: { score: { $meta: 'textScore' } } },
    {
      $project: {
        slug: 1,
        title: 1,
        author: 1,
        year: 1,
        section: 1,
        access: 1,
        summary: 1,
        intro: 1,
        tags: 1,
        score: 1,
        matchingChapter: {
          $arrayElemAt: [{
            $filter: {
              input: '$chapters',
              as: 'chapter',
              cond: {
                $regexMatch: {
                  input: '$$chapter.body',
                  regex: terms.length ? terms.map(escapeRegex).join('|') : escapeRegex(q),
                  options: 'i',
                },
              },
            },
          }, 0],
        },
      },
    },
    { $sort: { score: -1, title: 1 } },
    { $skip: (page - 1) * PAGE_SIZE },
    { $limit: PAGE_SIZE },
  ];
  const countFilter = {
    $text: mongoose.trusted({ $search: q }),
    access: mongoose.trusted({ $ne: 'restricted' }),
  };
  if (sectionSlug) countFilter.section = sectionSlug;
  const [total, found] = await Promise.all([
    Item.countDocuments(countFilter),
    Item.aggregate(pipeline),
  ]);
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const results = found.map(item => {
    const candidates = [
      item.matchingChapter && item.matchingChapter.body,
      item.summary,
      item.intro,
      item.title,
      item.author,
      ...(item.tags || []),
    ].filter(Boolean);
    const body = candidates.find(candidate =>
      terms.some(term => candidate.toLowerCase().includes(term.toLowerCase()))) || candidates[0] || item.title;
    return {
      ...item,
      snippet: makeSnippet(body || item.title, terms),
      chapterTitle: item.matchingChapter && item.matchingChapter.title,
    };
  });
  const makePageUrl = number => {
    const params = new URLSearchParams({ q, ...(sectionSlug ? { section: sectionSlug } : {}), page: String(number) });
    return `/search?${params}`;
  };
  res.render('search', {
    title: 'Search Results',
    q,
    sectionSlug,
    sections,
    results,
    page,
    pages,
    previousUrl: page > 1 ? makePageUrl(page - 1) : null,
    nextUrl: page < pages ? makePageUrl(page + 1) : null,
    searched: true,
  });
});

module.exports = router;
