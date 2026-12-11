'use strict';

const express = require('express');
const { mongoose } = require('../db');
const Item = require('../models/Item');
const Section = require('../models/Section');
const { strictInput } = require('../strict-input');

const router = express.Router();
router.use(strictInput);

router.get('/', async (req, res) => {
  const [sections, featured] = await Promise.all([
    Section.find({}).sort({ order: 1 }).lean(),
    Item.find({ access: mongoose.trusted({ $ne: 'restricted' }) })
      .sort({ createdAt: -1, title: 1 })
      .limit(6)
      .select('slug title author year summary section access')
      .lean(),
  ]);
  res.render('home', { title: 'Repository of Remnants', sections, featured });
});

function collectionSlug(value) {
  return String(value).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
}

router.get('/collections', async (req, res) => {
  const items = await Item.find({ section: 'classic-manuscripts', access: 'public' })
    .select('title author year summary tags slug')
    .lean();
  const grouped = new Map();
  for (const item of items) {
    for (const name of item.tags || []) {
      const key = collectionSlug(name);
      if (!key) continue;
      if (!grouped.has(key)) grouped.set(key, { slug: key, name, items: [] });
      grouped.get(key).items.push(item);
    }
  }
  res.render('collections', { title: 'Collections', collections: [...grouped.values()].sort((a, b) => a.name.localeCompare(b.name)), detail: null });
});

router.get('/collections/:slug', async (req, res) => {
  const items = await Item.find({ section: 'classic-manuscripts', access: 'public' })
    .select('title author year summary tags slug')
    .lean();
  const grouped = new Map();
  for (const item of items) {
    for (const name of item.tags || []) {
      const key = collectionSlug(name);
      if (!key) continue;
      if (!grouped.has(key)) grouped.set(key, { slug: key, name, items: [] });
      grouped.get(key).items.push(item);
    }
  }
  const detail = grouped.get(req.params.slug) || null;
  if (!detail) return res.status(404).render('error', { title: 'Collection not found', message: 'The requested manuscript collection is not available.' });
  res.render('collections', { title: detail.name, collections: [...grouped.values()].sort((a, b) => a.name.localeCompare(b.name)), detail });
});

router.get('/about', (req, res) => {
  res.render('about', { title: 'About the Repository' });
});

router.get('/privacy', (req, res) => {
  res.render('privacy', { title: 'Privacy Notice' });
});

router.get('/request-access', (req, res) => {
  res.render('request-access', { title: 'Request Access' });
});

module.exports = router;
