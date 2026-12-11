'use strict';

const express = require('express');
const { collections } = require('../data');
const { mongoose } = require('../db');
const Item = require('../models/Item');
const Section = require('../models/Section');
const { validateRequestInput } = require('../security');

const router = express.Router();
router.use(validateRequestInput);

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

router.get('/collections', async (req, res) => {
  const slugs = [...new Set(collections.flatMap(collection => collection.itemSlugs))];
  const items = await Item.find({
    slug: mongoose.trusted({ $in: slugs }),
    access: mongoose.trusted({ $ne: 'restricted' }),
  })
    .select('slug title author year summary access')
    .lean();
  const itemBySlug = new Map(items.map(item => [item.slug, item]));
  const grouped = collections.map(collection => ({
    ...collection,
    items: collection.itemSlugs.map(slug => itemBySlug.get(slug)).filter(Boolean),
  }));
  res.render('collections', { title: 'Collections', collections: grouped });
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
