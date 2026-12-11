'use strict';

const mongoose = require('mongoose');

const chapterSchema = new mongoose.Schema({
  title: { type: String, required: true },
  body: { type: String, required: true },
}, { _id: false, strict: true });

const itemSchema = new mongoose.Schema({
  slug: { type: String, required: true, unique: true },
  section: { type: String, required: true },
  title: { type: String, required: true },
  author: { type: String, required: true },
  year: { type: String, required: true },
  summary: { type: String, required: true },
  intro: { type: String, required: true },
  chapters: { type: [chapterSchema], default: [] },
  access: { type: String, enum: ['public', 'members', 'restricted'], default: 'public' },
  source: { type: String, default: '' },
  coverUrl: { type: String, default: '' },
  tags: { type: [String], default: [] },
  createdAt: { type: Date, default: Date.now },
}, { strict: true, strictQuery: true });

itemSchema.index({ section: 1 });
itemSchema.index({
  title: 'text',
  author: 'text',
  summary: 'text',
  tags: 'text',
  'chapters.body': 'text',
});

module.exports = mongoose.models.Item || mongoose.model('Item', itemSchema);
