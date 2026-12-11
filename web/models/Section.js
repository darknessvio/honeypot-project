'use strict';

const mongoose = require('mongoose');

const sectionSchema = new mongoose.Schema({
  slug: { type: String, required: true, unique: true },
  name: { type: String, required: true },
  blurb: { type: String, required: true },
  order: { type: Number, required: true },
}, { strict: true, strictQuery: true });

sectionSchema.index({ order: 1 });

module.exports = mongoose.models.Section || mongoose.model('Section', sectionSchema);
