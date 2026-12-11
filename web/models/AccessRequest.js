'use strict';

const mongoose = require('mongoose');

const accessRequestSchema = new mongoose.Schema({
  itemId: { type: mongoose.Schema.Types.ObjectId, ref: 'Item', required: true },
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null },
  name: { type: String, required: true, maxlength: 120, trim: true },
  email: { type: String, required: true, maxlength: 254, trim: true, lowercase: true },
  institution: { type: String, required: true, maxlength: 160, trim: true },
  reason: { type: String, required: true, maxlength: 200 },
  createdAt: { type: Date, default: Date.now },
}, { strict: true, strictQuery: true });

accessRequestSchema.index({ itemId: 1, createdAt: -1 });
accessRequestSchema.index({ userId: 1, createdAt: -1 });

module.exports = mongoose.models.AccessRequest || mongoose.model('AccessRequest', accessRequestSchema);
