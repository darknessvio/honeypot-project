'use strict';

const mongoose = require('mongoose');

const eventSchema = new mongoose.Schema({
  id: { type: String, required: true },
  time: { type: Date, required: true },
  receivedAt: { type: Date, required: true },
  source: { type: String, required: true },
  ip: { type: String, required: true },
  type: { type: String, required: true },
  sid: String,
  fpHash: String,
  data: { type: mongoose.Schema.Types.Mixed, required: true },
}, {
  collection: 'events',
  strict: false,
  versionKey: false,
});

eventSchema.index({ time: -1 });
eventSchema.index({ ip: 1 });
eventSchema.index({ type: 1 });
eventSchema.index({ sid: 1 });
eventSchema.index({ fpHash: 1 });

module.exports = mongoose.models.Event || mongoose.model('Event', eventSchema);
