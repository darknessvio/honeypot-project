'use strict';

const mongoose = require('mongoose');

const userSchema = new mongoose.Schema({
  username: {
    type: String,
    required: true,
    minlength: 3,
    maxlength: 24,
    trim: true,
    unique: true,
  },
  email: {
    type: String,
    required: true,
    lowercase: true,
    trim: true,
    unique: true,
  },
  passwordHash: { type: String, required: true, select: false },
  role: { type: String, default: 'member', enum: ['member', 'admin'] },
  createdAt: { type: Date, default: Date.now },
}, { strict: true, strictQuery: true });

module.exports = mongoose.models.User || mongoose.model('User', userSchema);
