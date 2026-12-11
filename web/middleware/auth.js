'use strict';

const User = require('../models/User');

function safeNext(value) {
  if (typeof value !== 'string') return null;
  if (!value.startsWith('/') || value.startsWith('//')) return null;
  return value;
}

function requireLogin(req, res, next) {
  if (req.user) return next();
  const originalUrl = req.originalUrl || '/';
  const nextUrl = safeNext(originalUrl);
  const suffix = nextUrl ? `?next=${encodeURIComponent(nextUrl)}` : '';
  return res.redirect(303, `/login${suffix}`);
}

async function loadUser(req, res, next) {
  req.user = null;
  res.locals.user = null;
  res.locals.currentUser = null;
  const sessionUser = req.session && req.session.user;
  if (!sessionUser || !sessionUser.id) return next();
  try {
    const user = await User.findById(sessionUser.id).select('username email role').lean();
    if (!user) return next();
    req.user = user;
    res.locals.user = user;
    res.locals.currentUser = {
      id: user._id.toString(),
      username: user.username,
      email: user.email,
      role: user.role,
    };
    return next();
  } catch (error) {
    return next(error);
  }
}

module.exports = { loadUser, requireLogin, safeNext };
