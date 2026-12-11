'use strict';

const crypto = require('crypto');
const express = require('express');
const bcrypt = require('bcrypt');
const { rateLimit } = require('express-rate-limit');
const Bookmark = require('../models/Bookmark');
const Item = require('../models/Item');
const User = require('../models/User');
const { ensureCsrfToken, requireCsrf, validateRequestInput } = require('../security');
const { sendEvent } = require('../log-event');
const { requireLogin, safeNext } = require('../middleware/auth');

const router = express.Router();
const HASH_ROUNDS = 12;

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  handler: (req, res) => res.status(429).render('error', {
    title: 'Please wait before trying again',
    message: 'Too many sign-in attempts were made. Try again later.',
  }),
});

const registerLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 5,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  handler: (req, res) => res.status(429).render('error', {
    title: 'Registration temporarily limited',
    message: 'Too many account registrations were attempted. Try again later.',
  }),
});

router.use(validateRequestInput);

function passwordProblem(password, username = '') {
  if (typeof password !== 'string' || password.length < 12) {
    return 'Use a password with at least 12 characters.';
  }
  if (Buffer.byteLength(password, 'utf8') > 72) {
    return 'Use a password no longer than 72 bytes.';
  }
  const classes = [
    /[a-z]/.test(password),
    /[A-Z]/.test(password),
    /\d/.test(password),
    /[^A-Za-z0-9]/.test(password),
  ].filter(Boolean).length;
  if (classes < 3) return 'Use characters from at least three of these groups: lowercase, uppercase, numbers, and symbols.';
  if (username && password.toLowerCase() === username.toLowerCase()) {
    return 'Your password must be different from your username.';
  }
  return null;
}

function regenerateSession(req) {
  return new Promise((resolve, reject) => {
    req.session.regenerate(error => error ? reject(error) : resolve());
  });
}

router.get('/register', ensureCsrfToken, (req, res) => {
  res.render('register', { title: 'Create an Account', error: null, username: '', email: '' });
});

router.post('/register', registerLimiter, (req, res, next) => {
  if (typeof req.body.website === 'string' && req.body.website.trim()) {
    sendEvent(req, 'bot_trap', { trap: 'register_website' });
  }
  next();
}, requireCsrf, async (req, res) => {
  const username = typeof req.body.username === 'string' ? req.body.username.trim() : '';
  const email = typeof req.body.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  const confirmation = typeof req.body.confirmPassword === 'string' ? req.body.confirmPassword : '';
  let error = null;
  if (!/^[A-Za-z0-9][A-Za-z0-9_-]{2,23}$/.test(username)) {
    error = 'Choose a username with 3-24 letters, numbers, underscores, or hyphens.';
  } else if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    error = 'Enter a valid email address.';
  } else {
    error = passwordProblem(password, username);
  }
  if (!error && password !== confirmation) error = 'The password confirmation does not match.';
  if (error) {
    return res.status(400).render('register', { title: 'Create an Account', error, username, email });
  }

  const passwordHash = await bcrypt.hash(password, HASH_ROUNDS);
  try {
    await User.create({ username, email, passwordHash });
  } catch (createError) {
    if (createError && createError.code === 11000) {
      return res.status(409).render('register', {
        title: 'Create an Account',
        error: 'That username or email address is already registered.',
        username,
        email,
      });
    }
    throw createError;
  }
  res.redirect(303, '/login?registered=1');
});

router.get('/login', ensureCsrfToken, (req, res) => {
  res.render('login', {
    title: 'Member Sign In',
    error: null,
    notice: req.query.registered === '1' ? 'Your account is ready. Sign in to continue.' : null,
    next: safeNext(req.query.next),
  });
});

router.post('/login', loginLimiter, requireCsrf, async (req, res) => {
  const username = typeof req.body.username === 'string' ? req.body.username.trim() : '';
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  const user = await User.findOne({ username }).select('+passwordHash');
  const valid = user && await bcrypt.compare(password, user.passwordHash);
  if (!valid) {
    return res.status(401).render('login', {
      title: 'Member Sign In',
      error: 'Invalid username or password.',
      notice: null,
    });
  }
  await regenerateSession(req);
  req.session.user = { id: user._id.toString(), username: user.username, role: user.role };
  req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  const destination = safeNext(req.body.next) || '/account';
  req.session.save(error => {
    if (error) throw error;
    res.redirect(303, destination);
  });
});

router.post('/logout', requireCsrf, (req, res, next) => {
  req.session.destroy(error => {
    if (error) return next(error);
    res.clearCookie('remnants.sid', {
      path: '/',
      httpOnly: true,
      sameSite: 'lax',
      secure: req.secure,
    });
    res.redirect(303, '/');
  });
});

router.get('/account', requireLogin, ensureCsrfToken, async (req, res) => {
  const [bookmarks, user] = await Promise.all([
    Bookmark.find({ userId: res.locals.currentUser.id })
      .sort({ createdAt: -1 })
      .populate({ path: 'itemId', select: 'slug title author year summary access' })
      .lean(),
    User.findById(res.locals.currentUser.id).select('username email createdAt').lean(),
  ]);
  res.render('account', {
    title: 'Your Account',
    user,
    bookmarks: bookmarks.filter(bookmark => bookmark.itemId),
    error: null,
    notice: null,
  });
});

router.post('/account/password', requireLogin, requireCsrf, async (req, res) => {
  const currentPassword = typeof req.body.currentPassword === 'string' ? req.body.currentPassword : '';
  const newPassword = typeof req.body.newPassword === 'string' ? req.body.newPassword : '';
  const confirmation = typeof req.body.confirmPassword === 'string' ? req.body.confirmPassword : '';
  let error = null;
  const user = await User.findById(res.locals.currentUser.id).select('+passwordHash');
  if (!user || !(await bcrypt.compare(currentPassword, user.passwordHash))) {
    error = 'The current password is incorrect.';
  } else {
    error = passwordProblem(newPassword, user.username);
  }
  if (!error && newPassword !== confirmation) error = 'The password confirmation does not match.';
  if (error) {
    const [bookmarks, publicUser] = await Promise.all([
      Bookmark.find({ userId: res.locals.currentUser.id })
        .sort({ createdAt: -1 })
        .populate({ path: 'itemId', select: 'slug title author year summary access' })
        .lean(),
      User.findById(res.locals.currentUser.id).select('username email createdAt').lean(),
    ]);
    return res.status(400).render('account', {
      title: 'Your Account',
      user: publicUser,
      bookmarks: bookmarks.filter(bookmark => bookmark.itemId),
      error,
      notice: null,
    });
  }
  user.passwordHash = await bcrypt.hash(newPassword, HASH_ROUNDS);
  await user.save();
  await regenerateSession(req);
  req.session.user = {
    id: user._id.toString(),
    username: user.username,
    role: user.role,
  };
  req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  res.redirect(303, '/account');
});

router.post('/account/bookmarks/:slug/remove', requireLogin, requireCsrf, async (req, res) => {
  const item = await Item.findOne({ slug: req.params.slug }).select('_id').lean();
  if (item) await Bookmark.deleteOne({ userId: res.locals.currentUser.id, itemId: item._id });
  res.redirect(303, '/account');
});

module.exports = router;
